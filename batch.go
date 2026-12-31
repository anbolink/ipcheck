package ipcheck

import (
	"bufio"
	"context"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultBatchConcurrency is the default worker count for CheckBatch.
const DefaultBatchConcurrency = 20

// BatchOptions controls concurrency, filtering, sorting, and optional AI checks
// when running CheckBatch.
type BatchOptions struct {
	Concurrency     int
	OnlyAlive       bool
	OnlyResidential bool
	MinPurity       int
	SortByLatency   bool
	AIServices      []string
}

// BatchItem represents a single entry evaluated by CheckBatch.
type BatchItem struct {
	Input     string     `json:"input"`
	Kind      string     `json:"kind"` // "proxy" or "ip"
	OK        bool       `json:"ok"`
	Protocol  string     `json:"protocol,omitempty"`
	LatencyMs int64      `json:"latencyMs,omitempty"`
	Timings   Timings    `json:"timings,omitempty"`
	Report    *Report    `json:"report,omitempty"`
	AI        []AIResult `json:"ai,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// BatchSummary aggregates pool health and latency percentiles across a batch run.
type BatchSummary struct {
	Total        int   `json:"total"`
	Alive        int   `json:"alive"`
	Failed       int   `json:"failed"`
	Residential  int   `json:"residential"`
	Datacenter   int   `json:"datacenter"`
	Native       int   `json:"native"`
	MinLatencyMs int64 `json:"minLatencyMs,omitempty"`
	P50LatencyMs int64 `json:"p50LatencyMs,omitempty"`
	P95LatencyMs int64 `json:"p95LatencyMs,omitempty"`
	MaxLatencyMs int64 `json:"maxLatencyMs,omitempty"`
	DurationMs   int64 `json:"durationMs"`
}

// ParseBatchInputs reads non-empty lines from r, trimming whitespace and
// skipping comment lines beginning with "#" or "//".
func ParseBatchInputs(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	var inputs []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		inputs = append(inputs, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return inputs, nil
}

// ClassifyBatchTarget reports whether raw represents a "proxy" or a bare "ip".
func ClassifyBatchTarget(raw string) string {
	arg := strings.TrimSpace(raw)
	if strings.Contains(arg, "://") {
		return "proxy"
	}
	if net.ParseIP(arg) != nil {
		return "ip"
	}
	if strings.Contains(arg, ":") {
		return "proxy"
	}
	return "ip"
}

// CheckBatch evaluates a slice of proxy specs and/or IP addresses concurrently
// using a bounded worker pool. Returned items respect filtering and sorting
// options, while BatchSummary always reflects the full input set.
func (c *Client) CheckBatch(ctx context.Context, inputs []string, opts BatchOptions) ([]BatchItem, BatchSummary) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	total := len(inputs)
	if total == 0 {
		return nil, BatchSummary{}
	}

	workers := opts.Concurrency
	if workers <= 0 {
		workers = DefaultBatchConcurrency
	}
	if workers > total {
		workers = total
	}

	items := make([]BatchItem, total)
	jobs := make(chan int, total)
	for i := range inputs {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				items[idx] = c.checkSingleBatchItem(ctx, inputs[idx], opts.AIServices)
			}
		}()
	}
	wg.Wait()

	summary := summarizeBatch(items, time.Since(start).Milliseconds())
	filtered := filterAndSortBatch(items, opts)
	return filtered, summary
}

func (c *Client) checkSingleBatchItem(ctx context.Context, raw string, aiServices []string) BatchItem {
	kind := ClassifyBatchTarget(raw)
	if kind == "proxy" {
		item := BatchItem{Input: RedactProxyURL(raw), Kind: "proxy"}
		res, err := c.CheckProxy(ctx, raw)
		if err != nil {
			item.Error = err.Error()
			return item
		}
		item.OK = true
		item.Protocol = res.Protocol
		item.LatencyMs = res.LatencyMs
		item.Timings = res.Timings
		item.Report = res.Report
		if len(aiServices) > 0 {
			if aiRes, aiErr := c.CheckAI(ctx, raw, aiServices); aiErr == nil {
				item.AI = aiRes
			}
		}
		return item
	}

	item := BatchItem{Input: strings.TrimSpace(raw), Kind: "ip"}
	reqStart := time.Now()
	rep, err := c.CheckIP(ctx, raw)
	if err != nil {
		item.Error = err.Error()
		return item
	}
	item.OK = true
	item.LatencyMs = time.Since(reqStart).Milliseconds()
	item.Report = rep
	return item
}

func summarizeBatch(items []BatchItem, durationMs int64) BatchSummary {
	summary := BatchSummary{Total: len(items), DurationMs: durationMs}
	latencies := make([]int64, 0, len(items))
	for _, it := range items {
		if !it.OK {
			summary.Failed++
			continue
		}
		summary.Alive++
		latencies = append(latencies, it.LatencyMs)
		if it.Report != nil {
			if it.Report.IsResidential() {
				summary.Residential++
			}
			if it.Report.IsDatacenter() {
				summary.Datacenter++
			}
			if it.Report.IsNative() {
				summary.Native++
			}
		}
	}
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		summary.MinLatencyMs = latencies[0]
		summary.MaxLatencyMs = latencies[len(latencies)-1]
		summary.P50LatencyMs = percentileInt64(latencies, 50)
		summary.P95LatencyMs = percentileInt64(latencies, 95)
	}
	return summary
}

func percentileInt64(sorted []int64, pct int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted)*pct + 99) / 100
	if idx > 0 {
		idx--
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func filterAndSortBatch(items []BatchItem, opts BatchOptions) []BatchItem {
	out := make([]BatchItem, 0, len(items))
	for _, it := range items {
		if opts.OnlyAlive && !it.OK {
			continue
		}
		if opts.OnlyResidential && (it.Report == nil || !it.Report.IsResidential()) {
			continue
		}
		if opts.MinPurity > 0 && (it.Report == nil || it.Report.Purity.PurityPercent < opts.MinPurity) {
			continue
		}
		out = append(out, it)
	}
	if opts.SortByLatency {
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].OK != out[j].OK {
				return out[i].OK
			}
			return out[i].LatencyMs < out[j].LatencyMs
		})
	}
	return out
}
