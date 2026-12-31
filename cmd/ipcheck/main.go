// Command ipcheck inspects exit IP metadata, offline RFC/bogon ranges, rDNS
// hosting signals, phase-level proxy timings, concurrent batch proxy pools,
// AI platform reachability, and local proxy ports with zero dependencies.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/anbolink/ipcheck"
)

const exitGateFailed = 3

type cliConfig struct {
	ipFlag             string
	proxyFlag          string
	fileFlag           string
	concurrency        int
	aiFlag             bool
	aiServicesRaw      string
	scanFlag           bool
	bogonFlag          bool
	noRDNS             bool
	onlyAlive          bool
	onlyResidential    bool
	sortByLatency      bool
	format             string
	jsonLegacy         bool
	noColor            bool
	requireResidential bool
	minPurity          int
	maxRisk            int
	timeout            time.Duration
	endpoint           string
	showVersion        bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, positional, err := parseFlags(args, stderr)
	if err != nil {
		return 2
	}
	if cfg.showVersion {
		fmt.Fprintf(stdout, "ipcheck %s\n", ipcheck.Version)
		return 0
	}

	if cfg.format == "" {
		cfg.format = "table"
	}
	if cfg.jsonLegacy {
		cfg.format = "json"
	}
	cfg.format = strings.ToLower(strings.TrimSpace(cfg.format))
	if !isValidFormat(cfg.format) {
		fmt.Fprintf(stderr, "error: unsupported format %q (use table, json, jsonl, or csv)\n", cfg.format)
		return 2
	}

	useColor := shouldUseColor(cfg.noColor, stdout)
	f := newFormatter(stdout, cfg.format, useColor)

	if cfg.bogonFlag {
		return runBogon(cfg, positional, f, stderr)
	}

	aiServices, err := resolveAIServices(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	client := ipcheck.NewClient(
		ipcheck.WithEndpoint(cfg.endpoint),
		ipcheck.WithTimeout(cfg.timeout),
		ipcheck.WithRDNS(!cfg.noRDNS),
	)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout*3)
	defer cancel()

	if cfg.scanFlag {
		return runScan(ctx, client, f, stderr)
	}
	if cfg.fileFlag != "" {
		return runBatch(ctx, client, cfg, aiServices, stdin, f, stderr)
	}
	return runSingle(ctx, client, cfg, positional, aiServices, f, stderr)
}

func parseFlags(args []string, stderr io.Writer) (cliConfig, []string, error) {
	var cfg cliConfig
	fs := flag.NewFlagSet("ipcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.ipFlag, "ip", "", "Target IPv4 or IPv6 address to inspect")
	fs.StringVar(&cfg.proxyFlag, "proxy", "", "Proxy URL (http/https/socks5/socks5h or host:port:user:pass)")
	fs.StringVar(&cfg.fileFlag, "f", "", "Batch input file of proxies/IPs (use '-' for stdin)")
	fs.IntVar(&cfg.concurrency, "c", ipcheck.DefaultBatchConcurrency, "Concurrency for batch mode")
	fs.BoolVar(&cfg.aiFlag, "ai", false, "Probe reachability of AI and developer platforms")
	fs.StringVar(&cfg.aiServicesRaw, "ai-services", "default", "AI services: default, all, or comma-separated list")
	fs.BoolVar(&cfg.scanFlag, "scan", false, "Scan common local proxy ports and check for direct IP leaks")
	fs.BoolVar(&cfg.bogonFlag, "bogon", false, "Classify IP address scope offline (no network requests)")
	fs.BoolVar(&cfg.noRDNS, "no-rdns", false, "Skip reverse-DNS (PTR) lookups")
	fs.BoolVar(&cfg.onlyAlive, "only-alive", false, "Filter batch output to reachable entries only")
	fs.BoolVar(&cfg.onlyResidential, "only-residential", false, "Filter batch output to residential IPs only")
	fs.BoolVar(&cfg.sortByLatency, "sort", false, "Sort batch output by latency ascending")
	fs.StringVar(&cfg.format, "format", "table", "Output format: table, json, jsonl, or csv")
	fs.BoolVar(&cfg.jsonLegacy, "json", false, "Alias for -format json")
	fs.BoolVar(&cfg.noColor, "no-color", false, "Disable ANSI color output")
	fs.BoolVar(&cfg.requireResidential, "require-residential", false, "Exit 3 if egress IP is not residential")
	fs.IntVar(&cfg.minPurity, "min-purity", 0, "Exit 3 if purity percent is below threshold")
	fs.IntVar(&cfg.maxRisk, "max-risk", -1, "Exit 3 if risk percent exceeds threshold (-1 disables)")
	fs.DurationVar(&cfg.timeout, "timeout", ipcheck.DefaultTimeout, "Per-request timeout")
	fs.StringVar(&cfg.endpoint, "endpoint", ipcheck.DefaultEndpoint, "Custom JSON lookup endpoint URL")
	fs.BoolVar(&cfg.showVersion, "version", false, "Print version and exit")
	err := fs.Parse(args)
	return cfg, fs.Args(), err
}

func isValidFormat(format string) bool {
	switch format {
	case "table", "json", "jsonl", "csv":
		return true
	default:
		return false
	}
}

func resolveAIServices(cfg cliConfig) ([]string, error) {
	if !cfg.aiFlag && strings.EqualFold(strings.TrimSpace(cfg.aiServicesRaw), "default") {
		return nil, nil
	}
	return ipcheck.ParseAIServices(cfg.aiServicesRaw)
}

func runBogon(cfg cliConfig, positional []string, f *formatter, stderr io.Writer) int {
	target := strings.TrimSpace(cfg.ipFlag)
	if target == "" && len(positional) > 0 {
		target = strings.TrimSpace(positional[0])
	}
	if target == "" {
		fmt.Fprintln(stderr, "error: -bogon requires an IP address")
		return 2
	}
	info := ipcheck.ClassifyAddr(target)
	if err := f.printAddrInfo(info); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !info.Valid {
		return 1
	}
	return 0
}

func runScan(ctx context.Context, client *ipcheck.Client, f *formatter, stderr io.Writer) int {
	rep, err := client.ScanLocalProxies(ctx, "127.0.0.1", nil)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := f.printScanReport(rep); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runBatch(ctx context.Context, client *ipcheck.Client, cfg cliConfig, aiServices []string, stdin io.Reader, f *formatter, stderr io.Writer) int {
	var (
		reader io.Reader = stdin
		closer io.Closer
	)
	if cfg.fileFlag != "-" {
		file, err := os.Open(cfg.fileFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: open batch file: %v\n", err)
			return 1
		}
		reader = file
		closer = file
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}

	inputs, err := ipcheck.ParseBatchInputs(reader)
	if err != nil {
		fmt.Fprintf(stderr, "error: read batch inputs: %v\n", err)
		return 1
	}
	if len(inputs) == 0 {
		fmt.Fprintln(stderr, "error: batch input contains no proxies or IP addresses")
		return 2
	}

	items, summary := client.CheckBatch(ctx, inputs, ipcheck.BatchOptions{
		Concurrency:     cfg.concurrency,
		OnlyAlive:       cfg.onlyAlive,
		OnlyResidential: cfg.onlyResidential,
		MinPurity:       cfg.minPurity,
		SortByLatency:   cfg.sortByLatency,
		AIServices:      aiServices,
	})
	if err := f.printBatch(items, summary); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func runSingle(ctx context.Context, client *ipcheck.Client, cfg cliConfig, positional []string, aiServices []string, f *formatter, stderr io.Writer) int {
	targetIP, targetProxy := resolveSingleTargets(cfg.ipFlag, cfg.proxyFlag, positional)
	if targetIP != "" && targetProxy != "" {
		fmt.Fprintln(stderr, "error: specify either -ip or -proxy, not both")
		return 2
	}

	reqCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	if targetProxy != "" {
		res, err := client.CheckProxy(reqCtx, targetProxy)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if len(aiServices) > 0 {
			if aiRes, aiErr := client.CheckAI(reqCtx, targetProxy, aiServices); aiErr == nil {
				res.AI = aiRes
			}
		}
		if err := f.printProxyResult(res); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return checkQualityGates(res.Report, cfg, stderr)
	}

	var (
		report *ipcheck.Report
		err    error
	)
	if targetIP != "" {
		report, err = client.CheckIP(reqCtx, targetIP)
	} else {
		report, err = client.CheckSelf(reqCtx)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var aiRes []ipcheck.AIResult
	if len(aiServices) > 0 && targetIP == "" {
		if r, aiErr := client.CheckAI(reqCtx, "", aiServices); aiErr == nil {
			aiRes = r
		}
	}
	if err := f.printReport(report, aiRes); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return checkQualityGates(report, cfg, stderr)
}

func resolveSingleTargets(ipFlag, proxyFlag string, positional []string) (string, string) {
	if ipFlag != "" || proxyFlag != "" || len(positional) == 0 {
		return ipFlag, proxyFlag
	}
	kind := ipcheck.ClassifyBatchTarget(positional[0])
	if kind == "proxy" {
		return "", strings.TrimSpace(positional[0])
	}
	return strings.TrimSpace(positional[0]), ""
}

func checkQualityGates(r *ipcheck.Report, cfg cliConfig, stderr io.Writer) int {
	if r == nil {
		return 0
	}
	var failures []string
	if cfg.requireResidential && !r.IsResidential() {
		failures = append(failures, fmt.Sprintf("category %q is not residential", valueOrDash(r.Purity.Category)))
	}
	if cfg.minPurity > 0 && r.Purity.PurityPercent < cfg.minPurity {
		failures = append(failures, fmt.Sprintf("purity %d%% < required %d%%", r.Purity.PurityPercent, cfg.minPurity))
	}
	if cfg.maxRisk >= 0 && r.Purity.RiskPercent > cfg.maxRisk {
		failures = append(failures, fmt.Sprintf("risk %d%% > allowed %d%%", r.Purity.RiskPercent, cfg.maxRisk))
	}
	if len(failures) == 0 {
		return 0
	}
	fmt.Fprintf(stderr, "gate failed: %s\n", strings.Join(failures, "; "))
	return exitGateFailed
}
