package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/anbolink/ipcheck"
)

type formatter struct {
	w      io.Writer
	format string
	color  bool
}

func newFormatter(w io.Writer, format string, color bool) *formatter {
	return &formatter{w: w, format: format, color: color}
}

func shouldUseColor(noColor bool, out io.Writer) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	file, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func (f *formatter) paint(code, text string) string {
	if !f.color || code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (f *formatter) gradeBadge(grade string) string {
	switch grade {
	case "S":
		return f.paint("1;32", "[S]")
	case "A":
		return f.paint("1;36", "[A]")
	case "B":
		return f.paint("1;34", "[B]")
	case "C":
		return f.paint("1;33", "[C]")
	case "D":
		return f.paint("1;31", "[D]")
	default:
		return "[-]"
	}
}

func (f *formatter) encodeJSON(v any) error {
	enc := json.NewEncoder(f.w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (f *formatter) printAddrInfo(info ipcheck.AddrInfo) error {
	if f.format == "json" || f.format == "jsonl" {
		return f.encodeJSON(info)
	}
	if f.format == "csv" {
		cw := csv.NewWriter(f.w)
		_ = cw.Write([]string{"ip", "valid", "ipv6", "scope", "rfc", "bogon"})
		_ = cw.Write([]string{
			info.IP,
			strconv.FormatBool(info.Valid),
			strconv.FormatBool(info.IsIPv6),
			info.Scope,
			info.RFC,
			strconv.FormatBool(info.IsBogon),
		})
		cw.Flush()
		return cw.Error()
	}
	fmt.Fprintf(f.w, "IP:        %s\n", info.IP)
	fmt.Fprintf(f.w, "Valid:     %v\n", info.Valid)
	fmt.Fprintf(f.w, "Scope:     %s\n", info.Scope)
	if info.RFC != "" {
		fmt.Fprintf(f.w, "RFC:       %s\n", info.RFC)
	}
	fmt.Fprintf(f.w, "Bogon:     %v\n", info.IsBogon)
	return nil
}

func (f *formatter) printProxyResult(res *ipcheck.ProxyResult) error {
	if f.format == "json" || f.format == "jsonl" {
		return f.encodeJSON(res)
	}
	if f.format == "csv" {
		item := ipcheck.BatchItem{
			Input:     res.Proxy,
			Kind:      "proxy",
			OK:        true,
			Protocol:  res.Protocol,
			LatencyMs: res.LatencyMs,
			Timings:   res.Timings,
			Report:    res.Report,
			AI:        res.AI,
		}
		return f.writeBatchCSV([]ipcheck.BatchItem{item})
	}
	fmt.Fprintf(f.w, "Proxy:     %s (%s)\n", res.Proxy, res.Protocol)
	fmt.Fprintf(f.w, "Timings:   %s\n", formatTimings(res.Timings))
	return f.printReport(res.Report, res.AI)
}

func (f *formatter) printReport(r *ipcheck.Report, ai []ipcheck.AIResult) error {
	if f.format == "json" || f.format == "jsonl" {
		if len(ai) > 0 {
			return f.encodeJSON(struct {
				*ipcheck.Report
				AI []ipcheck.AIResult `json:"ai,omitempty"`
			}{Report: r, AI: ai})
		}
		return f.encodeJSON(r)
	}
	if f.format == "csv" {
		item := ipcheck.BatchItem{Input: r.IP, Kind: "ip", OK: true, Report: r, AI: ai}
		return f.writeBatchCSV([]ipcheck.BatchItem{item})
	}

	fmt.Fprintf(f.w, "IP:        %s %s\n", f.paint("1", r.IP), f.gradeBadge(r.Grade))
	if r.ASN != "" || r.ISP != "" {
		fmt.Fprintf(f.w, "ASN / ISP: %s %s\n", r.ASN, r.ISP)
	}
	if loc := formatLocation(r); loc != "" {
		fmt.Fprintf(f.w, "Location:  %s\n", loc)
	}
	fmt.Fprintf(f.w, "Category:  %s (native: %s)\n", valueOrDash(r.Purity.Category), valueOrDash(r.Purity.NativeStatus))
	fmt.Fprintf(f.w, "Purity:    %d%% (%s) | risk: %d%%\n", r.Purity.PurityPercent, valueOrDash(r.Purity.Tier), r.Purity.RiskPercent)
	if len(r.RDNS) > 0 {
		tag := ""
		if r.RDNSHosting {
			tag = f.paint("33", " [hosting PTR]")
		}
		fmt.Fprintf(f.w, "rDNS:      %s%s\n", strings.Join(r.RDNS, ", "), tag)
	}
	fmt.Fprintf(f.w, "Risks:     %s\n", formatRisks(r))
	if len(ai) > 0 {
		fmt.Fprintln(f.w, "AI Checks:")
		for _, a := range ai {
			mark := f.paint("32", "OK")
			if !a.OK {
				mark = f.paint("31", a.Status)
			}
			fmt.Fprintf(f.w, "  - %-15s %-18s %4d ms  (%s)\n", a.Label, mark, a.LatencyMs, a.Detail)
		}
	}
	fmt.Fprintln(f.w, "Tools:     https://www.anbolink.com/tools/ip-lookup")
	return nil
}

func (f *formatter) printScanReport(rep *ipcheck.ScanReport) error {
	if f.format == "json" || f.format == "jsonl" {
		return f.encodeJSON(rep)
	}
	fmt.Fprintln(f.w, "Direct Baseline:")
	if rep.Direct != nil {
		fmt.Fprintf(f.w, "  %s %s (%s, %d%%)\n",
			rep.Direct.IP, f.gradeBadge(rep.Direct.Grade),
			valueOrDash(rep.Direct.Purity.Category), rep.Direct.Purity.PurityPercent)
	} else {
		fmt.Fprintf(f.w, "  unavailable (%s)\n", rep.DirectError)
	}

	fmt.Fprintf(f.w, "\nDetected Local Proxies: %d\n", len(rep.Proxies))
	for _, p := range rep.Proxies {
		if !p.OK {
			fmt.Fprintf(f.w, "  %-24s %-28s %s\n", p.Label, p.Proxy, f.paint("31", "FAIL: "+p.Error))
			continue
		}
		leak := ""
		if p.LeakedDirectIP {
			leak = f.paint("33", " [SAME AS DIRECT]")
		}
		fmt.Fprintf(f.w, "  %-24s %-28s %4d ms -> %s %s%s\n",
			p.Label, p.Proxy, p.LatencyMs, p.Report.IP, f.gradeBadge(p.Report.Grade), leak)
	}
	return nil
}

func (f *formatter) printBatch(items []ipcheck.BatchItem, summary ipcheck.BatchSummary) error {
	switch f.format {
	case "json":
		return f.encodeJSON(struct {
			Summary ipcheck.BatchSummary `json:"summary"`
			Items   []ipcheck.BatchItem  `json:"items"`
		}{Summary: summary, Items: items})
	case "jsonl":
		enc := json.NewEncoder(f.w)
		for _, it := range items {
			if err := enc.Encode(it); err != nil {
				return err
			}
		}
		return nil
	case "csv":
		return f.writeBatchCSV(items)
	default:
		return f.writeBatchTable(items, summary)
	}
}

func (f *formatter) writeBatchTable(items []ipcheck.BatchItem, summary ipcheck.BatchSummary) error {
	fmt.Fprintf(f.w, "%-36s %-5s %-16s %-12s %-5s %-7s %s\n", "TARGET", "OK", "EXIT IP", "CATEGORY", "GRADE", "PURITY", "LATENCY")
	for _, it := range items {
		if !it.OK {
			fmt.Fprintf(f.w, "%-36s %-5s %-16s %-12s %-5s %-7s %s\n",
				truncate(it.Input, 36), f.paint("31", "FAIL"), "-", "-", "-", "-", truncate(it.Error, 32))
			continue
		}
		ipStr, cat, grade, purity := "-", "-", "-", "-"
		if it.Report != nil {
			ipStr = it.Report.IP
			cat = valueOrDash(it.Report.Purity.Category)
			grade = it.Report.Grade
			purity = fmt.Sprintf("%d%%", it.Report.Purity.PurityPercent)
		}
		fmt.Fprintf(f.w, "%-36s %-5s %-16s %-12s %-5s %-7s %d ms\n",
			truncate(it.Input, 36), f.paint("32", "OK"), ipStr, cat, grade, purity, it.LatencyMs)
	}
	fmt.Fprintf(f.w, "\nSummary: alive %d/%d | residential %d | datacenter %d | P50 %d ms | P95 %d ms | elapsed %d ms\n",
		summary.Alive, summary.Total, summary.Residential, summary.Datacenter,
		summary.P50LatencyMs, summary.P95LatencyMs, summary.DurationMs)
	return nil
}

func (f *formatter) writeBatchCSV(items []ipcheck.BatchItem) error {
	cw := csv.NewWriter(f.w)
	_ = cw.Write([]string{"input", "kind", "ok", "protocol", "latency_ms", "ip", "asn", "isp", "country", "category", "native", "grade", "purity", "risk", "rdns_hosting", "error"})
	for _, it := range items {
		row := []string{
			it.Input,
			it.Kind,
			strconv.FormatBool(it.OK),
			it.Protocol,
			strconv.FormatInt(it.LatencyMs, 10),
		}
		if it.Report != nil {
			row = append(row,
				it.Report.IP,
				it.Report.ASN,
				it.Report.ISP,
				it.Report.CountryCode,
				it.Report.Purity.Category,
				it.Report.Purity.NativeStatus,
				it.Report.Grade,
				strconv.Itoa(it.Report.Purity.PurityPercent),
				strconv.Itoa(it.Report.Purity.RiskPercent),
				strconv.FormatBool(it.Report.RDNSHosting),
			)
		} else {
			row = append(row, "", "", "", "", "", "", "", "", "", "")
		}
		row = append(row, it.Error)
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func formatTimings(t ipcheck.Timings) string {
	var parts []string
	if t.DNSLookupMs > 0 {
		parts = append(parts, fmt.Sprintf("dns=%dms", t.DNSLookupMs))
	}
	parts = append(parts, fmt.Sprintf("tcp=%dms", t.TCPConnectMs))
	if t.ProxyHandshakeMs > 0 {
		parts = append(parts, fmt.Sprintf("proxy=%dms", t.ProxyHandshakeMs))
	}
	if t.TLSHandshakeMs > 0 {
		parts = append(parts, fmt.Sprintf("tls=%dms", t.TLSHandshakeMs))
	}
	parts = append(parts, fmt.Sprintf("ttfb=%dms", t.TTFBMs))
	parts = append(parts, fmt.Sprintf("total=%dms", t.TotalMs))
	return strings.Join(parts, " | ")
}

func formatLocation(r *ipcheck.Report) string {
	parts := make([]string, 0, 3)
	if r.City != "" {
		parts = append(parts, r.City)
	}
	if r.Region != "" {
		parts = append(parts, r.Region)
	}
	if r.CountryCode != "" {
		parts = append(parts, r.CountryCode)
	} else if r.Country != "" {
		parts = append(parts, r.Country)
	}
	return strings.Join(parts, ", ")
}

func formatRisks(r *ipcheck.Report) string {
	var flags []string
	if r.Security.IsDatacenter {
		flags = append(flags, "datacenter")
	}
	if r.Security.IsVPN {
		flags = append(flags, "vpn")
	}
	if r.Security.IsProxy {
		flags = append(flags, "proxy")
	}
	if r.Security.IsTor {
		flags = append(flags, "tor")
	}
	if r.Security.IsResidentialProxy {
		flags = append(flags, "residential-proxy")
	}
	if r.IsAbuser {
		flags = append(flags, "abuser")
	}
	if len(flags) == 0 {
		return "none"
	}
	return strings.Join(flags, ", ")
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}
