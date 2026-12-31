// Command ipcheck inspects exit IP metadata, ASN/ISP classification, purity
// scores, and HTTP/HTTPS/SOCKS5 proxy connectivity using zero external
// dependencies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/anbolink/ipcheck"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("ipcheck", flag.ContinueOnError)
	ipFlag := fs.String("ip", "", "Target IPv4 or IPv6 address to inspect")
	proxyFlag := fs.String("proxy", "", "Proxy URL (http/https/socks5/socks5h or host:port:user:pass)")
	jsonOut := fs.Bool("json", false, "Output formatted JSON")
	timeout := fs.Duration("timeout", ipcheck.DefaultTimeout, "Request timeout")
	endpoint := fs.String("endpoint", ipcheck.DefaultEndpoint, "Custom JSON lookup endpoint URL")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("ipcheck %s\n", ipcheck.Version)
		return 0
	}

	targetIP, targetProxy := resolveTargets(*ipFlag, *proxyFlag, fs.Args())
	if targetIP != "" && targetProxy != "" {
		fmt.Fprintln(os.Stderr, "error: specify either -ip or -proxy, not both")
		return 2
	}

	client := ipcheck.NewClient(
		ipcheck.WithEndpoint(*endpoint),
		ipcheck.WithTimeout(*timeout),
	)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if targetProxy != "" {
		res, err := client.CheckProxy(ctx, targetProxy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if *jsonOut {
			return printJSON(res)
		}
		printProxyResult(res)
		return 0
	}

	var (
		report *ipcheck.Report
		err    error
	)
	if targetIP != "" {
		report, err = client.CheckIP(ctx, targetIP)
	} else {
		report, err = client.CheckSelf(ctx)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		return printJSON(report)
	}
	printReport(report)
	return 0
}

func resolveTargets(ipFlag, proxyFlag string, positional []string) (string, string) {
	if ipFlag != "" || proxyFlag != "" || len(positional) == 0 {
		return ipFlag, proxyFlag
	}
	arg := strings.TrimSpace(positional[0])
	if strings.Contains(arg, "://") {
		return "", arg
	}
	if net.ParseIP(arg) != nil {
		return arg, ""
	}
	if strings.Contains(arg, ":") {
		return "", arg
	}
	return arg, ""
}

func printJSON(v any) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "error: encode JSON: %v\n", err)
		return 1
	}
	return 0
}

func printProxyResult(res *ipcheck.ProxyResult) {
	fmt.Printf("Proxy:     %s (%s)\n", res.Proxy, res.Protocol)
	fmt.Printf("Latency:   %d ms\n", res.LatencyMs)
	printReport(res.Report)
}

func printReport(r *ipcheck.Report) {
	fmt.Printf("IP:        %s\n", r.IP)
	if r.ASN != "" || r.ISP != "" {
		fmt.Printf("ASN / ISP: %s %s\n", r.ASN, r.ISP)
	}
	if loc := formatLocation(r); loc != "" {
		fmt.Printf("Location:  %s\n", loc)
	}
	fmt.Printf("Category:  %s (native: %s)\n", valueOrDash(r.Purity.Category), valueOrDash(r.Purity.NativeStatus))
	fmt.Printf("Purity:    %d%% (%s)\n", r.Purity.PurityPercent, valueOrDash(r.Purity.Tier))
	fmt.Printf("Risks:     %s\n", formatRisks(r))
	fmt.Printf("Checked:   https://www.anbolink.com/tools/ip-lookup\n")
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

var _ = time.Second
