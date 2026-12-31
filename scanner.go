package ipcheck

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

const defaultPortProbeTimeout = 250 * time.Millisecond

// LocalPortSpec describes a common local proxy port to inspect during scanning.
type LocalPortSpec struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	App      string `json:"app"`
}

// ScannedProxy records the result of checking an active local proxy port or
// environment proxy variable, including whether it leaks the direct egress IP.
type ScannedProxy struct {
	Label          string  `json:"label"`
	Proxy          string  `json:"proxy"`
	Protocol       string  `json:"protocol"`
	OK             bool    `json:"ok"`
	LatencyMs      int64   `json:"latencyMs,omitempty"`
	LeakedDirectIP bool    `json:"leakedDirectIp"`
	Report         *Report `json:"report,omitempty"`
	Error          string  `json:"error,omitempty"`
}

// ScanReport summarizes the direct baseline and all detected local proxies.
type ScanReport struct {
	Direct        *Report         `json:"direct,omitempty"`
	DirectError   string          `json:"directError,omitempty"`
	DetectedPorts []LocalPortSpec `json:"detectedPorts"`
	Proxies       []ScannedProxy  `json:"proxies"`
}

// DefaultLocalPorts lists common desktop proxy client ports scanned by ScanLocalProxies.
var DefaultLocalPorts = []LocalPortSpec{
	{Port: 7890, Protocol: "http", App: "Clash / Mihomo"},
	{Port: 7891, Protocol: "socks5", App: "Clash SOCKS5"},
	{Port: 7897, Protocol: "http", App: "Clash Verge"},
	{Port: 10808, Protocol: "socks5", App: "v2rayN / Xray"},
	{Port: 10809, Protocol: "http", App: "v2rayN HTTP"},
	{Port: 2080, Protocol: "socks5", App: "sing-box / Nekoray"},
	{Port: 6152, Protocol: "http", App: "Surge HTTP"},
	{Port: 6153, Protocol: "socks5", App: "Surge SOCKS5"},
	{Port: 1080, Protocol: "socks5", App: "Local SOCKS5"},
	{Port: 1087, Protocol: "http", App: "ShadowsocksX-NG"},
	{Port: 8080, Protocol: "http", App: "Local HTTP Proxy"},
}

type scanTarget struct {
	label string
	spec  string
}

// ScanLocalProxies concurrently probes common local proxy ports on host
// (defaulting to 127.0.0.1), checks any configured proxy environment variable,
// and compares each egress IP against the direct baseline.
func (c *Client) ScanLocalProxies(ctx context.Context, host string, ports []LocalPortSpec) (*ScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if len(ports) == 0 {
		ports = DefaultLocalPorts
	}

	openPorts := probeOpenPorts(ctx, host, ports)
	targets := buildScanTargets(host, openPorts)
	report := &ScanReport{
		DetectedPorts: openPorts,
		Proxies:       make([]ScannedProxy, len(targets)),
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		direct, err := c.CheckSelf(ctx)
		if err != nil {
			report.DirectError = err.Error()
			return
		}
		report.Direct = direct
	}()

	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t scanTarget) {
			defer wg.Done()
			sp := ScannedProxy{Label: t.label, Proxy: RedactProxyURL(t.spec)}
			res, err := c.CheckProxy(ctx, t.spec)
			if err != nil {
				sp.Error = err.Error()
				report.Proxies[idx] = sp
				return
			}
			sp.OK = true
			sp.Protocol = res.Protocol
			sp.LatencyMs = res.LatencyMs
			sp.Report = res.Report
			report.Proxies[idx] = sp
		}(i, tgt)
	}
	wg.Wait()

	markDirectIPLeaks(report)
	return report, nil
}

func probeOpenPorts(ctx context.Context, host string, ports []LocalPortSpec) []LocalPortSpec {
	open := make([]bool, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(idx int, spec LocalPortSpec) {
			defer wg.Done()
			addr := net.JoinHostPort(host, strconv.Itoa(spec.Port))
			pctx, cancel := context.WithTimeout(ctx, defaultPortProbeTimeout)
			defer cancel()
			var d net.Dialer
			conn, err := d.DialContext(pctx, "tcp", addr)
			if err == nil {
				_ = conn.Close()
				open[idx] = true
			}
		}(i, p)
	}
	wg.Wait()

	var detected []LocalPortSpec
	for i, isOpen := range open {
		if isOpen {
			detected = append(detected, ports[i])
		}
	}
	return detected
}

func buildScanTargets(host string, openPorts []LocalPortSpec) []scanTarget {
	targets := make([]scanTarget, 0, len(openPorts)+1)
	seen := make(map[string]bool)
	for _, p := range openPorts {
		spec := fmt.Sprintf("%s://%s", p.Protocol, net.JoinHostPort(host, strconv.Itoa(p.Port)))
		label := fmt.Sprintf("%s (:%d)", p.App, p.Port)
		targets = append(targets, scanTarget{label: label, spec: spec})
		seen[net.JoinHostPort(host, strconv.Itoa(p.Port))] = true
	}

	if envName, envVal := DetectEnvProxy(); envVal != "" {
		if u, err := parseProxyURL(envVal); err == nil && !seen[u.Host] {
			targets = append(targets, scanTarget{label: "$" + envName, spec: envVal})
		}
	}
	return targets
}

func markDirectIPLeaks(report *ScanReport) {
	if report.Direct == nil || report.Direct.IP == "" {
		return
	}
	for i := range report.Proxies {
		p := &report.Proxies[i]
		if p.OK && p.Report != nil && p.Report.IP == report.Direct.IP {
			p.LeakedDirectIP = true
		}
	}
}
