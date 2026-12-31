package ipcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultEndpoint is the default JSON IP intelligence endpoint.
	DefaultEndpoint = "https://www.anbolink.com/ip"

	// DefaultTimeout is the default HTTP request timeout.
	DefaultTimeout = 10 * time.Second

	// Version is the current package and CLI semantic version.
	Version = "0.2.0"

	defaultUserAgent = "anbolink-ipcheck/" + Version
	maxResponseBytes = 1 << 20 // 1 MiB safety limit
)

// Client performs IP lookup, proxy probing, rDNS enrichment, AI reachability
// checks, batch screening, and local proxy port scanning.
type Client struct {
	endpoint   string
	userAgent  string
	timeout    time.Duration
	enableRDNS bool
	httpClient *http.Client
	rdnsFunc   func(ctx context.Context, ip string) ([]string, bool)
	aiServices map[string]AIService
}

// Option customizes a Client created by NewClient.
type Option func(*Client)

// WithEndpoint overrides the default JSON lookup endpoint URL.
func WithEndpoint(endpoint string) Option {
	return func(c *Client) {
		if trimmed := strings.TrimSpace(endpoint); trimmed != "" {
			c.endpoint = trimmed
		}
	}
}

// WithTimeout sets the timeout used for direct and proxied requests.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithHTTPClient supplies a custom *http.Client for direct requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithUserAgent overrides the User-Agent header sent on lookup requests.
func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if trimmed := strings.TrimSpace(ua); trimmed != "" {
			c.userAgent = trimmed
		}
	}
}

// WithRDNS enables or disables reverse-DNS (PTR) enrichment for public IPs.
func WithRDNS(enabled bool) Option {
	return func(c *Client) {
		c.enableRDNS = enabled
	}
}

// NewClient creates a new IP check Client configured with optional overrides.
func NewClient(opts ...Option) *Client {
	c := &Client{
		endpoint:   DefaultEndpoint,
		userAgent:  defaultUserAgent,
		timeout:    DefaultTimeout,
		enableRDNS: true,
		rdnsFunc:   LookupRDNS,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: c.timeout}
	}
	return c
}

// CheckSelf queries metadata for the caller's current egress IP using DefaultEndpoint.
func CheckSelf(ctx context.Context) (*Report, error) {
	return NewClient().CheckSelf(ctx)
}

// CheckIP queries metadata for the specified IPv4 or IPv6 address using DefaultEndpoint.
func CheckIP(ctx context.Context, ip string) (*Report, error) {
	return NewClient().CheckIP(ctx, ip)
}

// CheckProxy probes the specified HTTP/HTTPS/SOCKS5 proxy using DefaultEndpoint.
func CheckProxy(ctx context.Context, proxySpec string) (*ProxyResult, error) {
	return NewClient().CheckProxy(ctx, proxySpec)
}

// CheckSelf queries metadata for the caller's current egress IP address.
func (c *Client) CheckSelf(ctx context.Context) (*Report, error) {
	targetURL, err := c.buildURL("")
	if err != nil {
		return nil, err
	}
	rep, _, err := c.fetchReport(ctx, c.httpClient, targetURL)
	return rep, err
}

// CheckIP queries metadata for a specific IPv4 or IPv6 address.
func (c *Client) CheckIP(ctx context.Context, ip string) (*Report, error) {
	cleaned := strings.TrimSpace(ip)
	if net.ParseIP(cleaned) == nil {
		return nil, fmt.Errorf("invalid IP address %q", ip)
	}
	targetURL, err := c.buildURL(cleaned)
	if err != nil {
		return nil, err
	}
	rep, _, err := c.fetchReport(ctx, c.httpClient, targetURL)
	return rep, err
}

// CheckProxy verifies connectivity through an HTTP, HTTPS, SOCKS5, or SOCKS5H
// proxy (or host:port:user:pass shorthand) and returns the redacted proxy URL,
// phase timings, and observed exit IP Report.
func (c *Client) CheckProxy(ctx context.Context, proxySpec string) (*ProxyResult, error) {
	proxyURL, err := parseProxyURL(proxySpec)
	if err != nil {
		return nil, err
	}
	targetURL, err := c.buildURL("")
	if err != nil {
		return nil, err
	}

	transport := newProxyTransport(proxyURL)
	defer transport.CloseIdleConnections()

	hc := &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
	}

	report, timings, err := c.fetchReport(ctx, hc, targetURL)
	if err != nil {
		return nil, err
	}
	return &ProxyResult{
		Proxy:     RedactProxyURL(proxySpec),
		Protocol:  proxyURL.Scheme,
		LatencyMs: timings.TotalMs,
		Timings:   timings,
		Report:    report,
	}, nil
}

func (c *Client) buildURL(ip string) (string, error) {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint URL %q: %w", c.endpoint, err)
	}
	q := u.Query()
	q.Set("format", "json")
	if ip != "" {
		q.Set("ip", ip)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *Client) fetchReport(ctx context.Context, hc *http.Client, targetURL string) (*Report, Timings, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tr := newTraceRecorder()
	reqCtx := withTraceRecorder(httptrace.WithClientTrace(ctx, tr.clientTrace()), tr)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, tr.snapshot(), fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := hc.Do(req)
	if err != nil {
		return nil, tr.snapshot(), fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, tr.snapshot(), fmt.Errorf("read response: %w", err)
	}
	timings := tr.snapshot()
	if resp.StatusCode != http.StatusOK {
		return nil, timings, fmt.Errorf("unexpected HTTP status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var report Report
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, timings, fmt.Errorf("decode JSON response: %w", err)
	}
	if report.IP == "" {
		return nil, timings, errors.New("response payload did not include an ip field")
	}

	c.enrichReport(ctx, &report)
	return &report, timings, nil
}

func (c *Client) enrichReport(ctx context.Context, report *Report) {
	addrInfo := ClassifyAddr(report.IP)
	report.AddrScope = addrInfo.Scope
	if c.enableRDNS && c.rdnsFunc != nil && addrInfo.Valid && !addrInfo.IsBogon {
		names, hosting := c.rdnsFunc(ctx, report.IP)
		report.RDNS = names
		report.RDNSHosting = hosting
	}
	report.Grade = report.ComputeGrade()
}
