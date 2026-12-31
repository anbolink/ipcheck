// Package ipcheck provides a zero-dependency Go library and CLI for inspecting
// exit IP metadata, offline bogon/RFC range classification, reverse-DNS (PTR)
// hosting checks, phase-level proxy timings, concurrent batch proxy pool
// screening, AI platform reachability probes, and local proxy port scanning.
//
// By default it queries the public JSON endpoint served by AnboVPN free network
// tools (https://www.anbolink.com/tools). Related online utilities:
//
//   - IP Lookup: https://www.anbolink.com/tools/ip-lookup
//   - SOCKS5 Proxy Test: https://www.anbolink.com/tools/socks5-proxy-test
//   - HTTP Proxy Test: https://www.anbolink.com/tools/http-proxy-test
//   - Dedicated Residential IPs: https://www.anbolink.com/residential-ip
//
// Everything runs on the Go standard library (go 1.21+), including an RFC 1928 /
// RFC 1929 SOCKS5 CONNECT dialer with context cancellation and credential
// redaction via RedactProxyURL.
package ipcheck
