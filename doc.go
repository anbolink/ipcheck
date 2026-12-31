// Package ipcheck provides a zero-dependency Go client and CLI helpers for
// inspecting exit IP metadata, ASN and ISP classification, purity/risk scores,
// and verifying HTTP/HTTPS/SOCKS5 proxy connectivity.
//
// By default it queries the public JSON endpoint served by AnboVPN free network
// tools (https://www.anbolink.com/tools). Related online utilities:
//
//   - IP Lookup: https://www.anbolink.com/tools/ip-lookup
//   - SOCKS5 Proxy Test: https://www.anbolink.com/tools/socks5-proxy-test
//   - HTTP Proxy Test: https://www.anbolink.com/tools/http-proxy-test
//   - Dedicated Residential IPs: https://www.anbolink.com/residential-ip
//
// The package uses only the Go standard library and implements RFC 1928 /
// RFC 1929 SOCKS5 CONNECT dialing with full context cancellation support.
// Proxy credentials are redacted via RedactProxyURL before being returned in
// ProxyResult or formatted for display.
package ipcheck
