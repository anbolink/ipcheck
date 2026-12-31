package ipcheck

import (
	"net/netip"
	"strings"
)

// AddrInfo describes offline address-range classification for an IP address.
type AddrInfo struct {
	IP      string `json:"ip"`
	Valid   bool   `json:"valid"`
	IsIPv6  bool   `json:"isIpv6"`
	Scope   string `json:"scope"`
	RFC     string `json:"rfc,omitempty"`
	IsBogon bool   `json:"isBogon"`
}

type bogonRange struct {
	prefix netip.Prefix
	scope  string
	rfc    string
}

var bogonRanges = []bogonRange{
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified", "RFC 1122"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private", "RFC 1918"},
	{netip.MustParsePrefix("100.64.0.0/10"), "cgnat", "RFC 6598"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback", "RFC 1122"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link_local", "RFC 3927"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private", "RFC 1918"},
	{netip.MustParsePrefix("192.0.0.0/24"), "private", "RFC 6890"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation", "RFC 5737"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private", "RFC 1918"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmark", "RFC 2544"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation", "RFC 5737"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation", "RFC 5737"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast", "RFC 5771"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved", "RFC 1112"},
	{netip.MustParsePrefix("::/128"), "unspecified", "RFC 4291"},
	{netip.MustParsePrefix("::1/128"), "loopback", "RFC 4291"},
	{netip.MustParsePrefix("fc00::/7"), "private", "RFC 4193"},
	{netip.MustParsePrefix("fe80::/10"), "link_local", "RFC 4291"},
	{netip.MustParsePrefix("2001:db8::/32"), "documentation", "RFC 3849"},
	{netip.MustParsePrefix("ff00::/8"), "multicast", "RFC 4291"},
}

// ClassifyAddr performs offline IP address classification using net/netip
// with zero network requests. It detects private, loopback, link-local,
// CGNAT, documentation (RFC 5737 / RFC 3849), benchmark, and multicast ranges.
func ClassifyAddr(raw string) AddrInfo {
	cleaned := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return AddrInfo{IP: cleaned, Valid: false, Scope: "invalid", IsBogon: true}
	}
	addr = addr.Unmap()
	info := AddrInfo{
		IP:     addr.String(),
		Valid:  true,
		IsIPv6: addr.Is6(),
		Scope:  "global",
	}
	for _, br := range bogonRanges {
		if br.prefix.Contains(addr) {
			info.Scope = br.scope
			info.RFC = br.rfc
			info.IsBogon = true
			return info
		}
	}
	return info
}
