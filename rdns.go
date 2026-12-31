package ipcheck

import (
	"context"
	"net"
	"strings"
	"time"
)

const defaultRDNSTimeout = 1500 * time.Millisecond

var hostingPTRKeywords = []string{
	"amazonaws.com",
	"googleusercontent.com",
	"cloudapp.azure.com",
	"digitalocean",
	"vultr",
	"hetzner",
	"ovh.",
	"linode",
	"contabo",
	"choopa",
	"m247",
	"leaseweb",
	"scaleway",
	"cloudflare",
	"oraclecloud",
	"aliyuncs",
	"myqcloud",
	"datacamp",
}

// IsHostingPTR reports whether any reverse-DNS hostname matches common cloud
// or datacenter hosting patterns.
func IsHostingPTR(hostnames []string) bool {
	for _, h := range hostnames {
		lower := strings.ToLower(strings.TrimSpace(h))
		for _, kw := range hostingPTRKeywords {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}

// LookupRDNS performs a bounded reverse-DNS (PTR) lookup for ip and reports
// normalized hostnames alongside whether any hostname resembles a datacenter.
// Lookup failures return empty results without an error.
func LookupRDNS(ctx context.Context, ip string) ([]string, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithTimeout(ctx, defaultRDNSTimeout)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(rctx, strings.TrimSpace(ip))
	if err != nil || len(names) == 0 {
		return nil, false
	}
	cleaned := make([]string, 0, len(names))
	for _, n := range names {
		h := strings.TrimSuffix(strings.TrimSpace(n), ".")
		if h != "" {
			cleaned = append(cleaned, h)
		}
	}
	if len(cleaned) == 0 {
		return nil, false
	}
	return cleaned, IsHostingPTR(cleaned)
}
