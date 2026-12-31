# ipcheck

**Zero-dependency Go library and CLI for inspecting exit IP metadata, ASN / ISP classification, purity scores, and HTTP/HTTPS/SOCKS5 proxy connectivity.**

<p>
  <a href="https://pkg.go.dev/github.com/anbolink/ipcheck"><img src="https://pkg.go.dev/badge/github.com/anbolink/ipcheck.svg" alt="Go Reference" /></a>
  <a href="https://goreportcard.com/report/github.com/anbolink/ipcheck"><img src="https://goreportcard.com/badge/github.com/anbolink/ipcheck" alt="Go Report Card" /></a>
  <a href="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml"><img src="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/go-%3E%3D1.21-00ADD8?style=flat-square" alt="Go >= 1.21" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square" alt="MIT License" />
</p>

**English** | [简体中文](./README.zh-CN.md) · [Online Network Tools](https://www.anbolink.com/tools) · [Dedicated Residential IPs](https://www.anbolink.com/residential-ip)

---

## Features

- **Zero external dependencies** — Built strictly on the Go standard library (`go 1.21+`).
- **IP & ASN intelligence** — Queries exit IP, ASN, ISP, location, timezone, security flags (`isDatacenter`, `isVpn`, `isProxy`, `isTor`, `isResidentialProxy`, `isAbuser`), and purity/risk scoring (`schemaRev: 3`).
- **Built-in SOCKS5 & HTTP proxy probing** — Pure-stdlib RFC 1928 / RFC 1929 SOCKS5 CONNECT dialer (no-auth and username/password) plus `http://` / `https://` proxy support with full `context.Context` cancellation.
- **Credential redaction** — Proxy passwords are always masked as `***` via `RedactProxyURL` before being returned or printed.
- **Clean Go SDK + CLI** — Import directly as a library or install the standalone `ipcheck` binary.

## Installation

### CLI binary

```bash
go install github.com/anbolink/ipcheck/cmd/ipcheck@latest
```

### Go module (SDK)

```bash
go get github.com/anbolink/ipcheck@latest
```

## CLI Usage

```bash
# Inspect your current exit IP
ipcheck

# Inspect a specific IPv4 or IPv6 address (RFC 5737 example IP)
ipcheck 203.0.113.42
ipcheck -ip 198.51.100.18 -json

# Probe an HTTP or SOCKS5 proxy (supports URL or host:port:user:pass shorthand)
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080
ipcheck -proxy 192.0.2.10:1080:alice:secret
ipcheck -proxy http://alice:secret@192.0.2.10:8080 -json

# Custom timeout or endpoint
ipcheck -timeout 5s -endpoint https://www.anbolink.com/ip
```

Example output (using RFC 5737 documentation IP `203.0.113.42`):

```text
Proxy:     socks5://alice:***@192.0.2.10:1080 (socks5)
Latency:   142 ms
IP:        203.0.113.42
ASN / ISP: AS64512 Example Residential Broadband
Location:  Test City, EX
Category:  residential (native: native)
Purity:    98% (clean)
Risks:     none
Checked:   https://www.anbolink.com/tools/ip-lookup
```

## Go SDK Usage

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/anbolink/ipcheck"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := ipcheck.NewClient()

	// Look up a specific IP address
	report, err := client.CheckIP(ctx, "203.0.113.42")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s | %s %s | residential=%v | purity=%d%%\n",
		report.IP, report.ASN, report.ISP, report.IsResidential(), report.Purity.PurityPercent)

	// Probe a SOCKS5 proxy (credentials are redacted in ProxyResult.Proxy)
	res, err := client.CheckProxy(ctx, "socks5://alice:secret@192.0.2.10:1080")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s -> %s (%d ms)\n", res.Proxy, res.Report.IP, res.LatencyMs)
}
```

## Related Tools & Resources

- **Browser-Based Network Tools**: [anbolink.com/tools](https://www.anbolink.com/tools)
  - [IP Lookup](https://www.anbolink.com/tools/ip-lookup)
  - [SOCKS5 Proxy Test](https://www.anbolink.com/tools/socks5-proxy-test)
  - [HTTP Proxy Test](https://www.anbolink.com/tools/http-proxy-test)
- **Dedicated Native & ISP Residential IPs**: [anbolink.com/residential-ip](https://www.anbolink.com/residential-ip)
- **Node.js CLI & MCP Server**: [github.com/anbolink/proxy-check-cli](https://github.com/anbolink/proxy-check-cli)

## License

[MIT](./LICENSE) © 2026 Anbo Technology LLC
