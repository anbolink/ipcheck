# ipcheck

**High-concurrency, zero-dependency Go library and single-binary CLI for proxy pool screening, exit IP / ASN inspection, phase timings, rDNS checks, and AI platform reachability.**

<p>
  <a href="https://pkg.go.dev/github.com/anbolink/ipcheck"><img src="https://pkg.go.dev/badge/github.com/anbolink/ipcheck.svg" alt="Go Reference" /></a>
  <a href="https://goreportcard.com/report/github.com/anbolink/ipcheck"><img src="https://goreportcard.com/badge/github.com/anbolink/ipcheck" alt="Go Report Card" /></a>
  <a href="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml"><img src="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/anbolink/ipcheck/releases"><img src="https://img.shields.io/github/v/release/anbolink/ipcheck?style=flat-square&color=0581FA" alt="GitHub Release" /></a>
  <img src="https://img.shields.io/badge/go-%3E%3D1.21-00ADD8?style=flat-square" alt="Go >= 1.21" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square" alt="MIT License" />
</p>

**English** | [简体中文](./README.zh-CN.md) · [Online Network Tools](https://www.anbolink.com/tools) · [Dedicated Residential IPs](https://www.anbolink.com/residential-ip)

---

## Why `ipcheck`?

| Capability | `ipcheck` (Go) | `curl` + `jq` | `ipinfo` CLI | Ad-hoc Python Script |
|---|:---:|:---:|:---:|:---:|
| Zero runtime deps / single static binary | **Yes** | Partial | Yes | No |
| Concurrent proxy pool screening (`-f - -c 50`) | **Yes + P50/P95** | Manual | No | Extra code |
| Phase timings (`TCP / Proxy / TLS / TTFB`) | **Yes** | Manual format | No | Limited |
| Local `rDNS (PTR)` hosting spoof detection | **Yes** | Extra `dig` | No | Extra code |
| Offline RFC / Bogon classification (`-bogon`) | **Yes** | No | No | `ipaddress` |
| Live AI reachability probes (`-ai`, 12 services) | **Yes** | No | No | Extra code |
| Local proxy port scanner & leak check (`-scan`) | **Yes** | No | No | Extra code |
| CI quality gate exit code (`exit 3`) | **Yes** | Custom | No | Custom |
| Built-in password redaction (`***`) | **Yes** | No | N/A | Manual |

Looking for a Node.js CLI with an MCP Server for Claude / Cursor? See sister project [`anbolink/proxy-check-cli`](https://github.com/anbolink/proxy-check-cli).

---

## Install

### Pre-built single binary (no Go required)

Download the archive for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, or `windows/arm64` from [GitHub Releases](https://github.com/anbolink/ipcheck/releases) (verified with `SHA256SUMS.txt`).

### Via `go install`

```bash
go install github.com/anbolink/ipcheck/cmd/ipcheck@latest
```

### As a Go SDK

```bash
go get github.com/anbolink/ipcheck@latest
```

---

## CLI Examples

### 1. Screen a proxy pool concurrently from `stdin` or file

```bash
cat proxies.txt | ipcheck -f - -c 50 -only-alive -only-residential -sort
ipcheck -f proxies.txt -c 30 -format jsonl > clean.jsonl
ipcheck -f proxies.txt -c 30 -format csv > report.csv
```

Example output (RFC 5737 documentation IPs):

```text
TARGET                               OK    EXIT IP          CATEGORY     GRADE PURITY  LATENCY
socks5://alice:***@192.0.2.10:1080   OK    203.0.113.42     residential  [S]   98%     142 ms
http://bob:***@192.0.2.11:8080       OK    203.0.113.43     isp          [A]   91%     188 ms

Summary: alive 2/3 | residential 2 | datacenter 0 | P50 142 ms | P95 188 ms | elapsed 210 ms
```

### 2. Inspect a proxy with phase timings, rDNS, and live AI probes

```bash
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080 -ai
ipcheck -proxy 192.0.2.10:1080:alice:secret -ai-services all -format json
```

Supported AI/developer services: `openai`, `chatgpt`, `claude`, `claude-web`, `gemini`, `grok`, `perplexity`, `copilot`, `cursor`, `openrouter`, `groq`, `github`.

### 3. Scan local desktop proxy ports for direct-IP leaks

```bash
ipcheck -scan
```

### 4. Offline RFC / Bogon classification (zero network requests)

```bash
ipcheck -bogon 203.0.113.42
```

### 5. CI quality gate (exits `3` when policy fails)

```bash
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080 -require-residential -min-purity 85 -max-risk 15
```

---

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

	// Single proxy check with phase timings & redacted credentials
	res, err := client.CheckProxy(ctx, "socks5://alice:secret@192.0.2.10:1080")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s -> %s %s (%dms, tcp=%dms, tls=%dms)\n",
		res.Proxy, res.Report.IP, res.Report.Grade, res.Timings.TotalMs, res.Timings.TCPConnectMs, res.Timings.TLSHandshakeMs)

	// Concurrent batch screening
	items, summary := client.CheckBatch(ctx, []string{"203.0.113.42", "198.51.100.18"}, ipcheck.BatchOptions{
		Concurrency:   10,
		OnlyAlive:     true,
		SortByLatency: true,
	})
	fmt.Printf("Alive: %d/%d | P50: %dms | Items: %d\n", summary.Alive, summary.Total, summary.P50LatencyMs, len(items))
}
```

---

## Related Tools & Resources

- **Browser-Based Network Tools**: [anbolink.com/tools](https://www.anbolink.com/tools)
  - [IP Lookup](https://www.anbolink.com/tools/ip-lookup)
  - [SOCKS5 Proxy Test](https://www.anbolink.com/tools/socks5-proxy-test)
  - [HTTP Proxy Test](https://www.anbolink.com/tools/http-proxy-test)
- **Dedicated Native & ISP Residential IPs**: [anbolink.com/residential-ip](https://www.anbolink.com/residential-ip)
- **Node.js CLI & MCP Server**: [github.com/anbolink/proxy-check-cli](https://github.com/anbolink/proxy-check-cli)

## License

[MIT](./LICENSE) © 2026 Anbo Technology LLC
