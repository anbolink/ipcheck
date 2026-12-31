# ipcheck

**零依赖 Go 开源库与命令行工具，用于检测出口 IP 属性、ASN / ISP 归属、纯净度评分，以及验证 HTTP/HTTPS/SOCKS5 代理连通性。**

<p>
  <a href="https://pkg.go.dev/github.com/anbolink/ipcheck"><img src="https://pkg.go.dev/badge/github.com/anbolink/ipcheck.svg" alt="Go Reference" /></a>
  <a href="https://goreportcard.com/report/github.com/anbolink/ipcheck"><img src="https://goreportcard.com/badge/github.com/anbolink/ipcheck" alt="Go Report Card" /></a>
  <a href="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml"><img src="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/go-%3E%3D1.21-00ADD8?style=flat-square" alt="Go >= 1.21" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square" alt="MIT License" />
</p>

[English](./README.md) | **简体中文** · [在线网络工具](https://www.anbolink.com/zh/tools) · [独享住宅 IP](https://www.anbolink.com/zh/residential-ip)

---

## 核心特性

- **零第三方依赖**：纯 Go 标准库实现（`go 1.21+`）。
- **IP 与 ASN 智能解析**：查询出口 IP、ASN、ISP、地理位置、时区、安全风险标记（`isDatacenter`、`isVpn`、`isProxy`、`isTor`、`isResidentialProxy`、`isAbuser`）与纯净度评分（`schemaRev: 3`）。
- **内置 SOCKS5 / HTTP 代理探测**：标准库实现 RFC 1928 / RFC 1929 SOCKS5 CONNECT 拨号（支持无认证与用户名/密码认证），并支持 `http://` / `https://` 代理与 `context.Context` 超时取消。
- **凭据自动脱敏**：`RedactProxyURL` 会在输出与返回结果中将代理密码统一掩码为 `***`，避免凭据泄露。
- **SDK + CLI 一体**：既可作为 Go module 嵌入项目，也可直接安装独立命令行工具。

## 安装

### 安装命令行工具

```bash
go install github.com/anbolink/ipcheck/cmd/ipcheck@latest
```

### 作为 Go 库引入

```bash
go get github.com/anbolink/ipcheck@latest
```

## CLI 用法

```bash
# 查看当前出口 IP 属性
ipcheck

# 查询指定 IPv4 或 IPv6 地址（RFC 5737 示例 IP）
ipcheck 203.0.113.42
ipcheck -ip 198.51.100.18 -json

# 探测 HTTP 或 SOCKS5 代理（支持 URL 或 host:port:user:pass 简写）
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080
ipcheck -proxy 192.0.2.10:1080:alice:secret
ipcheck -proxy http://alice:secret@192.0.2.10:8080 -json

# 自定义超时或接口地址
ipcheck -timeout 5s -endpoint https://www.anbolink.com/ip
```

## Go SDK 示例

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

	report, err := client.CheckIP(ctx, "203.0.113.42")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s | %s %s | residential=%v | purity=%d%%\n",
		report.IP, report.ASN, report.ISP, report.IsResidential(), report.Purity.PurityPercent)

	res, err := client.CheckProxy(ctx, "socks5://alice:secret@192.0.2.10:1080")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s -> %s (%d ms)\n", res.Proxy, res.Report.IP, res.LatencyMs)
}
```

## 相关工具与资源

- **在线网络检测工具**：[anbolink.com/zh/tools](https://www.anbolink.com/zh/tools)
  - [IP 属性查询](https://www.anbolink.com/zh/tools/ip-lookup)
  - [SOCKS5 代理检测](https://www.anbolink.com/zh/tools/socks5-proxy-test)
  - [HTTP 代理检测](https://www.anbolink.com/zh/tools/http-proxy-test)
- **独享原生 / ISP 住宅 IP**：[anbolink.com/zh/residential-ip](https://www.anbolink.com/zh/residential-ip)
- **Node.js CLI 与 MCP Server**：[github.com/anbolink/proxy-check-cli](https://github.com/anbolink/proxy-check-cli)

## 许可证

[MIT](./LICENSE) © 2026 Anbo Technology LLC
