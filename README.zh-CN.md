# ipcheck

**高并发、零依赖的 Go 开源库与单文件命令行工具：支持代理池批量筛查、出口 IP / ASN 检测、四段握手延迟拆解、rDNS 反查、AI 平台可达性实测与本机端口扫描。**

<p>
  <a href="https://pkg.go.dev/github.com/anbolink/ipcheck"><img src="https://pkg.go.dev/badge/github.com/anbolink/ipcheck.svg" alt="Go Reference" /></a>
  <a href="https://goreportcard.com/report/github.com/anbolink/ipcheck"><img src="https://goreportcard.com/badge/github.com/anbolink/ipcheck" alt="Go Report Card" /></a>
  <a href="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml"><img src="https://github.com/anbolink/ipcheck/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/anbolink/ipcheck/releases"><img src="https://img.shields.io/github/v/release/anbolink/ipcheck?style=flat-square&color=0581FA" alt="GitHub Release" /></a>
  <img src="https://img.shields.io/badge/go-%3E%3D1.21-00ADD8?style=flat-square" alt="Go >= 1.21" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square" alt="MIT License" />
</p>

[English](./README.md) | **简体中文** · [在线网络工具](https://www.anbolink.com/zh/tools) · [独享住宅 IP](https://www.anbolink.com/zh/residential-ip)

---

## 横向能力对比

| 核心能力 | `ipcheck` (Go) | `curl` + `jq` | `ipinfo` CLI | 临时 Python 脚本 |
|---|:---:|:---:|:---:|:---:|
| 零运行时依赖 / 静态单文件二进制 | **支持** | 部分 | 支持 | 否 |
| 高并发批量筛查代理池（`-f - -c 50`） | **支持 + P50/P95** | 手写脚本 | 否 | 需自写 |
| 四段耗时拆解（`TCP / Proxy / TLS / TTFB`） | **支持** | 手动拼参数 | 否 | 有限 |
| 本地 `rDNS (PTR)` 机房主机名核验 | **支持** | 需另调 `dig` | 否 | 需自写 |
| 离线 RFC / Bogon 地址段秒判（`-bogon`） | **支持** | 否 | 否 | `ipaddress` |
| 12 个 AI 平台真实可达性并发探测（`-ai`） | **支持** | 否 | 否 | 需自写 |
| 本机代理端口自发现与直连泄漏对比（`-scan`） | **支持** | 否 | 否 | 需自写 |
| CI 质量门禁退出码（`exit 3`） | **支持** | 手写 | 否 | 手写 |
| 代理密码自动脱敏（`***`） | **支持** | 否 | N/A | 手动 |

如需在 Claude / Cursor 中通过 MCP Server 调用，请配合使用姐妹项目 [`anbolink/proxy-check-cli`](https://github.com/anbolink/proxy-check-cli)。

---

## 安装

### 下载预编译单文件二进制（免装 Go 环境）

前往 [GitHub Releases](https://github.com/anbolink/ipcheck/releases) 下载对应平台压缩包（覆盖 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64`、`windows/arm64`，附 `SHA256SUMS.txt`）。

### 使用 `go install`

```bash
go install github.com/anbolink/ipcheck/cmd/ipcheck@latest
```

### 作为 Go SDK 引入

```bash
go get github.com/anbolink/ipcheck@latest
```

---

## CLI 常用场景

```bash
# 1. 高并发批量筛查代理池（仅保留存活且为住宅 IP，按延迟升序）
cat proxies.txt | ipcheck -f - -c 50 -only-alive -only-residential -sort

# 2. 导出 JSONL / CSV 供下游程序消费
ipcheck -f proxies.txt -c 30 -format jsonl > clean.jsonl
ipcheck -f proxies.txt -c 30 -format csv > report.csv

# 3. 测单条代理 + 四段耗时 + rDNS + AI 平台并发实测
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080 -ai
ipcheck -proxy 192.0.2.10:1080:alice:secret -ai-services all -format json

# 4. 扫描本机常用代理端口（Clash / v2rayN / sing-box / Surge）并检测是否与直连相同
ipcheck -scan

# 5. 纯离线识别 RFC / Bogon 地址段（零网络请求）
ipcheck -bogon 203.0.113.42

# 6. CI 质量门禁（不达标返回退出码 3）
ipcheck -proxy socks5://alice:secret@192.0.2.10:1080 -require-residential -min-purity 85 -max-risk 15
```

---

## 相关工具与资源

- **在线网络检测工具**：[anbolink.com/zh/tools](https://www.anbolink.com/zh/tools)
  - [IP 属性查询](https://www.anbolink.com/zh/tools/ip-lookup)
  - [SOCKS5 代理检测](https://www.anbolink.com/zh/tools/socks5-proxy-test)
  - [HTTP 代理检测](https://www.anbolink.com/zh/tools/http-proxy-test)
- **独享原生 / ISP 住宅 IP**：[anbolink.com/zh/residential-ip](https://www.anbolink.com/zh/residential-ip)
- **Node.js CLI 与 MCP Server**：[github.com/anbolink/proxy-check-cli](https://github.com/anbolink/proxy-check-cli)

## 许可证

[MIT](./LICENSE) © 2026 Anbo Technology LLC
