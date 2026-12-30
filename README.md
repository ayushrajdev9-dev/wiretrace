# wiretrace

[![CI](https://github.com/ayushrajdev9-dev/wiretrace/actions/workflows/ci.yml/badge.svg)](https://github.com/ayushrajdev9-dev/wiretrace/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#install)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Made by [Ayush Rajdev](https://github.com/ayushrajdev9-dev)** · Founder & CEO @ A2Cloud

**The Burp Suite / Charles Proxy built from scratch for AI coding agents — single static Go binary, zero external dependencies, native MCP server.**

When debugging APIs, OAuth flows, webhooks, or security issues, AI agents still spam blind `curl` guesses because traditional proxies are heavy GUI apps made for humans. `wiretrace` sits between your app and the wire, automatically redacts live secrets, flags passive security bugs in real time, and exposes compact, token-budgeted tools straight to Claude Code, Antigravity, Codex, or Cursor over stdio MCP.

## Why wiretrace?

- **Zero external dependencies** — pure Go stdlib, compiles to one static binary in ~1s
- **Forward & reverse HTTP proxy + `CONNECT` tunneling** with bounded body capture
- **Automatic secret redaction** — scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, Bearer tokens, JWTs, OpenAI/AWS/GitHub keys, and query secrets before anything reaches an LLM
- **Real-time passive security engine** — catches CORS wildcards with credentials, credentials in URLs, missing `HttpOnly`/`SameSite`/`CSP`, and 5xx stack-trace leaks
- **Native MCP server (`wiretrace mcp`)** — `traffic_list`, `traffic_get`, `traffic_diff`, `traffic_findings`, and `traffic_replay` with header/method/body mutation

## Install

```bash
git clone https://github.com/ayushrajdev9-dev/wiretrace.git
cd wiretrace
go build -o wiretrace ./cmd/wiretrace
```

## Quickstart

```bash
# Run the built-in self-contained demo (zero setup)
./wiretrace demo

# Reverse-proxy any local API
./wiretrace proxy --listen 127.0.0.1:8888 --target http://127.0.0.1:3000

# Forward-proxy mode (HTTP_PROXY=http://127.0.0.1:8888)
./wiretrace proxy --listen 127.0.0.1:8888

# Inspect, filter, diff, replay, and audit captured traffic
./wiretrace ls --status 4xx
./wiretrace get 12
./wiretrace diff 12 13
./wiretrace replay 12 -H "X-Debug: 1"
./wiretrace findings
```

## Connect to Claude Code / Antigravity / Cursor (MCP)

```json
{
  "mcpServers": {
    "wiretrace": {
      "command": "/path/to/wiretrace",
      "args": ["mcp"]
    }
  }
}
```

### MCP Tools

| Tool | Purpose |
| --- | --- |
| `traffic_list` | Token-budgeted summary rows with method/host/path/status filters |
| `traffic_get` | Full redacted headers, body, and passive security findings for one ID |
| `traffic_diff` | Header, status, latency, and response-size diff between two exchanges |
| `traffic_findings` | Aggregated passive security findings across the session |
| `traffic_replay` | Re-send a captured request with mutated method, headers, or body |

## Passive Security Rules

| Code | Severity | Detection |
| --- | --- | --- |
| `WT-SEC-001` | high | Sensitive credential (`api_key`, `token`, `secret`) in URL query string |
| `WT-SEC-002` | high | `Authorization` header sent over unencrypted remote HTTP |
| `WT-CORS-001` | high | `Access-Control-Allow-Origin: *` combined with `Allow-Credentials: true` |
| `WT-HDR-001` | low | Missing `X-Content-Type-Options: nosniff` |
| `WT-HDR-002` | medium | HTML response missing `Content-Security-Policy` |
| `WT-CK-001` | medium | `Set-Cookie` missing `HttpOnly` |
| `WT-CK-002` | low | `Set-Cookie` missing `SameSite` |
| `WT-ERR-001` | medium | 5xx response exposes stack trace or SQL error internals |

## License

MIT © [Ayush Rajdev](https://github.com/ayushrajdev9-dev)
