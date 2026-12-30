# wiretrace

[![CI](https://github.com/ayushrajdev9-dev/wiretrace/actions/workflows/ci.yml/badge.svg)](https://github.com/ayushrajdev9-dev/wiretrace/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#install)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Made by [Ayush Rajdev](https://github.com/ayushrajdev9-dev)** · Founder & CEO @ A2Cloud

**`wiretrace` is an agent-native HTTP/HTTPS traffic proxy, secret-redacted request recorder, passive security auditor, and Model Context Protocol (MCP) server built in pure Go with zero external dependencies.**

A lightweight CLI alternative to Burp Suite and Charles Proxy built specifically for **AI coding agents** (Claude Code, Google Antigravity, OpenAI Codex CLI, Cursor) and **AppSec engineers**. Instead of spamming blind `curl` commands or leaking raw API keys into LLM context windows, route traffic through `wiretrace` to capture, redact, audit, diff, and replay requests over a token-budgeted stdio MCP server.

## Table of Contents

- [Why wiretrace?](#why-wiretrace)
- [Comparison](#comparison)
- [Install](#install)
- [Quickstart](#quickstart)
- [Connect via MCP](#connect-via-mcp)
- [Passive Security Rules](#passive-security-rules)
- [FAQ](#faq)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Why wiretrace?

- **Zero external dependencies:** Pure Go standard library. Compiles to one static binary in about one second.
- **Forward and reverse HTTP proxy + `CONNECT` tunneling:** Works with `HTTP_PROXY` or `--target http://127.0.0.1:3000` with bounded body capture.
- **Automatic secret redaction:** Scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, Bearer tokens, JWTs, OpenAI/AWS/GitHub keys, and query-string secrets before data reaches an LLM.
- **Real-time passive AppSec audit:** Flags CORS wildcard credentials, URL secret leaks, missing `HttpOnly`/`SameSite`/`CSP`, and 5xx stack-trace disclosures automatically.
- **Native MCP stdio server:** Exposes compact JSON tools (`traffic_list`, `traffic_get`, `traffic_diff`, `traffic_findings`, `traffic_replay`) directly to AI agents.

## Comparison

| Feature | `wiretrace` | Burp Suite | mitmproxy | `curl` |
| --- | :---: | :---: | :---: | :---: |
| Built-in MCP server for AI agents | Yes | No | No | No |
| Automatic secret redaction for LLMs | Yes | Manual | Manual | No |
| Single static binary, zero deps | Yes | No (JVM) | No (Python) | Yes |
| Passive security rule engine | Yes | Yes | Custom script | No |
| Request diff & replay from CLI | Yes | GUI | Partial | Manual |

## Install

```bash
git clone https://github.com/ayushrajdev9-dev/wiretrace.git
cd wiretrace
go build -o wiretrace ./cmd/wiretrace
```

## Quickstart

Run the built-in self-contained demo with zero setup:

```bash
./wiretrace demo
```

Real output:

```text
=== Captured Traffic (Secret-Redacted) ===
#2   GET    500    0ms  alerts=2  /dashboard
#1   POST   200    0ms  alerts=5  /api/login?api_key=<REDACTED>

=== Passive Security Findings ===
[MEDIUM] #2  WT-HDR-002  HTML response is missing a Content-Security-Policy header.
[MEDIUM] #2  WT-ERR-001  5xx response body exposes stack trace or database error internals.
[HIGH  ] #1  WT-SEC-001  Sensitive credential appears in URL query string (risk of proxy/log leakage).
[HIGH  ] #1  WT-CORS-001  Wildcard Access-Control-Allow-Origin combined with Allow-Credentials: true.
[LOW   ] #1  WT-HDR-001  Missing X-Content-Type-Options: nosniff header.
[MEDIUM] #1  WT-CK-001  Cookie 'session' is missing the HttpOnly attribute.
[LOW   ] #1  WT-CK-002  Cookie 'session' is missing a SameSite attribute.
```

Common proxy, inspection, diff, and replay commands:

```bash
./wiretrace proxy --listen 127.0.0.1:8888 --target http://127.0.0.1:3000
./wiretrace ls --status 4xx --json
./wiretrace get 12
./wiretrace diff 12 13
./wiretrace replay 12 -H "X-Debug: 1"
./wiretrace findings
```

## Connect via MCP

Add `wiretrace` to Claude Code, Google Antigravity, Cursor, or any MCP-compatible client:

```json
{
  "mcpServers": {
    "wiretrace": {
      "command": "/absolute/path/to/wiretrace",
      "args": ["mcp"]
    }
  }
}
```

| MCP Tool | Purpose |
| --- | --- |
| `traffic_list` | Token-budgeted summary rows with method, host, path, and status filters |
| `traffic_get` | Full redacted request/response headers, body, and passive security findings |
| `traffic_diff` | Header, status, latency, and response-size diff between two captured IDs |
| `traffic_findings` | Aggregated passive security alerts across the captured session |
| `traffic_replay` | Re-send a captured request with mutated method, headers, or body |

## Passive Security Rules

| Code | Severity | Detection |
| --- | --- | --- |
| `WT-SEC-001` | high | Sensitive credential (`api_key`, `token`, `secret`, `password`) in URL query string |
| `WT-SEC-002` | high | `Authorization` header transmitted over unencrypted remote HTTP |
| `WT-CORS-001` | high | `Access-Control-Allow-Origin: *` combined with `Allow-Credentials: true` |
| `WT-HDR-001` | low | Missing `X-Content-Type-Options: nosniff` header |
| `WT-HDR-002` | medium | HTML response missing `Content-Security-Policy` |
| `WT-CK-001` | medium | `Set-Cookie` missing `HttpOnly` |
| `WT-CK-002` | low | `Set-Cookie` missing `SameSite` |
| `WT-ERR-001` | medium | 5xx response exposes stack trace or SQL error internals |

## FAQ

**How is `wiretrace` different from Burp Suite or mitmproxy?**  
Burp Suite and mitmproxy are built for human analysts. `wiretrace` is a zero-dependency Go binary built around compact JSON output, automatic secret redaction, and a native MCP stdio server so AI coding agents can debug and audit HTTP traffic safely.

**Does `wiretrace` send traffic or credentials to any external service?**  
No. It runs locally, stores captured exchanges in a `0600` JSONL file, and redacts sensitive headers, tokens, JWTs, and query secrets by default.

**Can I run `wiretrace` in CI or automated tests?**  
Yes. Use `wiretrace ls --json`, `wiretrace findings --json`, and `go test -race ./...` with zero external runtime dependencies.

## Contributing

Contributions, security rules, and documentation fixes are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## License

MIT © [Ayush Rajdev](https://github.com/ayushrajdev9-dev) · Founder & CEO @ A2Cloud
