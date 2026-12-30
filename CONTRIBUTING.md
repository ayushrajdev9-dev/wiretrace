# Contributing to wiretrace

Contributions, bug reports, security rules, and documentation improvements are welcome.

## Development Setup

```bash
git clone https://github.com/ayushrajdev9-dev/wiretrace.git
cd wiretrace
go test -race -v ./...
go build -o wiretrace ./cmd/wiretrace
./wiretrace demo
```

## Pull Request Checklist

- Keep zero external dependencies (Go standard library only).
- Add unit tests for new proxy, redaction, audit, or MCP behavior.
- Ensure `go test -race ./...` passes locally before opening a PR.
- Never commit real tokens, credentials, or captured `.jsonl` session files.

## Adding a Passive Security Rule

1. Add the rule in `internal/audit/audit.go` with a unique `WT-*` code and accurate severity (`low`, `medium`, or `high`).
2. Add test coverage in `internal/proxy/proxy_test.go`.
3. Document the rule in `README.md`.
