package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ayushrajdev9-dev/wiretrace/internal/store"
)

func TestMCPInitializeAndTools(t *testing.T) {
	st, err := store.New("", 50)
	if err != nil {
		t.Fatal(err)
	}
	st.Add(store.Exchange{Method: "GET", Host: "api.local", Path: "/health", StatusCode: 200, DurationMs: 4})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"traffic_list","arguments":{"limit":10}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"traffic_get","arguments":{"id":1}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := New(st, nil).Serve(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[2], "/health") || !strings.Contains(lines[3], "api.local") {
		t.Fatalf("unexpected MCP tool output: %s", out.String())
	}
}
