package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/ayushrajdev9-dev/wiretrace/internal/audit"
	"github.com/ayushrajdev9-dev/wiretrace/internal/proxy"
	"github.com/ayushrajdev9-dev/wiretrace/internal/store"
)

// Server implements a minimal stdio JSON-RPC 2.0 MCP server for wiretrace.
type Server struct {
	store *store.Store
	proxy *proxy.Server
}

// New creates an MCP server backed by store (and optional proxy for live replay).
func New(st *store.Store, prx *proxy.Server) *Server {
	return &Server{store: st, proxy: prx}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Serve runs the stdio JSON-RPC loop until EOF.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		if resp, reply := s.Handle(req); reply {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// Handle processes a single JSON-RPC request and returns (response, shouldReply).
func (s *Server) Handle(req rpcRequest) (rpcResponse, bool) {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]string{
					"name":    "wiretrace",
					"version": "0.1.0",
				},
			},
		}, true
	case "notifications/initialized":
		return rpcResponse{}, false
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}, true
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tool call params"},
			}, true
		}
		text, isErr := s.callTool(params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}, true
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (string, bool) {
	switch name {
	case "traffic_list":
		var args struct {
			Method string `json:"method"`
			Host   string `json:"host"`
			Path   string `json:"path"`
			Status string `json:"status"`
			Search string `json:"search"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if args.Limit <= 0 {
			args.Limit = 25
		}
		items := s.store.List(store.Filter{
			Method: args.Method,
			Host:   args.Host,
			Path:   args.Path,
			Status: args.Status,
			Search: args.Search,
			Limit:  args.Limit,
		})
		b, _ := json.MarshalIndent(store.Summarize(items), "", "  ")
		return string(b), false

	case "traffic_get":
		var args struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.ID <= 0 {
			return "provide positive integer 'id'", true
		}
		ex, ok := s.store.Get(args.ID)
		if !ok {
			return fmt.Sprintf("exchange #%d not found", args.ID), true
		}
		b, _ := json.MarshalIndent(ex, "", "  ")
		return string(b), false

	case "traffic_diff":
		var args struct {
			LeftID  int64 `json:"left_id"`
			RightID int64 `json:"right_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.LeftID <= 0 || args.RightID <= 0 {
			return "provide 'left_id' and 'right_id'", true
		}
		left, ok1 := s.store.Get(args.LeftID)
		right, ok2 := s.store.Get(args.RightID)
		if !ok1 || !ok2 {
			return "one or both exchange IDs not found", true
		}
		b, _ := json.MarshalIndent(store.Diff(left, right), "", "  ")
		return string(b), false

	case "traffic_findings":
		type aggFinding struct {
			ExchangeID int64         `json:"exchange_id"`
			Method     string        `json:"method"`
			Path       string        `json:"path"`
			Finding    audit.Finding `json:"finding"`
		}
		var out []aggFinding
		for _, ex := range s.store.List(store.Filter{Limit: 200}) {
			for _, f := range ex.Findings {
				out = append(out, aggFinding{
					ExchangeID: ex.ID,
					Method:     ex.Method,
					Path:       ex.Path,
					Finding:    f,
				})
			}
		}
		if len(out) == 0 {
			return "[]", false
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		return string(b), false

	case "traffic_replay":
		if s.proxy == nil {
			return "replay unavailable: proxy not initialized", true
		}
		var args struct {
			ID      int64             `json:"id"`
			Method  string            `json:"method"`
			Headers map[string]string `json:"headers"`
			Body    *string           `json:"body"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.ID <= 0 {
			return "provide positive integer 'id'", true
		}
		ex, err := s.proxy.Replay(args.ID, proxy.ReplayOptions{
			Method:  args.Method,
			Headers: args.Headers,
			Body:    args.Body,
		})
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(ex, "", "  ")
		return string(b), false

	default:
		return "unknown tool: " + name, true
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "traffic_list",
			"description": "List compact redacted HTTP exchanges (token-budgeted).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"method": map[string]any{"type": "string"},
					"host":   map[string]any{"type": "string"},
					"path":   map[string]any{"type": "string"},
					"status": map[string]any{"type": "string", "description": "e.g. 200, 4xx, 5xx, err"},
					"search": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "traffic_get",
			"description": "Inspect one redacted HTTP exchange with headers, body, and security findings.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "traffic_diff",
			"description": "Diff headers, status, latency, and response size between two captured exchanges.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"left_id", "right_id"},
				"properties": map[string]any{
					"left_id":  map[string]any{"type": "integer"},
					"right_id": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "traffic_findings",
			"description": "List passive security findings detected across captured traffic.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "traffic_replay",
			"description": "Replay a captured HTTP exchange with optional method, header, or body mutation.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":      map[string]any{"type": "integer"},
					"method":  map[string]any{"type": "string"},
					"headers": map[string]any{"type": "object"},
					"body":    map[string]any{"type": "string"},
				},
			},
		},
	}
}
