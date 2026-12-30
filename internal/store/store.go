package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ayushrajdev9-dev/wiretrace/internal/audit"
)

// Exchange stores one captured HTTP request/response pair.
type Exchange struct {
	ID            int64               `json:"id"`
	Timestamp     time.Time           `json:"timestamp"`
	DurationMs    int64               `json:"duration_ms"`
	Method        string              `json:"method"`
	URL           string              `json:"url"`
	Scheme        string              `json:"scheme"`
	Host          string              `json:"host"`
	Path          string              `json:"path"`
	StatusCode    int                 `json:"status_code"`
	ReqHeaders    map[string][]string `json:"req_headers,omitempty"`
	RespHeaders   map[string][]string `json:"resp_headers,omitempty"`
	ReqBody       string              `json:"req_body,omitempty"`
	RespBody      string              `json:"resp_body,omitempty"`
	ReqSize       int                 `json:"req_size"`
	RespSize      int                 `json:"resp_size"`
	Truncated     bool                `json:"truncated,omitempty"`
	Redacted      bool                `json:"redacted,omitempty"`
	Findings      []audit.Finding     `json:"findings,omitempty"`
	ReplayedFrom  int64               `json:"replayed_from,omitempty"`
	Error         string              `json:"error,omitempty"`
}

// Summary is a compact, low-token representation suitable for CLI tables and MCP agents.
type Summary struct {
	ID           int64  `json:"id"`
	Method       string `json:"method"`
	StatusCode   int    `json:"status_code"`
	Host         string `json:"host"`
	Path         string `json:"path"`
	DurationMs   int64  `json:"duration_ms"`
	RespSize     int    `json:"resp_size"`
	FindingCount int    `json:"finding_count"`
}

// Filter controls querying exchanges from a store.
type Filter struct {
	Method  string
	Host    string
	Path    string
	Status  string // e.g. "200", "4xx", "5xx", "err"
	Search  string
	SinceID int64
	Limit   int
}

// HeaderDiff records a changed header value between two exchanges.
type HeaderDiff struct {
	Header string `json:"header"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// DiffResult summarizes differences between two captured exchanges.
type DiffResult struct {
	LeftID         int64        `json:"left_id"`
	RightID        int64        `json:"right_id"`
	MethodChanged  bool         `json:"method_changed"`
	StatusBefore   int          `json:"status_before"`
	StatusAfter    int          `json:"status_after"`
	DurationBefore int64        `json:"duration_before_ms"`
	DurationAfter  int64        `json:"duration_after_ms"`
	ReqHeaderDiff  []HeaderDiff `json:"req_header_diff,omitempty"`
	RespHeaderDiff []HeaderDiff `json:"resp_header_diff,omitempty"`
	RespBodySame   bool         `json:"resp_body_same"`
	RespSizeDelta  int          `json:"resp_size_delta"`
}

var (
	sensitiveHeaders = map[string]bool{
		"authorization":       true,
		"proxy-authorization": true,
		"cookie":              true,
		"set-cookie":          true,
		"x-api-key":           true,
		"x-auth-token":        true,
		"x-csrf-token":        true,
	}
	secretValueRe = regexp.MustCompile(`(?i)\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{25,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})\b`)
	querySecretRe = regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password|access[_-]?token)=)[^&]+`)
)

// RedactString scrubs known API keys, tokens, and JWTs from arbitrary text.
func RedactString(s string) string {
	return secretValueRe.ReplaceAllString(s, "<REDACTED_SECRET>")
}

// RedactURL replaces sensitive query parameter values.
func RedactURL(raw string) string {
	return querySecretRe.ReplaceAllString(raw, "${1}<REDACTED>")
}

// RedactHeaders copies and redacts sensitive HTTP headers.
func RedactHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if sensitiveHeaders[strings.ToLower(k)] {
			out[k] = []string{"<REDACTED>"}
			continue
		}
		copied := make([]string, len(vals))
		for i, v := range vals {
			copied[i] = RedactString(v)
		}
		out[k] = copied
	}
	return out
}

// CopyHeaders copies headers without redaction.
func CopyHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[k] = copied
	}
	return out
}

// Store holds captured HTTP exchanges in memory and optionally persists them as JSONL.
type Store struct {
	mu      sync.RWMutex
	items   []Exchange
	maxSize int
	nextID  atomic.Int64
	path    string
}

// New creates a new thread-safe Store. If path is non-empty, existing JSONL entries are loaded.
func New(path string, maxSize int) (*Store, error) {
	if maxSize <= 0 {
		maxSize = 2000
	}
	s := &Store{
		items:   make([]Exchange, 0, 128),
		maxSize: maxSize,
		path:    path,
	}
	if path != "" {
		if err := s.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) load() error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var maxID int64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ex Exchange
		if err := json.Unmarshal([]byte(line), &ex); err != nil {
			continue
		}
		if ex.ID > maxID {
			maxID = ex.ID
		}
		s.items = append(s.items, ex)
	}
	if len(s.items) > s.maxSize {
		s.items = s.items[len(s.items)-s.maxSize:]
	}
	s.nextID.Store(maxID)
	return scanner.Err()
}

// Add assigns a monotonic ID, appends the exchange, and persists it if configured.
func (s *Store) Add(ex Exchange) Exchange {
	ex.ID = s.nextID.Add(1)
	if ex.Timestamp.IsZero() {
		ex.Timestamp = time.Now().UTC()
	}

	s.mu.Lock()
	s.items = append(s.items, ex)
	if len(s.items) > s.maxSize {
		s.items = s.items[len(s.items)-s.maxSize:]
	}
	path := s.path
	s.mu.Unlock()

	if path != "" {
		_ = appendJSONL(path, ex)
	}
	return ex
}

func appendJSONL(path string, ex Exchange) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := json.Marshal(ex)
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	return err
}

// Get returns a single exchange by ID.
func (s *Store) Get(id int64) (Exchange, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.items) - 1; i >= 0; i-- {
		if s.items[i].ID == id {
			return s.items[i], true
		}
	}
	return Exchange{}, false
}

// List returns matching exchanges ordered newest first.
func (s *Store) List(f Filter) []Exchange {
	s.mu.RLock()
	defer s.mu.RUnlock()

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	method := strings.ToUpper(strings.TrimSpace(f.Method))
	host := strings.ToLower(strings.TrimSpace(f.Host))
	pathSub := strings.ToLower(strings.TrimSpace(f.Path))
	search := strings.ToLower(strings.TrimSpace(f.Search))
	status := strings.ToLower(strings.TrimSpace(f.Status))

	out := make([]Exchange, 0, min(limit, len(s.items)))
	for i := len(s.items) - 1; i >= 0; i-- {
		ex := s.items[i]
		if f.SinceID > 0 && ex.ID <= f.SinceID {
			continue
		}
		if method != "" && strings.ToUpper(ex.Method) != method {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(ex.Host), host) {
			continue
		}
		if pathSub != "" && !strings.Contains(strings.ToLower(ex.Path), pathSub) {
			continue
		}
		if !matchStatus(ex.StatusCode, status) {
			continue
		}
		if search != "" {
			hay := strings.ToLower(ex.URL + "\n" + ex.ReqBody + "\n" + ex.RespBody)
			if !strings.Contains(hay, search) {
				continue
			}
		}
		out = append(out, ex)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func matchStatus(code int, spec string) bool {
	if spec == "" {
		return true
	}
	switch spec {
	case "2xx":
		return code >= 200 && code < 300
	case "3xx":
		return code >= 300 && code < 400
	case "4xx":
		return code >= 400 && code < 500
	case "5xx":
		return code >= 500 && code < 600
	case "err":
		return code >= 400 || code == 0
	default:
		return strings.HasPrefix(itoa(code), spec)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// Summarize compacts exchanges into token-efficient rows.
func Summarize(list []Exchange) []Summary {
	out := make([]Summary, len(list))
	for i, ex := range list {
		out[i] = Summary{
			ID:           ex.ID,
			Method:       ex.Method,
			StatusCode:   ex.StatusCode,
			Host:         ex.Host,
			Path:         ex.Path,
			DurationMs:   ex.DurationMs,
			RespSize:     ex.RespSize,
			FindingCount: len(ex.Findings),
		}
	}
	return out
}

// Diff compares two captured exchanges.
func Diff(left, right Exchange) DiffResult {
	return DiffResult{
		LeftID:         left.ID,
		RightID:        right.ID,
		MethodChanged:  left.Method != right.Method,
		StatusBefore:   left.StatusCode,
		StatusAfter:    right.StatusCode,
		DurationBefore: left.DurationMs,
		DurationAfter:  right.DurationMs,
		ReqHeaderDiff:  diffHeaders(left.ReqHeaders, right.ReqHeaders),
		RespHeaderDiff: diffHeaders(left.RespHeaders, right.RespHeaders),
		RespBodySame:   left.RespBody == right.RespBody,
		RespSizeDelta:  right.RespSize - left.RespSize,
	}
}

func diffHeaders(a, b map[string][]string) []HeaderDiff {
	keys := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		keys[k] = struct{}{}
	}
	for k := range b {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	var diffs []HeaderDiff
	for _, k := range sorted {
		va := strings.Join(a[k], ", ")
		vb := strings.Join(b[k], ", ")
		if va != vb {
			diffs = append(diffs, HeaderDiff{Header: k, Before: va, After: vb})
		}
	}
	return diffs
}
