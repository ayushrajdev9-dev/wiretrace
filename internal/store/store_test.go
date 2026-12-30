package store

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreRedactionAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.jsonl")
	st, err := New(path, 100)
	if err != nil {
		t.Fatal(err)
	}

	h := http.Header{}
	h.Set("Authorization", "Bearer secret-value")
	redacted := RedactHeaders(h)
	if redacted["Authorization"][0] != "<REDACTED>" {
		t.Fatalf("expected redacted Authorization header, got %v", redacted["Authorization"])
	}

	u := RedactURL("https://api.example.com/v1?api_key=abc123&ok=1")
	if strings.Contains(u, "abc123") {
		t.Fatalf("expected api_key to be redacted, got %s", u)
	}

	ex := st.Add(Exchange{
		Method:     "GET",
		URL:        u,
		Host:       "api.example.com",
		Path:       "/v1",
		StatusCode: 403,
		ReqHeaders: redacted,
		RespBody:   RedactString("key=sk-proj-1234567890abcdefghijklmnop"),
	})
	if strings.Contains(ex.RespBody, "sk-proj-") {
		t.Fatalf("expected secret token redacted in body, got %s", ex.RespBody)
	}

	reloaded, err := New(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get(ex.ID)
	if !ok || got.StatusCode != 403 {
		t.Fatalf("expected reloaded exchange #1 with status 403, got %+v (ok=%v)", got, ok)
	}
}

func TestDiff(t *testing.T) {
	a := Exchange{
		ID: 1, Method: "GET", StatusCode: 403, RespSize: 20,
		ReqHeaders: map[string][]string{"X-Role": {"guest"}},
		RespBody:   "forbidden",
	}
	b := Exchange{
		ID: 2, Method: "GET", StatusCode: 200, RespSize: 45,
		ReqHeaders: map[string][]string{"X-Role": {"admin"}},
		RespBody:   "ok",
	}
	d := Diff(a, b)
	if d.StatusBefore != 403 || d.StatusAfter != 200 || d.RespBodySame || len(d.ReqHeaderDiff) != 1 {
		t.Fatalf("unexpected diff result: %+v", d)
	}
}
