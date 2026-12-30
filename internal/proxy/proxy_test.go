package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayushrajdev9-dev/wiretrace/internal/store"
)

func TestProxyCaptureAuditAndReplay(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test") == "mutated" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":"mutated"}`))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Add("Set-Cookie", "sid=xyz; Path=/")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden","key":"sk-proj-1234567890abcdefghijklmnop"}`))
	}))
	defer upstream.Close()

	st, err := store.New("", 100)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{Target: upstream.URL, Store: st, Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(srv)
	defer px.Close()

	req, _ := http.NewRequest(http.MethodGet, px.URL+"/secret?token=abc", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	items := st.List(store.Filter{Limit: 10})
	if len(items) != 1 {
		t.Fatalf("expected 1 exchange, got %d", len(items))
	}
	ex := items[0]
	if ex.StatusCode != 403 {
		t.Fatalf("expected 403, got %d", ex.StatusCode)
	}
	if strings.Contains(ex.RespBody, "sk-proj-") {
		t.Fatalf("expected body redaction")
	}
	if len(ex.Findings) < 3 {
		t.Fatalf("expected multiple security findings (query secret, CORS, cookie), got %+v", ex.Findings)
	}

	replayed, err := srv.Replay(ex.ID, ReplayOptions{Headers: map[string]string{"X-Test": "mutated"}})
	if err != nil {
		t.Fatal(err)
	}
	if replayed.StatusCode != 200 || replayed.ReplayedFrom != ex.ID {
		t.Fatalf("unexpected replay result: %+v", replayed)
	}
}
