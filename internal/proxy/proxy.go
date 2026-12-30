package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayushrajdev9-dev/wiretrace/internal/audit"
	"github.com/ayushrajdev9-dev/wiretrace/internal/store"
)

const defaultMaxBodyBytes = 256 * 1024

// Config configures the wiretrace HTTP proxy.
type Config struct {
	Target       string // optional reverse proxy upstream (e.g. http://127.0.0.1:3000)
	Store        *store.Store
	Redact       bool
	MaxBodyBytes int
	Timeout      time.Duration
}

// Server captures, audits, forwards, and replays HTTP exchanges.
type Server struct {
	store        *store.Store
	target       *url.URL
	redact       bool
	maxBodyBytes int
	client       *http.Client
}

// New constructs a proxy Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("store is required")
	}
	var targetURL *url.URL
	if strings.TrimSpace(cfg.Target) != "" {
		u, err := url.Parse(cfg.Target)
		if err != nil {
			return nil, fmt.Errorf("invalid target URL: %w", err)
		}
		if u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("target URL must include scheme and host (e.g. http://127.0.0.1:3000)")
		}
		targetURL = u
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Server{
		store:        cfg.Store,
		target:       targetURL,
		redact:       cfg.Redact,
		maxBodyBytes: maxBody,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// ServeHTTP handles both forward HTTP proxy requests (including CONNECT) and reverse-proxy requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleTunnel(w, r)
		return
	}

	start := time.Now()
	outURL, err := s.resolveUpstreamURL(r)
	if err != nil {
		http.Error(w, "wiretrace: "+err.Error(), http.StatusBadRequest)
		return
	}

	reqBody, reqTrunc, err := readBounded(r.Body, s.maxBodyBytes)
	if err != nil {
		http.Error(w, "wiretrace: failed reading request body", http.StatusBadGateway)
		return
	}
	_ = r.Body.Close()

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "wiretrace: failed building upstream request", http.StatusInternalServerError)
		return
	}
	copyRequestHeaders(outReq.Header, r.Header)
	outReq.Host = outURL.Host

	resp, err := s.client.Do(outReq)
	durationMs := time.Since(start).Milliseconds()

	if err != nil {
		s.record(outURL, r.Method, r.Header, nil, reqBody, nil, 0, durationMs, reqTrunc, 0, err)
		http.Error(w, "wiretrace: upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, respTrunc, readErr := readBounded(resp.Body, s.maxBodyBytes)
	if readErr != nil {
		s.record(outURL, r.Method, r.Header, resp.Header, reqBody, respBody, resp.StatusCode, durationMs, reqTrunc || respTrunc, 0, readErr)
		http.Error(w, "wiretrace: failed reading upstream response", http.StatusBadGateway)
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	s.record(outURL, r.Method, r.Header, resp.Header, reqBody, respBody, resp.StatusCode, durationMs, reqTrunc || respTrunc, 0, nil)
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	destConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = destConn.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		_ = destConn.Close()
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	s.store.Add(store.Exchange{
		Method:     http.MethodConnect,
		URL:        "https://" + r.Host,
		Scheme:     "https",
		Host:       r.Host,
		Path:       "/",
		StatusCode: http.StatusOK,
		Redacted:   s.redact,
	})

	go transfer(destConn, clientConn)
	go transfer(clientConn, destConn)
}

func transfer(dst io.WriteCloser, src io.ReadCloser) {
	defer dst.Close()
	defer src.Close()
	_, _ = io.Copy(dst, src)
}

// ReplayOptions customizes a replayed HTTP request.
type ReplayOptions struct {
	Method  string
	Headers map[string]string
	Body    *string
}

// Replay re-sends a captured exchange with optional mutations and stores the result.
func (s *Server) Replay(id int64, opts ReplayOptions) (store.Exchange, error) {
	orig, ok := s.store.Get(id)
	if !ok {
		return store.Exchange{}, fmt.Errorf("exchange #%d not found", id)
	}
	if orig.Method == http.MethodConnect {
		return store.Exchange{}, fmt.Errorf("cannot replay CONNECT tunnel #%d", id)
	}
	targetURL, err := url.Parse(orig.URL)
	if err != nil {
		return store.Exchange{}, fmt.Errorf("invalid stored URL: %w", err)
	}

	method := orig.Method
	if strings.TrimSpace(opts.Method) != "" {
		method = strings.ToUpper(strings.TrimSpace(opts.Method))
	}

	bodyStr := orig.ReqBody
	if opts.Body != nil {
		bodyStr = *opts.Body
	}

	req, err := http.NewRequest(method, targetURL.String(), strings.NewReader(bodyStr))
	if err != nil {
		return store.Exchange{}, err
	}
	for k, vals := range orig.ReqHeaders {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			if v == "<REDACTED>" {
				continue
			}
			req.Header.Add(k, v)
		}
	}
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := s.client.Do(req)
	durationMs := time.Since(start).Milliseconds()
	if err != nil {
		ex := s.record(targetURL, method, req.Header, nil, []byte(bodyStr), nil, 0, durationMs, false, id, err)
		return ex, err
	}
	defer resp.Body.Close()
	respBody, trunc, _ := readBounded(resp.Body, s.maxBodyBytes)
	ex := s.record(targetURL, method, req.Header, resp.Header, []byte(bodyStr), respBody, resp.StatusCode, durationMs, trunc, id, nil)
	return ex, nil
}

func (s *Server) resolveUpstreamURL(r *http.Request) (*url.URL, error) {
	if s.target != nil {
		u := *s.target
		u.Path = singleJoiningSlash(s.target.Path, r.URL.Path)
		u.RawQuery = r.URL.RawQuery
		return &u, nil
	}
	if r.URL.Scheme == "" || r.URL.Host == "" {
		return nil, fmt.Errorf("forward proxy requires absolute URL or --target upstream")
	}
	u := *r.URL
	return &u, nil
}

func (s *Server) record(
	u *url.URL,
	method string,
	reqH, respH http.Header,
	reqBody, respBody []byte,
	statusCode int,
	durationMs int64,
	truncated bool,
	replayedFrom int64,
	reqErr error,
) store.Exchange {
	rawURL := u.String()
	reqBodyStr := string(reqBody)
	respBodyStr := string(respBody)
	findings := audit.Inspect(rawURL, reqH, respH, statusCode, respBodyStr)

	storedURL := rawURL
	storedPath := u.RequestURI()
	var storedReqH, storedRespH map[string][]string
	if s.redact {
		storedURL = store.RedactURL(rawURL)
		storedPath = store.RedactURL(storedPath)
		storedReqH = store.RedactHeaders(reqH)
		storedRespH = store.RedactHeaders(respH)
		reqBodyStr = store.RedactString(reqBodyStr)
		respBodyStr = store.RedactString(respBodyStr)
	} else {
		storedReqH = store.CopyHeaders(reqH)
		storedRespH = store.CopyHeaders(respH)
	}

	ex := store.Exchange{
		DurationMs:   durationMs,
		Method:       method,
		URL:          storedURL,
		Scheme:       u.Scheme,
		Host:         u.Host,
		Path:         storedPath,
		StatusCode:   statusCode,
		ReqHeaders:   storedReqH,
		RespHeaders:  storedRespH,
		ReqBody:      reqBodyStr,
		RespBody:     respBodyStr,
		ReqSize:      len(reqBody),
		RespSize:     len(respBody),
		Truncated:    truncated,
		Redacted:     s.redact,
		Findings:     findings,
		ReplayedFrom: replayedFrom,
	}
	if reqErr != nil {
		ex.Error = reqErr.Error()
	}
	return s.store.Add(ex)
}

func readBounded(r io.Reader, limit int) ([]byte, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	lr := io.LimitReader(r, int64(limit)+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if len(data) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHop(header string) bool {
	switch strings.ToLower(header) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
