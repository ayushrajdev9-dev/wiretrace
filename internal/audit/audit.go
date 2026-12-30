package audit

import (
	"net/http"
	"regexp"
	"strings"
)

// Finding represents a passive security observation on a single HTTP exchange.
type Finding struct {
	Severity string `json:"severity"` // low | medium | high
	Code     string `json:"code"`
	Detail   string `json:"detail"`
}

var (
	secretParamRe = regexp.MustCompile(`(?i)(?:^|[&?])(api[_-]?key|token|secret|password|auth|access[_-]?token)=`)
	stackTraceRe  = regexp.MustCompile(`(?i)(traceback \(most recent call last\)|at [a-z0-9_.$]+\([^)]*:\d+:\d+\)|panic:|sql syntax|ora-\d{5})`)
)

// Inspect runs fast, deterministic passive security checks on a request/response pair.
func Inspect(rawURL string, reqHeaders, respHeaders http.Header, statusCode int, respBody string) []Finding {
	var findings []Finding

	if secretParamRe.MatchString(rawURL) {
		findings = append(findings, Finding{
			Severity: "high",
			Code:     "WT-SEC-001",
			Detail:   "Sensitive credential appears in URL query string (risk of proxy/log leakage).",
		})
	}

	if reqHeaders.Get("Authorization") != "" && strings.HasPrefix(strings.ToLower(rawURL), "http://") &&
		!strings.Contains(rawURL, "127.0.0.1") && !strings.Contains(rawURL, "localhost") {
		findings = append(findings, Finding{
			Severity: "high",
			Code:     "WT-SEC-002",
			Detail:   "Authorization header transmitted over unencrypted HTTP.",
		})
	}

	if respHeaders == nil {
		return findings
	}

	acao := respHeaders.Get("Access-Control-Allow-Origin")
	acac := strings.ToLower(respHeaders.Get("Access-Control-Allow-Credentials"))
	if acao == "*" && acac == "true" {
		findings = append(findings, Finding{
			Severity: "high",
			Code:     "WT-CORS-001",
			Detail:   "Wildcard Access-Control-Allow-Origin combined with Allow-Credentials: true.",
		})
	}

	if respHeaders.Get("X-Content-Type-Options") == "" && statusCode >= 200 && statusCode < 400 {
		findings = append(findings, Finding{
			Severity: "low",
			Code:     "WT-HDR-001",
			Detail:   "Missing X-Content-Type-Options: nosniff header.",
		})
	}

	contentType := strings.ToLower(respHeaders.Get("Content-Type"))
	if strings.Contains(contentType, "text/html") && respHeaders.Get("Content-Security-Policy") == "" {
		findings = append(findings, Finding{
			Severity: "medium",
			Code:     "WT-HDR-002",
			Detail:   "HTML response is missing a Content-Security-Policy header.",
		})
	}

	for _, sc := range respHeaders.Values("Set-Cookie") {
		lower := strings.ToLower(sc)
		name := strings.SplitN(sc, "=", 2)[0]
		if !strings.Contains(lower, "httponly") {
			findings = append(findings, Finding{
				Severity: "medium",
				Code:     "WT-CK-001",
				Detail:   "Cookie '" + name + "' is missing the HttpOnly attribute.",
			})
		}
		if !strings.Contains(lower, "samesite") {
			findings = append(findings, Finding{
				Severity: "low",
				Code:     "WT-CK-002",
				Detail:   "Cookie '" + name + "' is missing a SameSite attribute.",
			})
		}
	}

	if statusCode >= 500 && stackTraceRe.MatchString(respBody) {
		findings = append(findings, Finding{
			Severity: "medium",
			Code:     "WT-ERR-001",
			Detail:   "5xx response body exposes stack trace or database error internals.",
		})
	}

	return findings
}
