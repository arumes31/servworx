package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginClientKeyGroupsIPv6By64(t *testing.T) {
	if a, b := loginClientKey("2001:db8:1:2::1"), loginClientKey("2001:db8:1:2:ffff::9"); a != b {
		t.Errorf("addresses of one /64 must share a key, got %q and %q", a, b)
	}
	if a, b := loginClientKey("2001:db8:1:2::1"), loginClientKey("2001:db8:1:3::1"); a == b {
		t.Errorf("different /64 networks must not share a key, got %q", a)
	}
	if got := loginClientKey("203.0.113.7"); got != "203.0.113.7" {
		t.Errorf("IPv4 key changed: %q", got)
	}
}

func TestIsValidQuietHour(t *testing.T) {
	for v, want := range map[string]bool{"": true, "22:00": true, "07:05": true, "7:05": false, "24:00": false, "22:00\n": false, "abc": false} {
		if got := isValidQuietHour(v); got != want {
			t.Errorf("isValidQuietHour(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestParseStatusCodesRejectsOutOfRange(t *testing.T) {
	for _, in := range []string{"99", "600", "-1", strings.Repeat("200,", maxStatusCodes+1)} {
		if _, err := parseStatusCodes(in); err == nil {
			t.Errorf("parseStatusCodes(%q) should fail", in)
		}
	}
	if codes, err := parseStatusCodes("200, 301,404"); err != nil || len(codes) != 3 {
		t.Errorf("valid list rejected: %v %v", codes, err)
	}
}

func TestSecurityHeaders(t *testing.T) {
	withTrustedProxies(t, "loopback")
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	page := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/config", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(page, req)
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "http") {
		t.Errorf("CSP must restrict everything to self, got %q", csp)
	}
	if page.Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS missing on an HTTPS request")
	}
	if page.Header().Get("Cache-Control") != "no-store" {
		t.Error("pages must not be cached")
	}

	static := httptest.NewRecorder()
	h.ServeHTTP(static, httptest.NewRequest("GET", "/static/logo.svg", nil))
	if static.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be sent over plain HTTP")
	}
	if static.Header().Get("Cache-Control") != "" {
		t.Error("static assets should stay cacheable")
	}
}

func TestProtectRejectsOversizedForms(t *testing.T) {
	h := Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if parseForm(w, r) {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	post := func(body string) int {
		req := httptest.NewRequest("POST", "/update_service/0?form_action=delete", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if code := post("a=" + strings.Repeat("b", maxFormBytes)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized form: got %d, want 413", code)
	}
	if code := post("a=%zz"); code != http.StatusBadRequest {
		t.Errorf("malformed form: got %d, want 400", code)
	}
	if code := post("a=b"); code != http.StatusNoContent {
		t.Errorf("normal form: got %d, want 204", code)
	}
}
