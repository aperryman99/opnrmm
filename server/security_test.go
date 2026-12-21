package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveRefusesUnencryptedNetworkListeners(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
		listen  string
	}{
		{"fresh install stays on localhost", Config{}, false, "127.0.0.1:8080"},
		{"plain HTTP on all interfaces", Config{Listen: ":8080"}, true, ""},
		{"explicit override", Config{Listen: ":8080", InsecureHTTP: true}, false, ":8080"},
		{"behind a trusted proxy", Config{Listen: ":8080", TrustedProxy: "127.0.0.1"}, false, ":8080"},
		{"automatic HTTPS", Config{Domains: []string{"rmm.example.com"}}, false, ":443"},
		{"own certificate", Config{TLSCert: "c.pem", TLSKey: "k.pem"}, false, ":8443"},
		{"cert without key", Config{TLSCert: "c.pem"}, true, ""},
		{"http public URL on the internet", Config{Listen: ":8080", TrustedProxy: "127.0.0.1", PublicURL: "http://rmm.example.com"}, true, ""},
	}
	for _, c := range cases {
		err := c.cfg.Resolve()
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, wantErr=%v", c.name, err, c.wantErr)
			continue
		}
		if err == nil && c.cfg.Listen != c.listen {
			t.Errorf("%s: listen=%q, want %q", c.name, c.cfg.Listen, c.listen)
		}
	}
	c := Config{Domains: []string{"rmm.example.com"}}
	_ = c.Resolve()
	if c.PublicURL != "https://rmm.example.com" || c.HTTPListen != ":80" {
		t.Errorf("domain defaults: public=%q http=%q", c.PublicURL, c.HTTPListen)
	}
}

func newTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.DataDir, cfg.AdminPassword, cfg.Version = t.TempDir(), "test-password", "test"
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

func TestSecurityHeadersAndCookiesBehindProxy(t *testing.T) {
	srv := newTestServer(t, Config{Listen: ":8080", TrustedProxy: "192.0.2.1"})
	h := srv.Handler()

	login := func(remote, proto string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"admin","password":"test-password"}`))
		r.RemoteAddr = remote
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := login("192.0.2.1:1234", "https")
	if w.Code != 200 {
		t.Fatalf("login via proxy: %d %s", w.Code, w.Body)
	}
	if hsts := w.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Errorf("no HSTS over HTTPS: %q", hsts)
	}
	if c := w.Header().Get("Set-Cookie"); !strings.Contains(c, "Secure") || !strings.Contains(c, "HttpOnly") {
		t.Errorf("session cookie not Secure+HttpOnly over HTTPS: %q", c)
	}
	csp := w.Header().Get("Content-Security-Policy")
	for _, d := range []string{"frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("CSP missing %s: %q", d, csp)
		}
	}

	// A client on the internet cannot claim HTTPS by sending the header itself.
	w = login("203.0.113.5:1234", "https")
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("spoofed X-Forwarded-Proto produced HSTS")
	}
}

func TestUnknownHostRejectedWithDomain(t *testing.T) {
	srv := newTestServer(t, Config{Domains: []string{"rmm.example.com"}})
	h := srv.Handler()
	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Host = "evil.example.net"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign Host header accepted: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/health", nil)
	r.Host = "rmm.example.com"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("own host refused: %d", w.Code)
	}
}

func TestBrowsersCannotOpenAgentSocket(t *testing.T) {
	srv := newTestServer(t, Config{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/agent/ws", nil)
	req.Header.Set("Origin", "https://evil.example.net")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("browser origin got %d, want 403", resp.StatusCode)
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	srv := newTestServer(t, Config{Domains: []string{"rmm.example.com"}})
	w := httptest.NewRecorder()
	srv.redirectToHTTPS(w, httptest.NewRequest("GET", "http://rmm.example.com/devices?x=1", nil))
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://rmm.example.com/devices?x=1" {
		t.Fatalf("redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
}
