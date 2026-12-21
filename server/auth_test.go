package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/aperryman99/opnrmm/server/totp"
)

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, base: base, http: &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "opnrmm")
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out
}

func (c *client) must(code int, method, path string, body any) map[string]any {
	c.t.Helper()
	got, out := c.do(method, path, body)
	if got != code {
		c.t.Fatalf("%s %s: got %d want %d: %v", method, path, got, code, out)
	}
	return out
}

func newTestServer(t *testing.T) (*Server, string) {
	dir := t.TempDir()
	srv, err := New(Config{DataDir: dir, AdminPassword: "admin-password", Version: "test"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	return srv, ts.URL
}

// codeAt returns a valid code from secret for a step after the last used one.
func codeAt(t *testing.T, secret string, offset int64) string {
	c, err := totp.Code(secret, totp.Step(time.Now())+offset)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTwoFactorLifecycle(t *testing.T) {
	_, base := newTestServer(t)
	admin := newClient(t, base)

	// Plain password sign-in works before 2FA is set up.
	admin.must(200, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin-password"})
	me := admin.must(200, "GET", "/api/me", nil)
	if me["user"].(map[string]any)["role"] != "admin" {
		t.Fatalf("first account should be admin: %v", me)
	}

	// Requiring 2FA is refused until the admin has it, to avoid lock-out.
	admin.must(400, "PUT", "/api/settings/security", map[string]bool{"require_2fa": true})

	// Enrol: wrong code rejected, right code accepted, recovery codes issued.
	enr := admin.must(200, "POST", "/api/me/2fa/setup", nil)
	secret := enr["secret"].(string)
	if enr["qr"] == "" || enr["otpauth_uri"] == "" {
		t.Fatal("setup should return a QR code and otpauth URI")
	}
	admin.must(400, "POST", "/api/me/2fa/enable", map[string]string{"code": "000000"})
	out := admin.must(200, "POST", "/api/me/2fa/enable", map[string]string{"code": codeAt(t, secret, -1)})
	codes := out["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("want 10 recovery codes, got %d", len(codes))
	}

	// Sign in again: password alone now yields a challenge, not a session.
	c2 := newClient(t, base)
	ch := c2.must(200, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin-password"})
	if ch["mfa_required"] != true {
		t.Fatalf("expected mfa challenge: %v", ch)
	}
	c2.must(401, "GET", "/api/me", nil)
	// The code already used during enrolment cannot be replayed.
	c2.must(401, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": codeAt(t, secret, -1)})
	c2.must(200, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": codeAt(t, secret, 0)})
	c2.must(200, "GET", "/api/me", nil)
	// The challenge is single-use.
	c2.must(401, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": codeAt(t, secret, 1)})

	// A recovery code works once.
	c3 := newClient(t, base)
	ch = c3.must(200, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin-password"})
	rc := codes[0].(string)
	res := c3.must(200, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": rc})
	if res["recovery_codes_left"].(float64) != 9 {
		t.Fatalf("want 9 recovery codes left: %v", res)
	}
	c4 := newClient(t, base)
	ch = c4.must(200, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin-password"})
	c4.must(401, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": rc})

	// Now the admin can require 2FA for everyone.
	admin.must(200, "PUT", "/api/settings/security", map[string]bool{"require_2fa": true})

	// A new technician must enrol during their first sign-in.
	admin.must(201, "POST", "/api/users", map[string]string{"username": "tech1", "password": "tech-password-1", "role": "technician"})
	tc := newClient(t, base)
	ch = tc.must(200, "POST", "/api/login", map[string]string{"username": "tech1", "password": "tech-password-1"})
	if ch["mfa_setup_required"] != true {
		t.Fatalf("expected forced enrolment: %v", ch)
	}
	tsecret := ch["enrolment"].(map[string]any)["secret"].(string)
	res = tc.must(200, "POST", "/api/login/verify", map[string]string{"challenge": ch["challenge"].(string), "code": codeAt(t, tsecret, 0)})
	if len(res["recovery_codes"].([]any)) != 10 {
		t.Fatal("forced enrolment should return recovery codes")
	}
	// Technicians cannot manage users, and cannot turn 2FA off while it is required.
	tc.must(403, "GET", "/api/users", nil)
	tc.must(400, "POST", "/api/me/2fa/disable", map[string]string{"password": "tech-password-1", "code": codeAt(t, tsecret, 1)})

	// Admin resets the technician's 2FA (lost phone): their session ends.
	users := listUsers(t, admin)
	techID := users["tech1"]
	admin.must(200, "POST", "/api/users/"+techID+"/reset-2fa", nil)
	tc.must(401, "GET", "/api/me", nil)
}

func TestRolesAndLastAdmin(t *testing.T) {
	_, base := newTestServer(t)
	admin := newClient(t, base)
	admin.must(200, "POST", "/api/login", map[string]string{"username": "admin", "password": "admin-password"})
	admin.must(400, "POST", "/api/users", map[string]string{"username": "v", "password": "short", "role": "viewer"})
	admin.must(201, "POST", "/api/users", map[string]string{"username": "viewer1", "password": "viewer-password", "role": "viewer"})
	admin.must(409, "POST", "/api/users", map[string]string{"username": "viewer1", "password": "viewer-password", "role": "viewer"})

	v := newClient(t, base)
	v.must(200, "POST", "/api/login", map[string]string{"username": "viewer1", "password": "viewer-password"})
	v.must(200, "GET", "/api/devices", nil)
	v.must(403, "POST", "/api/run", map[string]any{"device_ids": []string{"x"}, "shell": "sh", "script": "id"})
	v.must(403, "GET", "/api/audit", nil)

	users := listUsers(t, admin)
	// The only admin cannot be demoted, disabled or deleted.
	admin.must(400, "PATCH", "/api/users/"+users["admin"], map[string]string{"role": "viewer"})
	admin.must(400, "DELETE", "/api/users/"+users["admin"], nil)

	// Disabling a user ends their session immediately.
	admin.must(200, "PATCH", "/api/users/"+users["viewer1"], map[string]bool{"disabled": true})
	v.must(401, "GET", "/api/devices", nil)
	got, _ := newClient(t, base).do("POST", "/api/login", map[string]string{"username": "viewer1", "password": "viewer-password"})
	if got != 403 {
		t.Fatalf("disabled user sign-in: got %d want 403", got)
	}
}

func listUsers(t *testing.T, c *client) map[string]string {
	t.Helper()
	req, _ := http.NewRequest("GET", c.base+"/api/users", nil)
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var us []struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	_ = json.NewDecoder(res.Body).Decode(&us)
	out := map[string]string{}
	for _, u := range us {
		out[u.Username] = strconv.FormatInt(u.ID, 10)
	}
	return out
}
