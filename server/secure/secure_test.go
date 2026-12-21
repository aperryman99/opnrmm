package secure

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMasterKeyCreatedOnceWithOwnerOnlyAccess(t *testing.T) {
	p := filepath.Join(t.TempDir(), "master.key")
	k1, err := LoadOrCreateMasterKey(p)
	if err != nil || len(k1) != MasterKeySize {
		t.Fatalf("create: %v len=%d", err, len(k1))
	}
	k2, err := LoadOrCreateMasterKey(p)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("reload gave a different key: %v", err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %v, want 0600", st.Mode().Perm())
		}
	}
	t.Setenv("OPNRMM_MASTER_KEY", "not-base64!")
	if _, err := LoadOrCreateMasterKey(p); err == nil {
		t.Fatal("bad OPNRMM_MASTER_KEY accepted")
	}
}

func TestSealer(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	s, _ := NewSealer(master)
	ct := s.Seal("rm -rf /tmp/x", "jobs.body")
	if !IsSealed(ct) || strings.Contains(ct, "rm -rf") {
		t.Fatalf("not encrypted: %q", ct)
	}
	if ct == s.Seal("rm -rf /tmp/x", "jobs.body") {
		t.Fatal("same plaintext gave the same ciphertext (nonce reuse)")
	}
	if pt, err := s.Open(ct, "jobs.body"); err != nil || pt != "rm -rf /tmp/x" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := s.Open(ct, "jobs.stdout"); err == nil {
		t.Fatal("ciphertext moved to another column still decrypted")
	}
	tampered := ct[:len(ct)-2] + "AA"
	if _, err := s.Open(tampered, "jobs.body"); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	other, _ := NewSealer(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(ct, "jobs.body"); err == nil {
		t.Fatal("wrong key decrypted")
	}
	if pt, _ := s.Open("legacy plaintext", "jobs.body"); pt != "legacy plaintext" {
		t.Fatal("legacy plaintext not passed through")
	}
}

func TestProxiesOnlyTrustConfiguredPeers(t *testing.T) {
	p, err := ParseProxies("10.0.0.1, 192.168.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-Proto", "https")

	r.RemoteAddr = "203.0.113.9:5555" // attacker straight from the internet
	if got := p.ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("spoofed XFF believed: %s", got)
	}
	if p.IsHTTPS(r) {
		t.Fatal("spoofed X-Forwarded-Proto believed")
	}

	r.RemoteAddr = "10.0.0.1:443"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 1.2.3.4, 192.168.1.5")
	if got := p.ClientIP(r); got != "1.2.3.4" {
		t.Fatalf("client IP via proxy chain = %s, want 1.2.3.4", got)
	}
	if !p.IsHTTPS(r) {
		t.Fatal("trusted proxy's https not believed")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.Allow("ip") {
			t.Fatal("blocked too early")
		}
		l.Fail("ip")
	}
	if l.Allow("ip") {
		t.Fatal("not blocked after 3 failures")
	}
	if !l.Allow("other") {
		t.Fatal("other key blocked")
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:8080": true, "[::1]:80": true, "localhost:1": true, ":8080": false, "0.0.0.0:80": false, "10.0.0.5:80": false} {
		if IsLoopbackListen(addr) != want {
			t.Errorf("IsLoopbackListen(%q) != %v", addr, want)
		}
	}
}
