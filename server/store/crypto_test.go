package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testKey = bytes.Repeat([]byte{42}, 32)

func rawValue(t *testing.T, path, query string, args ...any) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(query, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSensitiveFieldsEncryptedOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := Open(path, WithEncryption(testKey))
	if err != nil {
		t.Fatal(err)
	}
	sc := &Script{Name: "s", Shell: "sh", Body: "echo TOP-SECRET-SCRIPT", OS: "any"}
	if err := st.SaveScript(sc); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDevice("d1", "secret", "Lab", DeviceInfo{Hostname: "h", Inventory: []byte(`{"ip_addresses":["10.9.9.9"]}`)}); err != nil {
		t.Fatal(err)
	}
	j := &Job{ID: "j1", DeviceID: "d1", Name: "n", Shell: "sh", Body: "cat /etc/SECRET-BODY", Status: "running", CreatedBy: "t"}
	if err := st.CreateJob(j); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishJob("d1", "j1", "success", 0, "SECRET-OUTPUT", "", "", 5); err != nil {
		t.Fatal(err)
	}
	tok, err := st.CreateEnrollToken("l", "Lab", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	for q, secret := range map[string]string{
		`SELECT body FROM scripts`:        "TOP-SECRET-SCRIPT",
		`SELECT body FROM jobs`:           "SECRET-BODY",
		`SELECT stdout FROM jobs`:         "SECRET-OUTPUT",
		`SELECT inventory FROM devices`:   "10.9.9.9",
		`SELECT token FROM enroll_tokens`: tok.Token,
	} {
		if v := rawValue(t, path, q); strings.Contains(v, secret) || !strings.HasPrefix(v, "enc1:") {
			t.Errorf("%s stored in the clear: %q", q, v)
		}
	}
	if v := rawValue(t, path, `SELECT token_hash FROM enroll_tokens`); strings.Contains(v, tok.Token) {
		t.Error("enrollment token hash contains the token")
	}

	st, err = Open(path, WithEncryption(testKey))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, err := st.GetJob("j1")
	if err != nil || got.Body != j.Body || got.Stdout != "SECRET-OUTPUT" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if site, err := st.UseEnrollToken(tok.Token); err != nil || site != "Lab" {
		t.Fatalf("enroll token lookup: %q %v", site, err)
	}
	toks, _ := st.ListEnrollTokens()
	if len(toks) != 1 || toks[0].Token != tok.Token {
		t.Fatalf("list tokens: %+v", toks)
	}
	if err := st.DeleteEnrollToken(tok.Token); err != nil {
		t.Fatal(err)
	}
	if toks, _ := st.ListEnrollTokens(); len(toks) != 0 {
		t.Fatal("token not deleted")
	}
}

func TestWrongKeyCannotReadData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st, _ := Open(path, WithEncryption(testKey))
	_ = st.SaveScript(&Script{Name: "s", Shell: "sh", Body: "secret", OS: "any"})
	st.Close()
	st, err := Open(path, WithEncryption(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.ListScripts(); err == nil {
		t.Fatal("data readable with the wrong key")
	}
}

func TestLegacyPlaintextDatabaseIsEncryptedOnUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st, _ := Open(path) // v0.1 behaviour: no encryption
	_ = st.SaveScript(&Script{Name: "s", Shell: "sh", Body: "OLD-PLAINTEXT", OS: "any"})
	if _, err := st.db.Exec(`INSERT INTO enroll_tokens(token,label,site,created_at,expires_at) VALUES('abcdef0123456789abcdef0123456789','l','Old',0,?)`, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	st.Close()

	st, err := Open(path, WithEncryption(testKey))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if v := rawValue(t, path, `SELECT body FROM scripts`); !strings.HasPrefix(v, "enc1:") {
		t.Fatalf("legacy script not encrypted: %q", v)
	}
	scripts, _ := st.ListScripts()
	if len(scripts) != 1 || scripts[0].Body != "OLD-PLAINTEXT" {
		t.Fatalf("legacy script unreadable: %+v", scripts)
	}
	if site, err := st.UseEnrollToken("abcdef0123456789abcdef0123456789"); err != nil || site != "Old" {
		t.Fatalf("legacy enrollment token stopped working: %q %v", site, err)
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st, _ := Open(path, WithEncryption(testKey))
	defer st.Close()
	for i := 0; i < 5; i++ {
		st.Audit("alice", "script.run", "d1", "x")
	}
	if n, err := st.VerifyAudit(); err != nil || n != 5 {
		t.Fatalf("clean log: n=%d err=%v", n, err)
	}
	_, _ = st.db.Exec(`UPDATE audit SET actor='mallory' WHERE id=3`)
	if _, err := st.VerifyAudit(); err == nil || !strings.Contains(err.Error(), "3") {
		t.Fatalf("edit not detected: %v", err)
	}
	_, _ = st.db.Exec(`UPDATE audit SET actor='alice' WHERE id=3`)
	_, _ = st.db.Exec(`DELETE FROM audit WHERE id=2`)
	if _, err := st.VerifyAudit(); err == nil {
		t.Fatal("deletion not detected")
	}
}

func TestAgentCannotFinishAnotherDevicesJob(t *testing.T) {
	st, _ := Open(filepath.Join(t.TempDir(), "t.db"), WithEncryption(testKey))
	defer st.Close()
	_ = st.CreateJob(&Job{ID: "j1", DeviceID: "victim", Name: "n", Shell: "sh", Body: "b", Status: "running", CreatedBy: "t"})
	_ = st.FinishJob("attacker", "j1", "success", 0, "forged", "", "", 1)
	j, _ := st.GetJob("j1")
	if j.Status != "running" || j.Stdout != "" {
		t.Fatalf("another device overwrote the job: %+v", j)
	}
	_ = st.FinishJob("victim", "j1", "success", 0, "real", "", "", 1)
	_ = st.FinishJob("victim", "j1", "failed", 1, "second", "", "", 1)
	if j, _ = st.GetJob("j1"); j.Stdout != "real" {
		t.Fatalf("finished job was overwritten: %+v", j)
	}
}
