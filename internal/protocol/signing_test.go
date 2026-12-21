package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw, err := EncodeSigned(priv, "dev1", TypeRunScript, "j1", RunScript{JobID: "j1", Shell: "sh", Script: "id"})
	if err != nil {
		t.Fatal(err)
	}
	decode := func() *Envelope {
		var e Envelope
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		return &e
	}
	now := time.Now()
	if err := Verify(pub, "dev1", decode(), now); err != nil {
		t.Fatalf("valid command rejected: %v", err)
	}
	if err := Verify(pub, "dev2", decode(), now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replay to another device: got %v", err)
	}
	e := decode()
	e.Payload = json.RawMessage(`{"job_id":"j1","shell":"sh","script":"rm -rf /"}`)
	if err := Verify(pub, "dev1", e, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered payload: got %v", err)
	}
	if err := Verify(pub, "dev1", decode(), now.Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("stale command: got %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if err := Verify(other, "dev1", decode(), now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: got %v", err)
	}
	e = decode()
	e.Sig = ""
	if err := Verify(pub, "dev1", e, now); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: got %v", err)
	}
}
