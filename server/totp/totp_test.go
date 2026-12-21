package totp

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 appendix B test vectors (SHA1), truncated to 6 digits.
func TestRFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
	for ts, want := range cases {
		got, err := Code(secret, ts/Period)
		if err != nil || got != want {
			t.Errorf("t=%d: got %s, want %s (err %v)", ts, got, want, err)
		}
	}
}

func TestValidateSkewAndReplay(t *testing.T) {
	s := NewSecret()
	now := time.Unix(1_700_000_000, 0)
	prev, _ := Code(s, Step(now)-1)
	if _, ok := Validate(s, prev, now, 0); !ok {
		t.Fatal("previous step should be accepted")
	}
	old, _ := Code(s, Step(now)-3)
	if _, ok := Validate(s, old, now, 0); ok {
		t.Fatal("code three steps old should be rejected")
	}
	cur, _ := Code(s, Step(now))
	step, ok := Validate(s, cur, now, 0)
	if !ok {
		t.Fatal("current code rejected")
	}
	if _, ok := Validate(s, cur, now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := Validate(s, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}
