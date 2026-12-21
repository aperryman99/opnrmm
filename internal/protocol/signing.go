package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// SignatureMaxAge is how far a command's timestamp may be from the agent's
// clock. It bounds replays and tolerates modest clock drift.
const SignatureMaxAge = 15 * time.Minute

// Signed lists the server-to-agent message types that must carry a valid
// signature once an agent has pinned the server key.
var Signed = map[string]bool{TypeRunScript: true, TypeListProcesses: true, TypeKillProcess: true}

// signingInput binds the signature to the target device, message type, ID,
// time and payload, so a captured command cannot be replayed to another
// device, re-labelled, or altered.
func signingInput(deviceID string, env *Envelope) []byte {
	b := []byte("opnrmm-command-v1\n")
	b = append(b, deviceID...)
	b = append(b, '\n')
	b = append(b, env.Type...)
	b = append(b, '\n')
	b = append(b, env.ID...)
	b = append(b, '\n')
	b = strconv.AppendInt(b, env.TS, 10)
	b = append(b, '\n')
	return append(b, env.Payload...)
}

// EncodeSigned builds an Envelope for deviceID and signs it with key.
func EncodeSigned(key ed25519.PrivateKey, deviceID, typ, id string, payload any) ([]byte, error) {
	env := Envelope{Type: typ, ID: id, TS: time.Now().Unix()}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		env.Payload = b
	}
	env.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(key, signingInput(deviceID, &env)))
	return json.Marshal(env)
}

// Verification errors.
var (
	ErrUnsigned     = errors.New("command is not signed")
	ErrBadSignature = errors.New("command signature is invalid")
	ErrStale        = errors.New("command timestamp is outside the allowed window")
)

// Verify checks env's signature against the pinned server key for deviceID.
func Verify(pub ed25519.PublicKey, deviceID string, env *Envelope, now time.Time) error {
	if env.Sig == "" {
		return ErrUnsigned
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, signingInput(deviceID, env), sig) {
		return ErrBadSignature
	}
	age := now.Sub(time.Unix(env.TS, 0))
	if age > SignatureMaxAge || age < -SignatureMaxAge {
		return ErrStale
	}
	return nil
}
