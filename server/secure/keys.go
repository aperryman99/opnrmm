// Package secure holds OPNRMM's server-side cryptography: encryption of
// sensitive data at rest, the server's command-signing key, and helpers for
// TLS and abuse limits.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MasterKeySize is the size of the master key in bytes (256 bits).
const MasterKeySize = 32

// LoadOrCreateMasterKey returns the 32-byte master key. It is taken, in order,
// from the OPNRMM_MASTER_KEY environment variable (base64), from keyFile if it
// exists, or freshly generated and written to keyFile with owner-only access.
func LoadOrCreateMasterKey(keyFile string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("OPNRMM_MASTER_KEY")); v != "" {
		k, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(k) != MasterKeySize {
			return nil, errors.New("OPNRMM_MASTER_KEY must be 32 bytes, base64-encoded (generate one with: openssl rand -base64 32)")
		}
		return k, nil
	}
	if b, err := os.ReadFile(keyFile); err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != MasterKeySize {
			return nil, fmt.Errorf("master key file %s is corrupt", keyFile)
		}
		_ = os.Chmod(keyFile, 0o600)
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, MasterKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writeSecretFile(keyFile, []byte(base64.StdEncoding.EncodeToString(k)+"\n")); err != nil {
		return nil, fmt.Errorf("saving master key: %w", err)
	}
	return k, nil
}

// writeSecretFile creates path with 0600 permissions, refusing to overwrite.
func writeSecretFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// deriveKey derives an independent subkey from the master key for one purpose,
// so the encryption key and the signing key are never the same bytes.
func deriveKey(master []byte, purpose string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, "opnrmm/"+purpose, n)
}

// ---------- encryption at rest ----------

// sealedPrefix marks a value encrypted by a Sealer (format version 1).
const sealedPrefix = "enc1:"

// Sealer encrypts individual database fields with AES-256-GCM.
type Sealer struct{ aead cipher.AEAD }

// NewSealer derives the field-encryption key from the master key.
func NewSealer(master []byte) (*Sealer, error) {
	k, err := deriveKey(master, "field-encryption/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// IsSealed reports whether v was produced by Seal.
func IsSealed(v string) bool { return strings.HasPrefix(v, sealedPrefix) }

// Seal encrypts plaintext. context names the field (e.g. "jobs.stdout") and is
// authenticated, so a ciphertext copied into a different column fails to open.
func (s *Sealer) Seal(plaintext, context string) string {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("secure: no randomness available: " + err.Error())
	}
	out := s.aead.Seal(nonce, nonce, []byte(plaintext), []byte(context))
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(out)
}

// ErrDecrypt means a sealed value could not be decrypted (wrong key or tampering).
var ErrDecrypt = errors.New("encrypted value could not be decrypted: wrong master key or data was tampered with")

// Open decrypts a value from Seal. Values without the sealed prefix are legacy
// plaintext and are returned unchanged so older databases keep working.
func (s *Sealer) Open(v, context string) (string, error) {
	if !IsSealed(v) {
		return v, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(v[len(sealedPrefix):])
	ns := s.aead.NonceSize()
	if err != nil || len(raw) < ns+s.aead.Overhead() {
		return "", ErrDecrypt
	}
	pt, err := s.aead.Open(nil, raw[:ns], raw[ns:], []byte(context))
	if err != nil {
		return "", ErrDecrypt
	}
	return string(pt), nil
}

// ---------- command signing ----------

// NewSigningKey derives the server's Ed25519 command-signing key from the
// master key. Agents pin the public half at enrollment and refuse commands
// that it did not sign.
func NewSigningKey(master []byte) (ed25519.PrivateKey, error) {
	seed, err := deriveKey(master, "command-signing/v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// NewAuditKey derives the key that chains audit-log entries together with
// HMAC-SHA256, so edits or deletions inside the log are detectable.
func NewAuditKey(master []byte) ([]byte, error) {
	return deriveKey(master, "audit-chain/v1", 32)
}
