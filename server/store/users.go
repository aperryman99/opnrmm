package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Roles, from least to most privileged.
const (
	RoleViewer     = "viewer"     // read-only
	RoleTechnician = "technician" // can run scripts, manage devices and scripts
	RoleAdmin      = "admin"      // everything, including users and security settings
)

// RoleRank orders roles so handlers can require "at least" a role.
func RoleRank(role string) int {
	switch role {
	case RoleAdmin:
		return 3
	case RoleTechnician:
		return 2
	case RoleViewer:
		return 1
	}
	return 0
}

// migrate brings databases created by older versions up to date.
// Every step is idempotent so it is safe to run on each start.
func migrate(db *sql.DB) error {
	cols := []string{
		`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'`,
		`ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN totp_pending TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN last_login_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`,
	}
	for _, q := range cols {
		if _, err := db.Exec(q); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id INTEGER NOT NULL,
  code_hash TEXT NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS recovery_codes_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);`)
	return err
}

// ---------- secrets at rest ----------

// LoadOrCreateKey loads the 32-byte key used to encrypt secrets stored in the
// database, creating it (mode 0600) on first run. Keeping it outside the
// database means a leaked database backup alone does not reveal TOTP seeds.
func (s *Store) LoadOrCreateKey(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b = make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(b)+"\n"), 0o600); err != nil {
			return err
		}
		s.key = b
		return nil
	}
	if err != nil {
		return err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return fmt.Errorf("secret key %s is invalid", path)
	}
	s.key = k
	return nil
}

func (s *Store) seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if s.key == nil {
		return "", errors.New("secret key not loaded")
	}
	blk, _ := aes.NewCipher(s.key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return "v1:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func (s *Store) open(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if s.key == nil {
		return "", errors.New("secret key not loaded")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, "v1:"))
	if err != nil {
		return "", err
	}
	blk, _ := aes.NewCipher(s.key)
	gcm, _ := cipher.NewGCM(blk)
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	p, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	return string(p), err
}

// ---------- users ----------

type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	Disabled     bool   `json:"disabled"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	CreatedAt    int64  `json:"created_at"`
	LastLoginAt  int64  `json:"last_login_at"`
	PasswordHash string `json:"-"`
	totpSecret   string // sealed
	totpPending  string // sealed
	TOTPLastStep int64  `json:"-"`
}

const userCols = `u.id,u.username,u.role,u.disabled,u.totp_enabled,u.created_at,u.last_login_at,u.password_hash,u.totp_secret,u.totp_pending,u.totp_last_step`

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := sc.Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.TOTPEnabled, &u.CreatedAt, &u.LastLoginAt,
		&u.PasswordHash, &u.totpSecret, &u.totpPending, &u.TOTPLastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CountActiveAdmins counts enabled admin accounts (used to prevent lock-out).
func (s *Store) CountActiveAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	return n, err
}

var ErrUsernameTaken = errors.New("that username is already taken")

func (s *Store) CreateUser(username, passwordHash, role string) (int64, error) {
	if RoleRank(role) == 0 {
		return 0, fmt.Errorf("unknown role %q", role)
	}
	res, err := s.db.Exec(`INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)`, username, passwordHash, role, now())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, ErrUsernameTaken
		}
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListUsers() ([]*User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users u ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) GetUser(id int64) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users u WHERE u.id=?`, id))
}

func (s *Store) UserByName(username string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users u WHERE u.username=?`, username))
}

func (s *Store) UpdatePassword(userID int64, passwordHash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, passwordHash, userID)
	return err
}

func (s *Store) SetUserRole(userID int64, role string) error {
	if RoleRank(role) == 0 {
		return fmt.Errorf("unknown role %q", role)
	}
	_, err := s.db.Exec(`UPDATE users SET role=? WHERE id=?`, role, userID)
	return err
}

func (s *Store) SetUserDisabled(userID int64, disabled bool) error {
	_, err := s.db.Exec(`UPDATE users SET disabled=? WHERE id=?`, disabled, userID)
	if err == nil && disabled {
		err = s.DeleteUserSessions(userID, "")
	}
	return err
}

func (s *Store) DeleteUser(userID int64) error {
	if _, err := s.db.Exec(`DELETE FROM users WHERE id=?`, userID); err != nil {
		return err
	}
	_, _ = s.db.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, userID)
	return s.DeleteUserSessions(userID, "")
}

func (s *Store) TouchLogin(userID int64) {
	_, _ = s.db.Exec(`UPDATE users SET last_login_at=? WHERE id=?`, now(), userID)
}

// ---------- two-factor (TOTP) ----------

// TOTPSecret returns the user's active TOTP seed (base32).
func (s *Store) TOTPSecret(u *User) (string, error) { return s.open(u.totpSecret) }

// TOTPPending returns the seed of a setup that has not been confirmed yet.
func (s *Store) TOTPPending(u *User) (string, error) { return s.open(u.totpPending) }

// SetTOTPPending stores a new seed that becomes active once the user proves
// they can generate codes from it.
func (s *Store) SetTOTPPending(userID int64, secret string) error {
	sealed, err := s.seal(secret)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE users SET totp_pending=? WHERE id=?`, sealed, userID)
	return err
}

// EnableTOTP activates the pending seed and replaces the recovery codes.
func (s *Store) EnableTOTP(userID int64, secret string, step int64, recoveryCodes []string) error {
	sealed, err := s.seal(secret)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET totp_secret=?, totp_pending='', totp_enabled=1, totp_last_step=? WHERE id=?`, sealed, step, userID); err != nil {
		return err
	}
	if err := replaceRecoveryCodes(tx, userID, recoveryCodes); err != nil {
		return err
	}
	return tx.Commit()
}

// DisableTOTP removes two-factor from an account (user request or admin reset).
func (s *Store) DisableTOTP(userID int64) error {
	if _, err := s.db.Exec(`UPDATE users SET totp_secret='', totp_pending='', totp_enabled=0, totp_last_step=0 WHERE id=?`, userID); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, userID)
	return err
}

// UseTOTPStep records the time step of an accepted code. It returns false if
// that step (or a later one) was already used, which blocks code replay.
func (s *Store) UseTOTPStep(userID, step int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func replaceRecoveryCodes(tx *sql.Tx, userID int64, codes []string) error {
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, c := range codes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)`, userID, Hash(NormalizeRecoveryCode(c))); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ReplaceRecoveryCodes(userID int64, codes []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceRecoveryCodes(tx, userID, codes); err != nil {
		return err
	}
	return tx.Commit()
}

// UseRecoveryCode consumes a one-time recovery code. It returns false if the
// code is wrong or already used.
func (s *Store) UseRecoveryCode(userID int64, code string) (bool, error) {
	res, err := s.db.Exec(`UPDATE recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL`,
		now(), userID, Hash(NormalizeRecoveryCode(code)))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) RecoveryCodesLeft(userID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// NormalizeRecoveryCode makes recovery codes case- and dash-insensitive.
func NormalizeRecoveryCode(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	return strings.NewReplacer("-", "", " ", "").Replace(c)
}

// ---------- sessions ----------

func (s *Store) CreateSession(userID int64, ttl time.Duration) (string, error) {
	tok := RandomToken(32)
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)`, Hash(tok), userID, time.Now().Add(ttl).Unix(), now())
	return tok, err
}

// SessionUser returns the user for a valid, unexpired session of an enabled account.
func (s *Store) SessionUser(token string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0`, Hash(token), now()))
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, Hash(token))
	return err
}

// DeleteUserSessions signs a user out everywhere, except the session whose
// token is keepToken (pass "" to end them all).
func (s *Store) DeleteUserSessions(userID int64, keepToken string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, userID, Hash(keepToken))
	return err
}

func (s *Store) PruneSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at<=?`, now())
	return err
}

// ---------- settings ----------

func (s *Store) Setting(key, def string) string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v); err != nil {
		return def
	}
	return v
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// DeleteSessionsWithout2FA signs out everyone who has not set up two-factor,
// used when an admin starts requiring it.
func (s *Store) DeleteSessionsWithout2FA() error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE totp_enabled=0)`)
	return err
}
