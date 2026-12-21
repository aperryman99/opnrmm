package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"

	"github.com/aperryman99/opnrmm/server/secure"
)

// Option configures Open.
type Option func(*Store) error

// WithEncryption turns on encryption at rest for sensitive fields (script
// bodies, job commands and output, device inventory, enrollment tokens) and
// HMAC chaining of the audit log, using keys derived from master.
func WithEncryption(master []byte) Option {
	return func(s *Store) error {
		sl, err := secure.NewSealer(master)
		if err != nil {
			return err
		}
		ak, err := secure.NewAuditKey(master)
		if err != nil {
			return err
		}
		s.sealer, s.auditKey = sl, ak
		return nil
	}
}

// Encrypted reports whether field encryption is on.
func (s *Store) Encrypted() bool { return s.sealer != nil }

func (s *Store) seal(v, field string) string {
	if s.sealer == nil || v == "" {
		return v
	}
	return s.sealer.Seal(v, field)
}

func (s *Store) open(v, field string) (string, error) {
	if s.sealer == nil {
		return v, nil
	}
	return s.sealer.Open(v, field)
}

// openAll decrypts several fields in place, stopping at the first error.
func (s *Store) openAll(fields ...any) error {
	for i := 0; i < len(fields); i += 2 {
		p, name := fields[i].(*string), fields[i+1].(string)
		v, err := s.open(*p, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		*p = v
	}
	return nil
}

// secretEqual compares two hex hashes in constant time.
func secretEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// restrictFiles makes the database and its WAL/SHM files owner-only.
func restrictFiles(path string) {
	for _, suf := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(path+suf, 0o600)
	}
}

func (s *Store) hasColumn(table, col string) (bool, error) {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return false, err
		}
		if n == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migrate adds columns introduced after v0.1 and encrypts legacy plaintext.
func (s *Store) migrate() error {
	adds := []struct{ table, col, ddl string }{
		{"enroll_tokens", "token_hash", `ALTER TABLE enroll_tokens ADD COLUMN token_hash TEXT NOT NULL DEFAULT ''`},
		{"audit", "mac", `ALTER TABLE audit ADD COLUMN mac TEXT NOT NULL DEFAULT ''`},
	}
	for _, a := range adds {
		ok, err := s.hasColumn(a.table, a.col)
		if err != nil {
			return err
		}
		if !ok {
			if _, err := s.db.Exec(a.ddl); err != nil {
				return err
			}
		}
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS enroll_tokens_hash ON enroll_tokens(token_hash)`); err != nil {
		return err
	}
	// Tokens are looked up by hash; the readable token is kept only (encrypted)
	// so the UI can show the install command again.
	if _, err := s.db.Exec(`UPDATE enroll_tokens SET token_hash=token WHERE token_hash=''`); err != nil {
		return err
	}
	if err := s.reseal(`SELECT rowid, token, token_hash FROM enroll_tokens`, func(tx *sql.Tx, id int64, vals []string) error {
		tok, h := vals[0], vals[1]
		if h == tok { // legacy row: token_hash was seeded with the raw token above
			h = Hash(tok)
		}
		_, err := tx.Exec(`UPDATE enroll_tokens SET token=?, token_hash=? WHERE rowid=?`, s.seal(tok, "enroll_tokens.token"), h, id)
		return err
	}); err != nil {
		return err
	}
	if s.sealer == nil {
		return nil
	}
	if err := s.reseal(`SELECT rowid, body FROM scripts`, func(tx *sql.Tx, id int64, v []string) error {
		_, err := tx.Exec(`UPDATE scripts SET body=? WHERE rowid=?`, s.seal(v[0], "scripts.body"), id)
		return err
	}); err != nil {
		return err
	}
	if err := s.reseal(`SELECT rowid, body, stdout, stderr, error FROM jobs`, func(tx *sql.Tx, id int64, v []string) error {
		_, err := tx.Exec(`UPDATE jobs SET body=?, stdout=?, stderr=?, error=? WHERE rowid=?`,
			s.seal(v[0], "jobs.body"), s.seal(v[1], "jobs.stdout"), s.seal(v[2], "jobs.stderr"), s.seal(v[3], "jobs.error"), id)
		return err
	}); err != nil {
		return err
	}
	return s.reseal(`SELECT rowid, inventory FROM devices`, func(tx *sql.Tx, id int64, v []string) error {
		_, err := tx.Exec(`UPDATE devices SET inventory=? WHERE rowid=?`, s.seal(v[0], "devices.inventory"), id)
		return err
	})
}

// reseal runs fix in one transaction for every row where any selected text
// column is still plaintext (or, for enroll tokens, has no proper hash yet).
func (s *Store) reseal(query string, fix func(tx *sql.Tx, rowid int64, vals []string) error) error {
	rows, err := s.db.Query(query)
	if err != nil {
		return err
	}
	type row struct {
		id   int64
		vals []string
	}
	var todo []row
	for rows.Next() {
		cols, _ := rows.Columns()
		dest := make([]any, len(cols))
		var id int64
		vals := make([]string, len(cols)-1)
		dest[0] = &id
		for i := range vals {
			dest[i+1] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			rows.Close()
			return err
		}
		need := false
		for i, v := range vals {
			if cols[i+1] == "token_hash" {
				need = need || v == vals[0]
				continue
			}
			if v != "" && !secure.IsSealed(v) && s.sealer != nil {
				need = true
			}
		}
		if need {
			todo = append(todo, row{id, vals})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(todo) == 0 {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range todo {
		if err := fix(tx, r.id, r.vals); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- tamper-evident audit log ----------

func (s *Store) auditMAC(prev string, id, ts int64, actor, action, target, detail string) string {
	m := hmac.New(sha256.New, s.auditKey)
	for _, f := range []string{prev, strconv.FormatInt(id, 10), strconv.FormatInt(ts, 10), actor, action, target, detail} {
		m.Write([]byte(strconv.Itoa(len(f))))
		m.Write([]byte{':'})
		m.Write([]byte(f))
	}
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyAudit walks the audit log and checks its HMAC chain. It returns the
// number of entries checked and an error naming the first entry that was
// altered, inserted or removed. Entries written before chaining was enabled
// (empty MAC, at the start of the log) are skipped.
func (s *Store) VerifyAudit() (int, error) {
	if s.auditKey == nil {
		return 0, fmt.Errorf("audit verification needs the master key")
	}
	rows, err := s.db.Query(`SELECT id,ts,actor,action,target,detail,mac FROM audit ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev, checked, started := "", 0, false
	var lastID int64
	for rows.Next() {
		var e AuditEntry
		var mac string
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Detail, &mac); err != nil {
			return checked, err
		}
		if mac == "" && !started {
			lastID = e.ID
			continue
		}
		if started && e.ID != lastID+1 {
			return checked, fmt.Errorf("audit entries %d to %d are missing", lastID+1, e.ID-1)
		}
		started = true
		if !hmac.Equal([]byte(mac), []byte(s.auditMAC(prev, e.ID, e.TS, e.Actor, e.Action, e.Target, e.Detail))) {
			return checked, fmt.Errorf("audit entry %d was modified", e.ID)
		}
		prev, lastID = mac, e.ID
		checked++
	}
	return checked, rows.Err()
}
