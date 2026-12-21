// Package store persists OPNRMM server state in SQLite (pure Go, zero setup).
// The project plan targets PostgreSQL for production; the store is kept small
// and SQL-portable so it can move there later.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aperryman99/opnrmm/server/secure"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db       *sql.DB
	sealer   *secure.Sealer // nil: no field encryption (tests only)
	auditKey []byte
	auditMu  sync.Mutex
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  token TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  site TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  uses INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  secret_hash TEXT NOT NULL,
  site TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  platform_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  inventory TEXT NOT NULL DEFAULT '{}',
  last_metrics TEXT NOT NULL DEFAULT '{}',
  enrolled_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS metrics (
  device_id TEXT NOT NULL,
  ts INTEGER NOT NULL,
  cpu REAL, mem REAL, disk REAL
);
CREATE INDEX IF NOT EXISTS metrics_dev_ts ON metrics(device_id, ts);
CREATE TABLE IF NOT EXISTS scripts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  shell TEXT NOT NULL,
  body TEXT NOT NULL,
  os TEXT NOT NULL DEFAULT 'any',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  name TEXT NOT NULL,
  shell TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS jobs_dev ON jobs(device_id, created_at);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
`

// Open opens (creating if needed) the database at path. Production callers pass
// WithEncryption; legacy plaintext rows are encrypted in place on open.
func Open(path string, opts ...Option) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialise writers, avoids SQLITE_BUSY
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	restrictFiles(path)
	s := &Store{db: db}
	for _, o := range opts {
		if err := o(s); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating database: %w", err)
	}
	restrictFiles(path)
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func now() int64 { return time.Now().Unix() }

// RandomToken returns n random bytes hex-encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Hash returns the hex SHA-256 of s (for secrets and session tokens).
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---------- users & sessions ----------

type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
}

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(username, passwordHash string) error {
	_, err := s.db.Exec(`INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)`, username, passwordHash, now())
	return err
}

func (s *Store) UpdatePassword(userID int64, passwordHash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, passwordHash, userID)
	return err
}

func (s *Store) UserByName(username string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id,username,password_hash FROM users WHERE username=?`, username).Scan(&u.ID, &u.Username, &u.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) CreateSession(userID int64, ttl time.Duration) (string, error) {
	tok := RandomToken(32)
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)`, Hash(tok), userID, time.Now().Add(ttl).Unix())
	return tok, err
}

func (s *Store) SessionUser(token string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT u.id,u.username,u.password_hash FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.expires_at>?`, Hash(token), now()).Scan(&u.ID, &u.Username, &u.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, Hash(token))
	return err
}

// ---------- enrollment tokens ----------

type EnrollToken struct {
	Token     string `json:"token"`
	Label     string `json:"label"`
	Site      string `json:"site"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	Uses      int    `json:"uses"`
}

func (s *Store) CreateEnrollToken(label, site string, ttl time.Duration) (*EnrollToken, error) {
	t := &EnrollToken{Token: RandomToken(16), Label: label, Site: site, CreatedAt: now(), ExpiresAt: time.Now().Add(ttl).Unix()}
	_, err := s.db.Exec(`INSERT INTO enroll_tokens(token,token_hash,label,site,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
		s.seal(t.Token, "enroll_tokens.token"), Hash(t.Token), t.Label, t.Site, t.CreatedAt, t.ExpiresAt)
	return t, err
}

func (s *Store) ListEnrollTokens() ([]EnrollToken, error) {
	rows, err := s.db.Query(`SELECT token,label,site,created_at,expires_at,uses FROM enroll_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollToken{}
	for rows.Next() {
		var t EnrollToken
		if err := rows.Scan(&t.Token, &t.Label, &t.Site, &t.CreatedAt, &t.ExpiresAt, &t.Uses); err != nil {
			return nil, err
		}
		if err := s.openAll(&t.Token, "enroll_tokens.token"); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteEnrollToken(token string) error {
	_, err := s.db.Exec(`DELETE FROM enroll_tokens WHERE token_hash=?`, Hash(token))
	return err
}

// UseEnrollToken validates a token and increments its use count. Returns the site.
func (s *Store) UseEnrollToken(token string) (string, error) {
	var site string
	h := Hash(token)
	err := s.db.QueryRow(`SELECT site FROM enroll_tokens WHERE token_hash=? AND expires_at>?`, h, now()).Scan(&site)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(`UPDATE enroll_tokens SET uses=uses+1 WHERE token_hash=?`, h)
	return site, err
}

// ---------- devices ----------

type Device struct {
	ID              string          `json:"id"`
	Site            string          `json:"site"`
	Hostname        string          `json:"hostname"`
	OS              string          `json:"os"`
	Platform        string          `json:"platform"`
	PlatformVersion string          `json:"platform_version"`
	Arch            string          `json:"arch"`
	AgentVersion    string          `json:"agent_version"`
	Inventory       json.RawMessage `json:"inventory"`
	LastMetrics     json.RawMessage `json:"last_metrics"`
	EnrolledAt      int64           `json:"enrolled_at"`
	LastSeen        int64           `json:"last_seen"`
	Online          bool            `json:"online"`
	OpenAlerts      int             `json:"open_alerts"`
}

type DeviceInfo struct {
	Hostname, OS, Platform, PlatformVersion, Arch, AgentVersion string
	Inventory                                                   []byte
}

func (s *Store) CreateDevice(id, secret, site string, info DeviceInfo) error {
	_, err := s.db.Exec(`INSERT INTO devices(id,secret_hash,site,hostname,os,platform,platform_version,arch,agent_version,inventory,enrolled_at,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, Hash(secret), site, info.Hostname, info.OS, info.Platform, info.PlatformVersion, info.Arch, info.AgentVersion,
		s.seal(string(info.Inventory), "devices.inventory"), now(), now())
	return err
}

func (s *Store) AuthDevice(id, secret string) (bool, error) {
	var h string
	err := s.db.QueryRow(`SELECT secret_hash FROM devices WHERE id=?`, id).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return secretEqual(h, Hash(secret)), nil
}

func (s *Store) UpdateDeviceInfo(id string, info DeviceInfo) error {
	_, err := s.db.Exec(`UPDATE devices SET hostname=?,os=?,platform=?,platform_version=?,arch=?,agent_version=?,inventory=?,last_seen=? WHERE id=?`,
		info.Hostname, info.OS, info.Platform, info.PlatformVersion, info.Arch, info.AgentVersion, s.seal(string(info.Inventory), "devices.inventory"), now(), id)
	return err
}

func (s *Store) Touch(id string) error {
	_, err := s.db.Exec(`UPDATE devices SET last_seen=? WHERE id=?`, now(), id)
	return err
}

func (s *Store) RecordMetrics(id string, raw []byte, cpu, mem, disk float64) error {
	t := now()
	if _, err := s.db.Exec(`UPDATE devices SET last_metrics=?, last_seen=? WHERE id=?`, string(raw), t, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO metrics(device_id,ts,cpu,mem,disk) VALUES(?,?,?,?,?)`, id, t, cpu, mem, disk)
	return err
}

func (s *Store) PruneMetrics(olderThan time.Duration) error {
	_, err := s.db.Exec(`DELETE FROM metrics WHERE ts<?`, time.Now().Add(-olderThan).Unix())
	return err
}

const deviceCols = `d.id,d.site,d.hostname,d.os,d.platform,d.platform_version,d.arch,d.agent_version,d.inventory,d.last_metrics,d.enrolled_at,d.last_seen,
	(SELECT COUNT(*) FROM alerts a WHERE a.device_id=d.id AND a.resolved_at IS NULL)`

func (s *Store) scanDevice(sc interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	var inv, met string
	if err := sc.Scan(&d.ID, &d.Site, &d.Hostname, &d.OS, &d.Platform, &d.PlatformVersion, &d.Arch, &d.AgentVersion, &inv, &met, &d.EnrolledAt, &d.LastSeen, &d.OpenAlerts); err != nil {
		return d, err
	}
	err := s.openAll(&inv, "devices.inventory")
	d.Inventory, d.LastMetrics = json.RawMessage(inv), json.RawMessage(met)
	return d, err
}

func (s *Store) ListDevices() ([]*Device, error) {
	rows, err := s.db.Query(`SELECT ` + deviceCols + ` FROM devices d ORDER BY d.hostname COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := s.scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDevice(id string) (*Device, error) {
	d, err := s.scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices d WHERE d.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *Store) DeleteDevice(id string) error {
	for _, q := range []string{`DELETE FROM metrics WHERE device_id=?`, `DELETE FROM jobs WHERE device_id=?`, `DELETE FROM alerts WHERE device_id=?`, `DELETE FROM devices WHERE id=?`} {
		if _, err := s.db.Exec(q, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateDeviceSite(id, site string) error {
	_, err := s.db.Exec(`UPDATE devices SET site=? WHERE id=?`, site, id)
	return err
}

type MetricPoint struct {
	TS   int64   `json:"ts"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	Disk float64 `json:"disk"`
}

func (s *Store) Metrics(id string, since time.Duration) ([]MetricPoint, error) {
	rows, err := s.db.Query(`SELECT ts,cpu,mem,disk FROM metrics WHERE device_id=? AND ts>=? ORDER BY ts`, id, time.Now().Add(-since).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MetricPoint{}
	for rows.Next() {
		var p MetricPoint
		if err := rows.Scan(&p.TS, &p.CPU, &p.Mem, &p.Disk); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------- scripts ----------

type Script struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Shell       string `json:"shell"`
	Body        string `json:"body"`
	OS          string `json:"os"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

func (s *Store) ListScripts() ([]Script, error) {
	rows, err := s.db.Query(`SELECT id,name,description,shell,body,os,created_at,updated_at FROM scripts ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Script{}
	for rows.Next() {
		var sc Script
		if err := rows.Scan(&sc.ID, &sc.Name, &sc.Description, &sc.Shell, &sc.Body, &sc.OS, &sc.CreatedAt, &sc.UpdatedAt); err != nil {
			return nil, err
		}
		if err := s.openAll(&sc.Body, "scripts.body"); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) GetScript(id int64) (*Script, error) {
	sc := &Script{}
	err := s.db.QueryRow(`SELECT id,name,description,shell,body,os,created_at,updated_at FROM scripts WHERE id=?`, id).
		Scan(&sc.ID, &sc.Name, &sc.Description, &sc.Shell, &sc.Body, &sc.OS, &sc.CreatedAt, &sc.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return sc, s.openAll(&sc.Body, "scripts.body")
}

func (s *Store) SaveScript(sc *Script) error {
	t := now()
	if sc.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO scripts(name,description,shell,body,os,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, sc.Name, sc.Description, sc.Shell, s.seal(sc.Body, "scripts.body"), sc.OS, t, t)
		if err != nil {
			return err
		}
		sc.ID, _ = res.LastInsertId()
		sc.CreatedAt, sc.UpdatedAt = t, t
		return nil
	}
	sc.UpdatedAt = t
	_, err := s.db.Exec(`UPDATE scripts SET name=?,description=?,shell=?,body=?,os=?,updated_at=? WHERE id=?`, sc.Name, sc.Description, sc.Shell, s.seal(sc.Body, "scripts.body"), sc.OS, t, sc.ID)
	return err
}

func (s *Store) DeleteScript(id int64) error {
	_, err := s.db.Exec(`DELETE FROM scripts WHERE id=?`, id)
	return err
}

// ---------- jobs ----------

type Job struct {
	ID         string `json:"id"`
	DeviceID   string `json:"device_id"`
	Hostname   string `json:"hostname,omitempty"`
	Name       string `json:"name"`
	Shell      string `json:"shell"`
	Body       string `json:"body"`
	Status     string `json:"status"` // queued, running, success, failed, timeout
	ExitCode   *int   `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Error      string `json:"error"`
	DurationMS int64  `json:"duration_ms"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	FinishedAt *int64 `json:"finished_at"`
}

func (s *Store) CreateJob(j *Job) error {
	j.CreatedAt = now()
	_, err := s.db.Exec(`INSERT INTO jobs(id,device_id,name,shell,body,status,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		j.ID, j.DeviceID, j.Name, j.Shell, s.seal(j.Body, "jobs.body"), j.Status, j.CreatedBy, j.CreatedAt)
	return err
}

func (s *Store) SetJobStatus(id, status string) error {
	_, err := s.db.Exec(`UPDATE jobs SET status=? WHERE id=?`, status, id)
	return err
}

// FinishJob records a job's result. Only the device the job was sent to can
// finish it, and only once, so one agent cannot overwrite another's results.
func (s *Store) FinishJob(deviceID, id, status string, exit int, stdout, stderr, errMsg string, durMS int64) error {
	_, err := s.db.Exec(`UPDATE jobs SET status=?,exit_code=?,stdout=?,stderr=?,error=?,duration_ms=?,finished_at=?
		WHERE id=? AND device_id=? AND status IN ('queued','running')`,
		status, exit, s.seal(stdout, "jobs.stdout"), s.seal(stderr, "jobs.stderr"), s.seal(errMsg, "jobs.error"), durMS, now(), id, deviceID)
	return err
}

const jobCols = `j.id,j.device_id,COALESCE(d.hostname,''),j.name,j.shell,j.body,j.status,j.exit_code,j.stdout,j.stderr,j.error,j.duration_ms,j.created_by,j.created_at,j.finished_at`

func (s *Store) scanJob(sc interface{ Scan(...any) error }) (*Job, error) {
	j := &Job{}
	var exit, fin sql.NullInt64
	err := sc.Scan(&j.ID, &j.DeviceID, &j.Hostname, &j.Name, &j.Shell, &j.Body, &j.Status, &exit, &j.Stdout, &j.Stderr, &j.Error, &j.DurationMS, &j.CreatedBy, &j.CreatedAt, &fin)
	if err == nil {
		err = s.openAll(&j.Body, "jobs.body", &j.Stdout, "jobs.stdout", &j.Stderr, "jobs.stderr", &j.Error, "jobs.error")
	}
	if exit.Valid {
		v := int(exit.Int64)
		j.ExitCode = &v
	}
	if fin.Valid {
		j.FinishedAt = &fin.Int64
	}
	return j, err
}

func (s *Store) GetJob(id string) (*Job, error) {
	j, err := s.scanJob(s.db.QueryRow(`SELECT `+jobCols+` FROM jobs j LEFT JOIN devices d ON d.id=j.device_id WHERE j.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}

// ListJobs lists recent jobs, optionally for one device.
func (s *Store) ListJobs(deviceID string, limit int) ([]*Job, error) {
	q := `SELECT ` + jobCols + ` FROM jobs j LEFT JOIN devices d ON d.id=j.device_id`
	args := []any{}
	if deviceID != "" {
		q += ` WHERE j.device_id=?`
		args = append(args, deviceID)
	}
	q += ` ORDER BY j.created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Job{}
	for rows.Next() {
		j, err := s.scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// QueuedJobs returns jobs waiting for a device to come online.
func (s *Store) QueuedJobs(deviceID string) ([]*Job, error) {
	rows, err := s.db.Query(`SELECT `+jobCols+` FROM jobs j LEFT JOIN devices d ON d.id=j.device_id WHERE j.device_id=? AND j.status='queued' ORDER BY j.created_at`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Job{}
	for rows.Next() {
		j, err := s.scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// FailStaleJobs marks jobs stuck in "running" longer than d as timed out.
func (s *Store) FailStaleJobs(d time.Duration) error {
	_, err := s.db.Exec(`UPDATE jobs SET status='timeout', error='no result from agent', finished_at=? WHERE status='running' AND created_at<?`, now(), time.Now().Add(-d).Unix())
	return err
}

// ---------- alerts ----------

type Alert struct {
	ID         int64  `json:"id"`
	DeviceID   string `json:"device_id"`
	Hostname   string `json:"hostname"`
	Kind       string `json:"kind"`
	Severity   string `json:"severity"`
	Message    string `json:"message"`
	CreatedAt  int64  `json:"created_at"`
	ResolvedAt *int64 `json:"resolved_at"`
}

// OpenAlert creates an alert unless one of the same kind is already open. Returns true if created.
func (s *Store) OpenAlert(deviceID, kind, severity, msg string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE device_id=? AND kind=? AND resolved_at IS NULL`, deviceID, kind).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	_, err := s.db.Exec(`INSERT INTO alerts(device_id,kind,severity,message,created_at) VALUES(?,?,?,?,?)`, deviceID, kind, severity, msg, now())
	return err == nil, err
}

// ResolveAlerts auto-resolves open alerts of a kind for a device.
func (s *Store) ResolveAlerts(deviceID, kind string) (int64, error) {
	res, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE device_id=? AND kind=? AND resolved_at IS NULL`, now(), deviceID, kind)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) ResolveAlert(id int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved_at=? WHERE id=? AND resolved_at IS NULL`, now(), id)
	return err
}

func (s *Store) ListAlerts(openOnly bool, deviceID string, limit int) ([]Alert, error) {
	q := `SELECT a.id,a.device_id,COALESCE(d.hostname,''),a.kind,a.severity,a.message,a.created_at,a.resolved_at FROM alerts a LEFT JOIN devices d ON d.id=a.device_id WHERE 1=1`
	args := []any{}
	if openOnly {
		q += ` AND a.resolved_at IS NULL`
	}
	if deviceID != "" {
		q += ` AND a.device_id=?`
		args = append(args, deviceID)
	}
	q += ` ORDER BY a.created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		var res sql.NullInt64
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Hostname, &a.Kind, &a.Severity, &a.Message, &a.CreatedAt, &res); err != nil {
			return nil, err
		}
		if res.Valid {
			a.ResolvedAt = &res.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------- audit ----------

type AuditEntry struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
}

// Audit appends an entry. With encryption on, each entry carries an HMAC over
// the previous entry's HMAC, making the log tamper-evident (see VerifyAudit).
func (s *Store) Audit(actor, action, target, detail string) {
	if s.auditKey == nil {
		_, _ = s.db.Exec(`INSERT INTO audit(ts,actor,action,target,detail) VALUES(?,?,?,?,?)`, now(), actor, action, target, detail)
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	var lastID int64
	var prev string
	_ = s.db.QueryRow(`SELECT id, mac FROM audit ORDER BY id DESC LIMIT 1`).Scan(&lastID, &prev)
	id, ts := lastID+1, now()
	_, _ = s.db.Exec(`INSERT INTO audit(id,ts,actor,action,target,detail,mac) VALUES(?,?,?,?,?,?,?)`,
		id, ts, actor, action, target, detail, s.auditMAC(prev, id, ts, actor, action, target, detail))
}

func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT id,ts,actor,action,target,detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
