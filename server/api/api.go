// Package api implements the OPNRMM REST API used by the web UI.
// Every UI action is an API call, so the same endpoints can be scripted.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aperryman99/opnrmm/internal/protocol"
	"github.com/aperryman99/opnrmm/server/gateway"
	"github.com/aperryman99/opnrmm/server/store"
	"golang.org/x/crypto/bcrypt"
)

const sessionCookie = "opnrmm_session"

type API struct {
	st      *store.Store
	hub     *gateway.Hub
	log     *slog.Logger
	version string
	limiter *loginLimiter
}

func New(st *store.Store, hub *gateway.Hub, log *slog.Logger, version string) *API {
	return &API{st: st, hub: hub, log: log, version: version, limiter: &loginLimiter{fails: map[string][]time.Time{}}}
}

type ctxKey struct{}

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxKey{}).(*store.User)
	return u
}

// Register mounts all routes on mux.
func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": a.version})
	})

	auth := func(p string, h http.HandlerFunc) { mux.Handle(p, a.requireAuth(h)) }
	auth("GET /api/me", a.me)
	auth("POST /api/me/password", a.changePassword)
	auth("GET /api/summary", a.summary)
	auth("GET /api/devices", a.listDevices)
	auth("GET /api/devices/{id}", a.getDevice)
	auth("PATCH /api/devices/{id}", a.patchDevice)
	auth("DELETE /api/devices/{id}", a.deleteDevice)
	auth("GET /api/devices/{id}/metrics", a.deviceMetrics)
	auth("GET /api/devices/{id}/jobs", a.deviceJobs)
	auth("GET /api/devices/{id}/processes", a.deviceProcesses)
	auth("POST /api/devices/{id}/processes/{pid}/kill", a.killProcess)
	auth("POST /api/run", a.run)
	auth("GET /api/jobs", a.listJobs)
	auth("GET /api/jobs/{id}", a.getJob)
	auth("GET /api/scripts", a.listScripts)
	auth("POST /api/scripts", a.saveScript)
	auth("PUT /api/scripts/{id}", a.saveScript)
	auth("DELETE /api/scripts/{id}", a.deleteScript)
	auth("GET /api/alerts", a.listAlerts)
	auth("POST /api/alerts/{id}/resolve", a.resolveAlert)
	auth("GET /api/enroll-tokens", a.listTokens)
	auth("POST /api/enroll-tokens", a.createToken)
	auth("DELETE /api/enroll-tokens/{token}", a.deleteToken)
	auth("GET /api/audit", a.listAudit)
}

func (a *API) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tok string
		if c, err := r.Cookie(sessionCookie); err == nil {
			tok = c.Value
		} else if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok = strings.TrimPrefix(h, "Bearer ")
		}
		u, err := a.st.SessionUser(tok)
		if tok == "" || err != nil {
			writeErr(w, 401, "not signed in")
			return
		}
		// CSRF defence for cookie sessions: state-changing calls must be same-origin JSON.
		if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "opnrmm" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			writeErr(w, 403, "missing X-Requested-With header")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	return json.NewDecoder(r.Body).Decode(v)
}

func (a *API) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "not found")
		return
	}
	a.log.Error("api error", "err", err)
	writeErr(w, 500, "internal error")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------- auth ----------

type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

// allow permits at most 10 failed attempts per IP per 15 minutes.
func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	keep := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	l.fails[ip] = keep
	return len(keep) < 10
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	l.fails[ip] = append(l.fails[ip], time.Now())
	l.mu.Unlock()
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !a.limiter.allow(ip) {
		writeErr(w, 429, "too many failed sign-in attempts, try again in 15 minutes")
		return
	}
	var req struct{ Username, Password string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u, err := a.st.UserByName(req.Username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		a.limiter.fail(ip)
		a.st.Audit(req.Username, "auth.login_failed", "", ip)
		writeErr(w, 401, "wrong username or password")
		return
	}
	tok, err := a.st.CreateSession(u.ID, 12*time.Hour)
	if err != nil {
		a.fail(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil, MaxAge: 12 * 3600})
	a.st.Audit(u.Username, "auth.login", "", ip)
	writeJSON(w, 200, u)
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = a.st.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"user": userFrom(r), "version": a.version})
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u := userFrom(r)
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Current)) != nil {
		writeErr(w, 400, "current password is wrong")
		return
	}
	if len(req.New) < 10 {
		writeErr(w, 400, "new password must be at least 10 characters")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if err := a.st.UpdatePassword(u.ID, string(h)); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.password_changed", "", "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- devices ----------

func (a *API) decorate(ds ...*store.Device) {
	for _, d := range ds {
		d.Online = a.hub.Online(d.ID)
	}
}

func (a *API) summary(w http.ResponseWriter, r *http.Request) {
	devs, err := a.st.ListDevices()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.decorate(devs...)
	byOS := map[string]int{}
	online := 0
	for _, d := range devs {
		byOS[d.OS]++
		if d.Online {
			online++
		}
	}
	alerts, _ := a.st.ListAlerts(true, "", 500)
	sev := map[string]int{}
	for _, al := range alerts {
		sev[al.Severity]++
	}
	jobs, _ := a.st.ListJobs("", 8)
	recentAlerts := alerts
	if len(recentAlerts) > 8 {
		recentAlerts = recentAlerts[:8]
	}
	writeJSON(w, 200, map[string]any{
		"devices": len(devs), "online": online, "offline": len(devs) - online, "by_os": byOS,
		"open_alerts": len(alerts), "alerts_by_severity": sev, "recent_alerts": recentAlerts, "recent_jobs": jobs,
	})
}

func (a *API) listDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := a.st.ListDevices()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.decorate(devs...)
	writeJSON(w, 200, devs)
}

func (a *API) getDevice(w http.ResponseWriter, r *http.Request) {
	d, err := a.st.GetDevice(r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.decorate(d)
	writeJSON(w, 200, d)
}

func (a *API) patchDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site *string `json:"site"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	id := r.PathValue("id")
	if req.Site != nil {
		if err := a.st.UpdateDeviceSite(id, strings.TrimSpace(*req.Site)); err != nil {
			a.fail(w, err)
			return
		}
		a.st.Audit(userFrom(r).Username, "device.updated", id, "site="+*req.Site)
	}
	a.getDevice(w, r)
}

func (a *API) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.st.DeleteDevice(id); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "device.deleted", id, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) deviceMetrics(w http.ResponseWriter, r *http.Request) {
	rng, err := time.ParseDuration(r.URL.Query().Get("range"))
	if err != nil || rng <= 0 || rng > 7*24*time.Hour {
		rng = time.Hour
	}
	pts, err := a.st.Metrics(r.PathValue("id"), rng)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, pts)
}

func (a *API) deviceJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.st.ListJobs(r.PathValue("id"), 50)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, jobs)
}

func (a *API) deviceProcesses(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	env, err := a.hub.Request(ctx, r.PathValue("id"), protocol.TypeListProcesses, nil)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	var pl protocol.ProcList
	_ = json.Unmarshal(env.Payload, &pl)
	if pl.Error != "" {
		writeErr(w, 500, pl.Error)
		return
	}
	writeJSON(w, 200, pl.Processes)
}

func (a *API) killProcess(w http.ResponseWriter, r *http.Request) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		writeErr(w, 400, "bad pid")
		return
	}
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	env, err := a.hub.Request(ctx, id, protocol.TypeKillProcess, protocol.KillProcess{PID: int32(pid)})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	var res protocol.ProcList
	_ = json.Unmarshal(env.Payload, &res)
	a.st.Audit(userFrom(r).Username, "process.kill", id, fmt.Sprintf("pid=%d %s", pid, res.Error))
	if res.Error != "" {
		writeErr(w, 500, res.Error)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- jobs ----------

var validShells = map[string]bool{"auto": true, "bash": true, "sh": true, "zsh": true, "powershell": true, "pwsh": true, "cmd": true, "python": true}

func (a *API) run(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceIDs  []string `json:"device_ids"`
		ScriptID   int64    `json:"script_id"`
		Name       string   `json:"name"`
		Shell      string   `json:"shell"`
		Script     string   `json:"script"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	if req.ScriptID != 0 {
		sc, err := a.st.GetScript(req.ScriptID)
		if err != nil {
			a.fail(w, err)
			return
		}
		req.Name, req.Shell, req.Script = sc.Name, sc.Shell, sc.Body
	}
	if req.Shell == "" {
		req.Shell = "auto"
	}
	if !validShells[req.Shell] {
		writeErr(w, 400, "unknown shell")
		return
	}
	if strings.TrimSpace(req.Script) == "" || len(req.DeviceIDs) == 0 {
		writeErr(w, 400, "script and at least one device are required")
		return
	}
	if req.Name == "" {
		req.Name = "Ad-hoc command"
	}
	if req.TimeoutSec <= 0 || req.TimeoutSec > 3600 {
		req.TimeoutSec = 300
	}
	u := userFrom(r)
	jobs := []*store.Job{}
	for _, id := range req.DeviceIDs {
		if _, err := a.st.GetDevice(id); err != nil {
			continue
		}
		j := &store.Job{ID: store.RandomToken(8), DeviceID: id, Name: req.Name, Shell: req.Shell, Body: req.Script, Status: "queued", CreatedBy: u.Username}
		if err := a.st.CreateJob(j); err != nil {
			a.fail(w, err)
			return
		}
		if err := a.hub.DispatchJob(j, req.TimeoutSec); err == nil {
			j.Status = "running"
		}
		a.st.Audit(u.Username, "script.run", id, req.Name)
		jobs = append(jobs, j)
	}
	writeJSON(w, 200, jobs)
}

func (a *API) listJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.st.ListJobs("", 100)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, jobs)
}

func (a *API) getJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.st.GetJob(r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, j)
}

// ---------- scripts ----------

func (a *API) listScripts(w http.ResponseWriter, r *http.Request) {
	s, err := a.st.ListScripts()
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, s)
}

func (a *API) saveScript(w http.ResponseWriter, r *http.Request) {
	var sc store.Script
	if err := readJSON(r, &sc); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	if idStr := r.PathValue("id"); idStr != "" {
		sc.ID, _ = strconv.ParseInt(idStr, 10, 64)
	} else {
		sc.ID = 0
	}
	sc.Name = strings.TrimSpace(sc.Name)
	if sc.Name == "" || strings.TrimSpace(sc.Body) == "" {
		writeErr(w, 400, "name and script body are required")
		return
	}
	if !validShells[sc.Shell] {
		writeErr(w, 400, "unknown shell")
		return
	}
	if sc.OS == "" {
		sc.OS = "any"
	}
	if err := a.st.SaveScript(&sc); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "script.saved", strconv.FormatInt(sc.ID, 10), sc.Name)
	writeJSON(w, 200, sc)
}

func (a *API) deleteScript(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := a.st.DeleteScript(id); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "script.deleted", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- alerts ----------

func (a *API) listAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	al, err := a.st.ListAlerts(q.Get("status") != "all", q.Get("device"), 200)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, al)
}

func (a *API) resolveAlert(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := a.st.ResolveAlert(id); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "alert.resolved", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- enrollment ----------

func (a *API) listTokens(w http.ResponseWriter, r *http.Request) {
	t, err := a.st.ListEnrollTokens()
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, t)
}

func (a *API) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label     string `json:"label"`
		Site      string `json:"site"`
		ExpiresIn int    `json:"expires_in_hours"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	if req.ExpiresIn <= 0 || req.ExpiresIn > 24*365 {
		req.ExpiresIn = 24 * 7
	}
	if req.Site == "" {
		req.Site = "Default"
	}
	if req.Label == "" {
		req.Label = req.Site + " installer"
	}
	t, err := a.st.CreateEnrollToken(req.Label, req.Site, time.Duration(req.ExpiresIn)*time.Hour)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "enroll_token.created", t.Label, t.Site)
	writeJSON(w, 200, t)
}

func (a *API) deleteToken(w http.ResponseWriter, r *http.Request) {
	if err := a.st.DeleteEnrollToken(r.PathValue("token")); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "enroll_token.revoked", "", "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) listAudit(w http.ResponseWriter, r *http.Request) {
	e, err := a.st.ListAudit(300)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, e)
}
