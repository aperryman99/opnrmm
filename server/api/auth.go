package api

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aperryman99/opnrmm/server/store"
	"github.com/aperryman99/opnrmm/server/totp"
	"golang.org/x/crypto/bcrypt"
	"rsc.io/qr"
)

const (
	sessionTTL       = 12 * time.Hour
	challengeTTL     = 5 * time.Minute
	challengeTries   = 5
	recoveryCodeN    = 10
	minPasswordLen   = 10
	settingRequire2F = "security.require_2fa"
	totpIssuer       = "OPNRMM"
)

// dummyHash is compared against when the username does not exist, so a
// failed sign-in takes the same time whether or not the account exists.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("opnrmm-timing-equaliser"), bcrypt.DefaultCost)

// ---------- rate limiting ----------

type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

// allow permits at most 10 failed attempts per IP per 15 minutes
// (passwords and two-factor codes count together).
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

// ---------- two-step sign-in challenges ----------

// A challenge is issued after a correct password when a second factor is
// still needed. It is short-lived, single-use and allows few attempts.
type challenge struct {
	userID   int64
	setup    bool // the user must enrol an authenticator before signing in
	expires  time.Time
	attempts int
}

type challenges struct {
	mu sync.Mutex
	m  map[string]*challenge
}

func (c *challenges) create(userID int64, setup bool) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	tok := store.RandomToken(24)
	c.m[tok] = &challenge{userID: userID, setup: setup, expires: now.Add(challengeTTL)}
	return tok
}

// get returns the challenge and counts an attempt; it is removed once
// expired or out of attempts.
func (c *challenges) get(tok string) *challenge {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.m[tok]
	if ch == nil {
		return nil
	}
	if time.Now().After(ch.expires) || ch.attempts >= challengeTries {
		delete(c.m, tok)
		return nil
	}
	ch.attempts++
	return ch
}

func (c *challenges) done(tok string) {
	c.mu.Lock()
	delete(c.m, tok)
	c.mu.Unlock()
}

// ---------- helpers ----------

func (a *API) require2FA() bool { return a.st.Setting(settingRequire2F, "false") == "true" }

func newRecoveryCodes() []string {
	out := make([]string, recoveryCodeN)
	for i := range out {
		t := store.RandomToken(5) // 40 bits, single use, rate limited
		out[i] = t[:5] + "-" + t[5:]
	}
	return out
}

func qrDataURL(text string) string {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	c.Scale = 6
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())
}

type enrolment struct {
	Secret string `json:"secret"`
	URI    string `json:"otpauth_uri"`
	QR     string `json:"qr"`
}

func (a *API) startEnrolment(u *store.User) (*enrolment, error) {
	secret := totp.NewSecret()
	if err := a.st.SetTOTPPending(u.ID, secret); err != nil {
		return nil, err
	}
	uri := totp.URI(totpIssuer, u.Username, secret)
	return &enrolment{Secret: secret, URI: uri, QR: qrDataURL(uri)}, nil
}

// checkSecondFactor accepts a current authenticator code or an unused
// recovery code. usedRecovery reports which one matched.
func (a *API) checkSecondFactor(u *store.User, code string) (ok, usedRecovery bool, err error) {
	code = strings.TrimSpace(code)
	if isDigits(strings.ReplaceAll(code, " ", "")) {
		secret, err := a.st.TOTPSecret(u)
		if err != nil {
			return false, false, err
		}
		step, valid := totp.Validate(secret, code, time.Now(), u.TOTPLastStep)
		if !valid {
			return false, false, nil
		}
		fresh, err := a.st.UseTOTPStep(u.ID, step)
		return fresh, false, err
	}
	ok, err = a.st.UseRecoveryCode(u.ID, code)
	return ok, ok, err
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func validPassword(pw string) string {
	if len(pw) < minPasswordLen {
		return "password must be at least 10 characters"
	}
	if len(pw) > 72 { // bcrypt limit
		return "password must be at most 72 characters"
	}
	return ""
}

func validUsername(n string) string {
	if len(n) < 2 || len(n) > 64 {
		return "username must be 2 to 64 characters"
	}
	for _, r := range n {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-@", r)) {
			return "username may only contain letters, digits and . _ - @"
		}
	}
	return ""
}

func (a *API) startSession(w http.ResponseWriter, r *http.Request, u *store.User) error {
	tok, err := a.st.CreateSession(u.ID, sessionTTL)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil, MaxAge: int(sessionTTL.Seconds())})
	a.st.TouchLogin(u.ID)
	return nil
}

func currentSession(r *http.Request) string {
	s, _ := r.Context().Value(sessionKey{}).(string)
	return s
}

// ---------- sign-in ----------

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
	u, err := a.st.UserByName(strings.TrimSpace(req.Username))
	hash := dummyHash
	if err == nil {
		hash = []byte(u.PasswordHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) != nil || err != nil {
		a.limiter.fail(ip)
		a.st.Audit(req.Username, "auth.login_failed", "", ip)
		writeErr(w, 401, "wrong username or password")
		return
	}
	if u.Disabled {
		a.st.Audit(u.Username, "auth.login_disabled", "", ip)
		writeErr(w, 403, "this account is disabled, ask an administrator")
		return
	}
	if u.TOTPEnabled {
		writeJSON(w, 200, map[string]any{"mfa_required": true, "challenge": a.challenges.create(u.ID, false)})
		return
	}
	if a.require2FA() {
		enr, err := a.startEnrolment(u)
		if err != nil {
			a.fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"mfa_setup_required": true, "challenge": a.challenges.create(u.ID, true), "enrolment": enr})
		return
	}
	if err := a.startSession(w, r, u); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.login", "", ip)
	writeJSON(w, 200, map[string]any{"user": u})
}

// loginVerify completes a two-step sign-in with an authenticator code or a
// recovery code, or finishes a forced enrolment.
func (a *API) loginVerify(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !a.limiter.allow(ip) {
		writeErr(w, 429, "too many failed sign-in attempts, try again in 15 minutes")
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	ch := a.challenges.get(req.Challenge)
	if ch == nil {
		writeErr(w, 401, "sign-in expired, please start again")
		return
	}
	u, err := a.st.GetUser(ch.userID)
	if err != nil || u.Disabled {
		a.challenges.done(req.Challenge)
		writeErr(w, 401, "sign-in expired, please start again")
		return
	}
	resp := map[string]any{"user": u}
	if ch.setup {
		pending, err := a.st.TOTPPending(u)
		if err != nil || pending == "" {
			a.challenges.done(req.Challenge)
			writeErr(w, 401, "sign-in expired, please start again")
			return
		}
		step, ok := totp.Validate(pending, req.Code, time.Now(), 0)
		if !ok {
			a.limiter.fail(ip)
			a.st.Audit(u.Username, "auth.2fa_failed", "", ip)
			writeErr(w, 401, "that code is not right, check the time on your phone and try again")
			return
		}
		codes := newRecoveryCodes()
		if err := a.st.EnableTOTP(u.ID, pending, step, codes); err != nil {
			a.fail(w, err)
			return
		}
		u.TOTPEnabled = true
		resp["recovery_codes"] = codes
		a.st.Audit(u.Username, "auth.2fa_enabled", "", ip)
	} else {
		ok, usedRecovery, err := a.checkSecondFactor(u, req.Code)
		if err != nil {
			a.fail(w, err)
			return
		}
		if !ok {
			a.limiter.fail(ip)
			a.st.Audit(u.Username, "auth.2fa_failed", "", ip)
			writeErr(w, 401, "that code is not right or was already used")
			return
		}
		if usedRecovery {
			left, _ := a.st.RecoveryCodesLeft(u.ID)
			resp["recovery_codes_left"] = left
			a.st.Audit(u.Username, "auth.recovery_code_used", "", ip+" left="+strconv.Itoa(left))
		}
	}
	a.challenges.done(req.Challenge)
	if err := a.startSession(w, r, u); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.login", "", ip+" 2fa")
	writeJSON(w, 200, resp)
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = a.st.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- my account ----------

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	left := 0
	if u.TOTPEnabled {
		left, _ = a.st.RecoveryCodesLeft(u.ID)
	}
	writeJSON(w, 200, map[string]any{"user": u, "version": a.version, "require_2fa": a.require2FA(), "recovery_codes_left": left})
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
	if msg := validPassword(req.New); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if err := a.st.UpdatePassword(u.ID, string(h)); err != nil {
		a.fail(w, err)
		return
	}
	// A password change signs out every other browser.
	_ = a.st.DeleteUserSessions(u.ID, currentSession(r))
	a.st.Audit(u.Username, "auth.password_changed", "", "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) totpSetup(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if u.TOTPEnabled {
		writeErr(w, 400, "two-factor is already on; turn it off first to move to a new phone")
		return
	}
	enr, err := a.startEnrolment(u)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, enr)
}

func (a *API) totpEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u := userFrom(r)
	pending, err := a.st.TOTPPending(u)
	if err != nil {
		a.fail(w, err)
		return
	}
	if pending == "" {
		writeErr(w, 400, "start the setup first")
		return
	}
	step, ok := totp.Validate(pending, req.Code, time.Now(), 0)
	if !ok {
		writeErr(w, 400, "that code is not right, check the time on your phone and try again")
		return
	}
	codes := newRecoveryCodes()
	if err := a.st.EnableTOTP(u.ID, pending, step, codes); err != nil {
		a.fail(w, err)
		return
	}
	_ = a.st.DeleteUserSessions(u.ID, currentSession(r))
	a.st.Audit(u.Username, "auth.2fa_enabled", "", clientIP(r))
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

func (a *API) totpDisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u := userFrom(r)
	if !u.TOTPEnabled {
		writeErr(w, 400, "two-factor is not on")
		return
	}
	if a.require2FA() {
		writeErr(w, 400, "your organisation requires two-factor sign-in, so it cannot be turned off")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		writeErr(w, 400, "password is wrong")
		return
	}
	ok, _, err := a.checkSecondFactor(u, req.Code)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !ok {
		writeErr(w, 400, "that code is not right or was already used")
		return
	}
	if err := a.st.DisableTOTP(u.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.2fa_disabled", "", clientIP(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) regenRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	u := userFrom(r)
	if !u.TOTPEnabled {
		writeErr(w, 400, "two-factor is not on")
		return
	}
	ok, _, err := a.checkSecondFactor(u, req.Code)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !ok {
		writeErr(w, 400, "that code is not right or was already used")
		return
	}
	codes := newRecoveryCodes()
	if err := a.st.ReplaceRecoveryCodes(u.ID, codes); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.recovery_codes_regenerated", "", "")
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

func (a *API) revokeMySessions(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if err := a.st.DeleteUserSessions(u.ID, currentSession(r)); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(u.Username, "auth.sessions_revoked", "", "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- user management (admin) ----------

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := a.st.ListUsers()
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, 200, us)
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if msg := validUsername(req.Username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validPassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if store.RoleRank(req.Role) == 0 {
		writeErr(w, 400, "role must be admin, technician or viewer")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	id, err := a.st.CreateUser(req.Username, string(h), req.Role)
	if err == store.ErrUsernameTaken {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "user.created", req.Username, "role="+req.Role)
	u, _ := a.st.GetUser(id)
	writeJSON(w, 201, u)
}

func (a *API) targetUser(w http.ResponseWriter, r *http.Request) *store.User {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad user id")
		return nil
	}
	u, err := a.st.GetUser(id)
	if err != nil {
		a.fail(w, err)
		return nil
	}
	return u
}

// wouldRemoveLastAdmin reports whether taking admin rights from t (by role
// change, disabling or deleting) would leave no active administrator.
func (a *API) wouldRemoveLastAdmin(t *store.User) bool {
	if t.Role != store.RoleAdmin || t.Disabled {
		return false
	}
	n, err := a.st.CountActiveAdmins()
	return err != nil || n <= 1
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request) {
	t := a.targetUser(w, r)
	if t == nil {
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
		Password *string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	me := userFrom(r)
	if req.Role != nil && *req.Role != t.Role {
		if store.RoleRank(*req.Role) == 0 {
			writeErr(w, 400, "role must be admin, technician or viewer")
			return
		}
		if a.wouldRemoveLastAdmin(t) {
			writeErr(w, 400, "there must be at least one active administrator")
			return
		}
		if err := a.st.SetUserRole(t.ID, *req.Role); err != nil {
			a.fail(w, err)
			return
		}
		a.st.Audit(me.Username, "user.role_changed", t.Username, t.Role+" -> "+*req.Role)
	}
	if req.Disabled != nil && *req.Disabled != t.Disabled {
		if *req.Disabled {
			if t.ID == me.ID {
				writeErr(w, 400, "you cannot disable your own account")
				return
			}
			if a.wouldRemoveLastAdmin(t) {
				writeErr(w, 400, "there must be at least one active administrator")
				return
			}
		}
		if err := a.st.SetUserDisabled(t.ID, *req.Disabled); err != nil {
			a.fail(w, err)
			return
		}
		a.st.Audit(me.Username, map[bool]string{true: "user.disabled", false: "user.enabled"}[*req.Disabled], t.Username, "")
	}
	if req.Password != nil {
		if msg := validPassword(*req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		h, _ := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err := a.st.UpdatePassword(t.ID, string(h)); err != nil {
			a.fail(w, err)
			return
		}
		keep := ""
		if t.ID == me.ID {
			keep = currentSession(r)
		}
		_ = a.st.DeleteUserSessions(t.ID, keep)
		a.st.Audit(me.Username, "user.password_reset", t.Username, "")
	}
	u, _ := a.st.GetUser(t.ID)
	writeJSON(w, 200, u)
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	t := a.targetUser(w, r)
	if t == nil {
		return
	}
	if t.ID == userFrom(r).ID {
		writeErr(w, 400, "you cannot delete your own account")
		return
	}
	if a.wouldRemoveLastAdmin(t) {
		writeErr(w, 400, "there must be at least one active administrator")
		return
	}
	if err := a.st.DeleteUser(t.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.st.Audit(userFrom(r).Username, "user.deleted", t.Username, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// resetUser2FA helps someone who lost their phone and recovery codes. They
// will be asked to set up a new authenticator at next sign-in if 2FA is required.
func (a *API) resetUser2FA(w http.ResponseWriter, r *http.Request) {
	t := a.targetUser(w, r)
	if t == nil {
		return
	}
	if err := a.st.DisableTOTP(t.ID); err != nil {
		a.fail(w, err)
		return
	}
	_ = a.st.DeleteUserSessions(t.ID, "")
	a.st.Audit(userFrom(r).Username, "user.2fa_reset", t.Username, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- security policy (admin) ----------

func (a *API) getSecurity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"require_2fa": a.require2FA()})
}

func (a *API) putSecurity(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Require2FA bool `json:"require_2fa"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	me := userFrom(r)
	if req.Require2FA && !me.TOTPEnabled {
		writeErr(w, 400, "turn on two-factor for your own account first, so you are not locked out")
		return
	}
	if err := a.st.SetSetting(settingRequire2F, strconv.FormatBool(req.Require2FA)); err != nil {
		a.fail(w, err)
		return
	}
	if req.Require2FA {
		_ = a.st.DeleteSessionsWithout2FA()
	}
	a.st.Audit(me.Username, "settings.security", "", "require_2fa="+strconv.FormatBool(req.Require2FA))
	writeJSON(w, 200, map[string]any{"require_2fa": req.Require2FA})
}
