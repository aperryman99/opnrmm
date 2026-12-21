// Package core is the platform-independent heart of the OPNRMM agent:
// enrollment, the server connection, metrics, and job execution.
package core

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aperryman99/opnrmm/internal/protocol"
	"github.com/coder/websocket"
)

// ErrRejected means the server refused our credentials; retrying won't help
// until an admin re-enrolls the device.
var ErrRejected = errors.New("server rejected agent credentials")

type Agent struct {
	Cfg        *Config
	ConfigPath string
	Version    string
	Log        *slog.Logger

	jobs chan struct{} // limits concurrent scripts

	seenMu sync.Mutex
	seen   map[string]time.Time // signatures already executed (replay guard)
}

// ErrServerKeyChanged means the server presented a different signing key from
// the one pinned at enrollment: either the server was rebuilt without its
// master key, or something is impersonating it.
var ErrServerKeyChanged = errors.New("server signing key does not match the pinned key; refusing to connect (re-enroll the device if the server was rebuilt)")

// WSURL turns the configured server URL into the agent WebSocket URL.
func WSURL(server string) (string, error) {
	u, err := url.Parse(strings.TrimRight(server, "/"))
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("server URL must start with http:// or https://")
	}
	u.Path += "/agent/ws"
	return u.String(), nil
}

// Run connects to the server and reconnects with backoff until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.jobs = make(chan struct{}, 4)
	backoff := time.Second
	for {
		start := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second // was a healthy session; reconnect quickly
		}
		wait := backoff + time.Duration(rand.Int64N(int64(backoff/2)+1))
		if errors.Is(err, ErrRejected) || errors.Is(err, ErrServerKeyChanged) {
			wait = 5 * time.Minute
		}
		a.Log.Warn("disconnected from server", "err", err, "retry_in", wait.Round(time.Second))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (a *Agent) session(ctx context.Context) error {
	wsURL, err := WSURL(a.Cfg.ServerURL)
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	ws, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: &http.Client{Timeout: 20 * time.Second}})
	cancel()
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)

	ctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	var wmu sync.Mutex
	send := func(typ, id string, payload any) error {
		b, err := protocol.Encode(typ, id, payload)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		wctx, c := context.WithTimeout(ctx, 30*time.Second)
		defer c()
		return ws.Write(wctx, websocket.MessageText, b)
	}

	hello := protocol.Hello{AgentVersion: a.Version, Inventory: CollectInventory(ctx)}
	if a.Cfg.AgentID != "" {
		hello.AgentID, hello.AgentSecret = a.Cfg.AgentID, a.Cfg.AgentSecret
	} else {
		hello.EnrollToken = a.Cfg.EnrollToken
	}
	if err := send(protocol.TypeHello, "", hello); err != nil {
		return err
	}
	hctx, hc := context.WithTimeout(ctx, 20*time.Second)
	_, data, err := ws.Read(hctx)
	hc()
	if err != nil {
		if websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
			return fmt.Errorf("%w: %v", ErrRejected, err)
		}
		return err
	}
	var env protocol.Envelope
	var welcome protocol.Welcome
	if json.Unmarshal(data, &env) != nil || env.Type != protocol.TypeWelcome || json.Unmarshal(env.Payload, &welcome) != nil {
		return errors.New("unexpected handshake reply")
	}
	if a.Cfg.ServerKey != "" && welcome.ServerKey != a.Cfg.ServerKey {
		return ErrServerKeyChanged
	}
	save := false
	if welcome.AgentSecret != "" {
		a.Cfg.AgentID, a.Cfg.AgentSecret, a.Cfg.EnrollToken = welcome.AgentID, welcome.AgentSecret, ""
		save = true
		a.Log.Info("enrolled with server", "agent_id", welcome.AgentID)
	}
	if a.Cfg.ServerKey == "" && welcome.ServerKey != "" {
		if k, err := base64.StdEncoding.DecodeString(welcome.ServerKey); err != nil || len(k) != ed25519.PublicKeySize {
			return errors.New("server sent an invalid signing key")
		}
		a.Cfg.ServerKey = welcome.ServerKey
		save = true
		a.Log.Info("pinned server signing key")
	}
	if save {
		if err := a.Cfg.Save(a.ConfigPath); err != nil {
			return fmt.Errorf("saving credentials: %w", err)
		}
	}
	if strings.HasPrefix(wsURL, "ws://") {
		a.Log.Warn("connection to the server is not encrypted; use an https:// server URL")
	}
	a.Log.Info("connected to server", "server", a.Cfg.ServerURL, "agent_id", a.Cfg.AgentID)

	interval := time.Duration(welcome.MetricsInterval) * time.Second
	if interval < 5*time.Second {
		interval = 15 * time.Second
	}
	go func() {
		inv := time.NewTicker(30 * time.Minute) // refresh inventory periodically
		defer inv.Stop()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			if err := send(protocol.TypeMetrics, "", CollectMetrics(ctx)); err != nil {
				cancelSession()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-inv.C:
				cancelSession() // reconnect sends a fresh inventory in hello
				return
			}
		}
	}()

	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		var env protocol.Envelope
		if json.Unmarshal(data, &env) != nil {
			continue
		}
		go a.handle(ctx, env, send)
	}
}

// verify enforces command signatures once a server key is pinned.
func (a *Agent) verify(env *protocol.Envelope) error {
	if !protocol.Signed[env.Type] || a.Cfg.ServerKey == "" {
		return nil
	}
	pub, _ := base64.StdEncoding.DecodeString(a.Cfg.ServerKey)
	now := time.Now()
	if err := protocol.Verify(pub, a.Cfg.AgentID, env, now); err != nil {
		return err
	}
	a.seenMu.Lock()
	defer a.seenMu.Unlock()
	if a.seen == nil {
		a.seen = map[string]time.Time{}
	}
	for s, t := range a.seen {
		if now.Sub(t) > 2*protocol.SignatureMaxAge {
			delete(a.seen, s)
		}
	}
	if _, dup := a.seen[env.Sig]; dup {
		return errors.New("command was already received (replay)")
	}
	a.seen[env.Sig] = now
	return nil
}

func (a *Agent) handle(ctx context.Context, env protocol.Envelope, send func(string, string, any) error) {
	if err := a.verify(&env); err != nil {
		a.Log.Error("refused unauthenticated command", "type", env.Type, "id", env.ID, "err", err)
		if env.Type == protocol.TypeRunScript {
			var req protocol.RunScript
			if json.Unmarshal(env.Payload, &req) == nil && req.JobID != "" {
				_ = send(protocol.TypeJobResult, req.JobID, protocol.JobResult{JobID: req.JobID, ExitCode: -1, Error: "refused by agent: " + err.Error()})
			}
		} else if env.ID != "" {
			_ = send(protocol.TypeProcList, env.ID, protocol.ProcList{Error: "refused by agent: " + err.Error()})
		}
		return
	}
	switch env.Type {
	case protocol.TypeRunScript:
		var req protocol.RunScript
		if json.Unmarshal(env.Payload, &req) != nil {
			return
		}
		a.jobs <- struct{}{}
		defer func() { <-a.jobs }()
		a.Log.Info("running script", "job", req.JobID, "shell", req.Shell)
		res := RunScript(context.Background(), req) // finish even if the connection drops
		if err := send(protocol.TypeJobResult, req.JobID, res); err != nil {
			a.Log.Error("could not report job result", "job", req.JobID, "err", err)
		}
	case protocol.TypeListProcesses:
		procs, err := ListProcesses(ctx)
		pl := protocol.ProcList{Processes: procs}
		if err != nil {
			pl.Error = err.Error()
		}
		_ = send(protocol.TypeProcList, env.ID, pl)
	case protocol.TypeKillProcess:
		var req protocol.KillProcess
		_ = json.Unmarshal(env.Payload, &req)
		pl := protocol.ProcList{}
		if err := KillProcess(ctx, req.PID); err != nil {
			pl.Error = err.Error()
		}
		a.Log.Info("kill process", "pid", req.PID, "err", pl.Error)
		_ = send(protocol.TypeProcList, env.ID, pl)
	}
}
