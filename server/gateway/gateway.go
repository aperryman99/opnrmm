// Package gateway accepts outbound WebSocket connections from agents,
// authenticates them, and routes jobs and requests to them.
package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/aperryman99/opnrmm/internal/protocol"
	"github.com/aperryman99/opnrmm/server/secure"
	"github.com/aperryman99/opnrmm/server/store"
	"github.com/coder/websocket"
)

const (
	MetricsInterval = 15 // seconds between agent metric samples
	CPUThreshold    = 90.0
	MemThreshold    = 95.0
	DiskThreshold   = 90.0
	maxMessageBytes = 8 << 20
)

var ErrOffline = errors.New("device is offline")

type conn struct {
	deviceID string
	send     chan []byte
	cancel   context.CancelFunc
}

type Hub struct {
	st  *store.Store
	log *slog.Logger

	key       ed25519.PrivateKey // signs every command sent to agents
	serverKey string             // base64 public key, sent in Welcome
	clientIP  func(*http.Request) string
	failures  *secure.Limiter // failed handshakes per IP
	handshake chan struct{}   // bounds concurrent unauthenticated connections

	mu      sync.RWMutex
	conns   map[string]*conn
	pending map[string]chan protocol.Envelope
}

// New creates the agent gateway. key signs commands; clientIP resolves the
// real client address (honouring trusted proxies) for abuse limits.
func New(st *store.Store, log *slog.Logger, key ed25519.PrivateKey, clientIP func(*http.Request) string) *Hub {
	return &Hub{
		st: st, log: log, key: key,
		serverKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		clientIP:  clientIP,
		failures:  secure.NewLimiter(20, 15*time.Minute),
		handshake: make(chan struct{}, 256),
		conns:     map[string]*conn{}, pending: map[string]chan protocol.Envelope{},
	}
}

// Online reports whether a device has a live connection.
func (h *Hub) Online(id string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[id]
	return ok
}

// OnlineCount returns how many agents are connected.
func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

func (h *Hub) sendTo(id string, msg []byte) error {
	h.mu.RLock()
	c, ok := h.conns[id]
	h.mu.RUnlock()
	if !ok {
		return ErrOffline
	}
	select {
	case c.send <- msg:
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("agent send queue full")
	}
}

// DispatchJob sends a job to its device, or leaves it queued if offline.
func (h *Hub) DispatchJob(j *store.Job, timeoutSec int) error {
	msg, err := protocol.EncodeSigned(h.key, j.DeviceID, protocol.TypeRunScript, j.ID, protocol.RunScript{JobID: j.ID, Shell: j.Shell, Script: j.Body, TimeoutSec: timeoutSec})
	if err != nil {
		return err
	}
	if err := h.sendTo(j.DeviceID, msg); err != nil {
		return err // stays queued; delivered on reconnect
	}
	return h.st.SetJobStatus(j.ID, "running")
}

// Request sends a request to an agent and waits for the reply with the same ID.
func (h *Hub) Request(ctx context.Context, deviceID, typ string, payload any) (protocol.Envelope, error) {
	id := store.RandomToken(8)
	ch := make(chan protocol.Envelope, 1)
	h.mu.Lock()
	h.pending[id] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pending, id)
		h.mu.Unlock()
	}()
	msg, err := protocol.EncodeSigned(h.key, deviceID, typ, id, payload)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if err := h.sendTo(deviceID, msg); err != nil {
		return protocol.Envelope{}, err
	}
	select {
	case env := <-ch:
		return env, nil
	case <-ctx.Done():
		return protocol.Envelope{}, fmt.Errorf("agent did not respond: %w", ctx.Err())
	}
}

// ServeHTTP handles GET /agent/ws.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	if !h.failures.Allow(ip) {
		http.Error(w, "too many failed agent sign-ins from this address", http.StatusTooManyRequests)
		return
	}
	select {
	case h.handshake <- struct{}{}:
	default:
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			<-h.handshake
		}
	}
	defer release()

	// Agents are not browsers, so the Origin check is not needed; but a browser
	// page must never be able to open this socket with a user's cookies.
	if r.Header.Get("Origin") != "" {
		http.Error(w, "browsers may not connect to the agent endpoint", http.StatusForbidden)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(256 << 10) // until authenticated, only a small hello is accepted
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	deviceID, err := h.handshakeAgent(ctx, ws)
	release()
	if err != nil {
		h.failures.Fail(ip)
		h.log.Warn("agent handshake failed", "remote", ip, "err", err)
		ws.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}
	ws.SetReadLimit(maxMessageBytes)

	c := &conn{deviceID: deviceID, send: make(chan []byte, 64), cancel: cancel}
	h.mu.Lock()
	if old, ok := h.conns[deviceID]; ok {
		old.cancel() // newest connection wins
	}
	h.conns[deviceID] = c
	h.mu.Unlock()
	h.log.Info("agent connected", "device", deviceID, "remote", ip)
	if n, _ := h.st.ResolveAlerts(deviceID, "offline"); n > 0 {
		h.st.Audit("system", "device.online", deviceID, "")
	}

	defer func() {
		h.mu.Lock()
		if h.conns[deviceID] == c {
			delete(h.conns, deviceID)
		}
		h.mu.Unlock()
		h.log.Info("agent disconnected", "device", deviceID)
		ws.CloseNow()
	}()

	// Writer goroutine with keepalive pings.
	go func() {
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-c.send:
				wctx, wc := context.WithTimeout(ctx, 15*time.Second)
				err := ws.Write(wctx, websocket.MessageText, m)
				wc()
				if err != nil {
					cancel()
					return
				}
			case <-ping.C:
				pctx, pc := context.WithTimeout(ctx, 15*time.Second)
				err := ws.Ping(pctx)
				pc()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	// Deliver anything queued while the device was offline.
	if jobs, err := h.st.QueuedJobs(deviceID); err == nil {
		for _, j := range jobs {
			_ = h.DispatchJob(j, 300)
		}
	}

	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		h.handle(deviceID, env)
	}
}

func (h *Hub) handshakeAgent(ctx context.Context, ws *websocket.Conn) (string, error) {
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, data, err := ws.Read(hctx)
	if err != nil {
		return "", err
	}
	var env protocol.Envelope
	if err := json.Unmarshal(data, &env); err != nil || env.Type != protocol.TypeHello {
		return "", errors.New("expected hello")
	}
	var hello protocol.Hello
	if err := json.Unmarshal(env.Payload, &hello); err != nil {
		return "", err
	}
	inv, _ := json.Marshal(hello.Inventory)
	info := store.DeviceInfo{
		Hostname: hello.Inventory.Hostname, OS: hello.Inventory.OS, Platform: hello.Inventory.Platform,
		PlatformVersion: hello.Inventory.PlatformVersion, Arch: hello.Inventory.Arch, AgentVersion: hello.AgentVersion, Inventory: inv,
	}
	welcome := protocol.Welcome{MetricsInterval: MetricsInterval, ServerKey: h.serverKey}

	switch {
	case hello.AgentID != "" && hello.AgentSecret != "":
		ok, err := h.st.AuthDevice(hello.AgentID, hello.AgentSecret)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", errors.New("invalid agent credentials")
		}
		if err := h.st.UpdateDeviceInfo(hello.AgentID, info); err != nil {
			return "", err
		}
		welcome.AgentID = hello.AgentID
	case hello.EnrollToken != "":
		site, err := h.st.UseEnrollToken(hello.EnrollToken)
		if err != nil {
			return "", errors.New("invalid or expired enrollment token")
		}
		welcome.AgentID = store.RandomToken(8)
		welcome.AgentSecret = store.RandomToken(32)
		if err := h.st.CreateDevice(welcome.AgentID, welcome.AgentSecret, site, info); err != nil {
			return "", err
		}
		h.st.Audit("system", "device.enrolled", welcome.AgentID, info.Hostname+" ("+site+")")
	default:
		return "", errors.New("no credentials")
	}

	msg, _ := protocol.Encode(protocol.TypeWelcome, "", welcome)
	if err := ws.Write(hctx, websocket.MessageText, msg); err != nil {
		return "", err
	}
	return welcome.AgentID, nil
}

func (h *Hub) handle(deviceID string, env protocol.Envelope) {
	switch env.Type {
	case protocol.TypeMetrics:
		var m protocol.Metrics
		if json.Unmarshal(env.Payload, &m) != nil {
			return
		}
		if err := h.st.RecordMetrics(deviceID, env.Payload, m.CPUPercent, m.MemPercent, m.DiskPercent); err != nil {
			h.log.Error("record metrics", "err", err)
		}
		h.evaluate(deviceID, "cpu", m.CPUPercent, CPUThreshold, "warning", "CPU usage at %.0f%%")
		h.evaluate(deviceID, "memory", m.MemPercent, MemThreshold, "warning", "Memory usage at %.0f%%")
		h.evaluate(deviceID, "disk", m.DiskPercent, DiskThreshold, "critical", "Disk usage at %.0f%%")
	case protocol.TypeJobResult:
		var r protocol.JobResult
		if json.Unmarshal(env.Payload, &r) != nil {
			return
		}
		status := "success"
		switch {
		case r.Error == "timeout":
			status = "timeout"
		case r.Error != "" || r.ExitCode != 0:
			status = "failed"
		}
		if err := h.st.FinishJob(deviceID, r.JobID, status, r.ExitCode, r.Stdout, r.Stderr, r.Error, r.DurationMS); err != nil {
			h.log.Error("finish job", "err", err)
		}
	default:
		h.mu.RLock()
		ch, ok := h.pending[env.ID]
		h.mu.RUnlock()
		if ok {
			select {
			case ch <- env:
			default:
			}
		} else {
			_ = h.st.Touch(deviceID)
		}
	}
}

// evaluate opens an alert above threshold and resolves it once the value
// drops 5 points below (hysteresis avoids flapping).
func (h *Hub) evaluate(deviceID, kind string, v, threshold float64, sev, format string) {
	if v >= threshold {
		if created, _ := h.st.OpenAlert(deviceID, kind, sev, fmt.Sprintf(format, v)); created {
			h.log.Info("alert opened", "device", deviceID, "kind", kind, "value", v)
		}
	} else if v < threshold-5 {
		_, _ = h.st.ResolveAlerts(deviceID, kind)
	}
}

// Monitor runs housekeeping: offline alerts, stale jobs, metric retention.
func (h *Hub) Monitor(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		devs, err := h.st.ListDevices()
		if err != nil {
			continue
		}
		cutoff := time.Now().Add(-2 * time.Minute).Unix()
		for _, d := range devs {
			if !h.Online(d.ID) && d.LastSeen < cutoff {
				if created, _ := h.st.OpenAlert(d.ID, "offline", "critical", "Device is offline"); created {
					h.st.Audit("system", "device.offline", d.ID, d.Hostname)
				}
			}
		}
		_ = h.st.FailStaleJobs(15 * time.Minute)
		_ = h.st.PruneMetrics(7 * 24 * time.Hour)
	}
}
