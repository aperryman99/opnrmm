package secure

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TLSConfig returns OPNRMM's TLS settings: TLS 1.2 minimum, only forward-secret
// AEAD cipher suites for 1.2, and Go's default key exchanges for 1.3, which
// include the post-quantum hybrid X25519MLKEM768.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

// IsLoopbackListen reports whether a listen address such as "127.0.0.1:8080"
// only accepts connections from this machine.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ---------- reverse proxies ----------

// Proxies decides whether to believe X-Forwarded-* headers. They are honoured
// only when the direct peer is inside one of the configured networks, so an
// attacker on the internet cannot spoof their IP or claim HTTPS.
type Proxies struct{ nets []*net.IPNet }

// ParseProxies parses a comma-separated list of IPs and CIDRs.
func ParseProxies(list string) (*Proxies, error) {
	p := &Proxies{}
	for _, f := range strings.Split(list, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			if strings.Contains(f, ":") {
				f += "/128"
			} else {
				f += "/32"
			}
		}
		_, n, err := net.ParseCIDR(f)
		if err != nil {
			return nil, err
		}
		p.nets = append(p.nets, n)
	}
	return p, nil
}

// Enabled reports whether any proxy is trusted.
func (p *Proxies) Enabled() bool { return p != nil && len(p.nets) > 0 }

func (p *Proxies) trusted(remoteAddr string) bool {
	if !p.Enabled() {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range p.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP returns the real client IP: the right-most X-Forwarded-For entry that
// is not itself a trusted proxy, or the direct peer when it is not trusted.
func (p *Proxies) ClientIP(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if !p.trusted(r.RemoteAddr) {
		return peer
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if net.ParseIP(h) == nil {
			break
		}
		if !p.trusted(net.JoinHostPort(h, "0")) {
			return h
		}
	}
	return peer
}

// IsHTTPS reports whether the browser or agent reached us over HTTPS, either
// directly or through a trusted proxy that says so.
func (p *Proxies) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return p.trusted(r.RemoteAddr) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ---------- abuse limits ----------

// Limiter counts failures per key (usually an IP) in a sliding window.
type Limiter struct {
	max    int
	window time.Duration

	mu    sync.Mutex
	fails map[string][]time.Time
}

// NewLimiter allows at most max failures per key within window.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, fails: map[string][]time.Time{}}
}

// Allow reports whether key is still under the failure limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-l.window)
	keep := l.fails[key][:0]
	for _, t := range l.fails[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.fails, key)
		return true
	}
	l.fails[key] = keep
	return len(keep) < l.max
}

// Fail records a failure for key.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.fails) > 100_000 { // bound memory under a distributed attack
		l.fails = map[string][]time.Time{}
	}
	l.fails[key] = append(l.fails[key], time.Now())
}
