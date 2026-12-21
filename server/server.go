// Package server wires together the store, agent gateway, REST API and web UI.
package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperryman99/opnrmm/server/api"
	"github.com/aperryman99/opnrmm/server/gateway"
	"github.com/aperryman99/opnrmm/server/secure"
	"github.com/aperryman99/opnrmm/server/store"
	"github.com/aperryman99/opnrmm/web"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/bcrypt"
)

type Config struct {
	Listen        string // main listener; defaults depend on the TLS mode (see Resolve)
	HTTPListen    string // optional plain-HTTP listener that only redirects to HTTPS (and answers ACME challenges)
	DataDir       string
	AgentsDir     string
	PublicURL     string
	TLSCert       string
	TLSKey        string
	Domains       []string // automatic HTTPS from Let's Encrypt for these names
	ACMEEmail     string
	ACMEDirectory string // ACME server URL; empty means Let's Encrypt production
	TrustedProxy  string // comma-separated IPs/CIDRs of reverse proxies whose X-Forwarded-* headers are believed
	InsecureHTTP  bool   // allow plain HTTP on a non-loopback address (not recommended)
	MasterKeyFile string // defaults to <data>/master.key
	AdminPassword string
	Version       string
}

// TLSMode reports how the server terminates TLS: "acme", "files", or "" (none).
func (c *Config) TLSMode() string {
	switch {
	case len(c.Domains) > 0:
		return "acme"
	case c.TLSCert != "":
		return "files"
	}
	return ""
}

// Resolve fills defaults and refuses insecure setups. Without TLS the server
// only listens on localhost unless a reverse proxy is trusted or plain HTTP
// is explicitly allowed, so a fresh install is never exposed unencrypted.
func (c *Config) Resolve() error {
	if c.Listen == "" {
		switch c.TLSMode() {
		case "acme":
			c.Listen = ":443"
		case "files":
			c.Listen = ":8443"
		default:
			c.Listen = "127.0.0.1:8080"
		}
	}
	if c.TLSMode() == "acme" && c.HTTPListen == "" {
		c.HTTPListen = ":80"
	}
	if c.TLSCert != "" && c.TLSKey == "" {
		return errors.New("--tls-cert needs --tls-key")
	}
	if c.TLSMode() == "acme" && c.TLSCert != "" {
		return errors.New("use either --domain (automatic certificates) or --tls-cert/--tls-key, not both")
	}
	if c.PublicURL == "" && len(c.Domains) > 0 {
		c.PublicURL = "https://" + c.Domains[0]
		if _, port, _ := net.SplitHostPort(c.Listen); port != "" && port != "443" {
			c.PublicURL += ":" + port
		}
	}
	if c.PublicURL != "" && !strings.HasPrefix(c.PublicURL, "https://") && !c.InsecureHTTP && !secure.IsLoopbackListen(c.Listen) {
		return fmt.Errorf("public URL %q is not https://; agents would send credentials unencrypted (use --insecure-http to override)", c.PublicURL)
	}
	if c.TLSMode() == "" && c.TrustedProxy == "" && !c.InsecureHTTP && !secure.IsLoopbackListen(c.Listen) {
		return fmt.Errorf("refusing to serve unencrypted HTTP on %s. Choose one:\n"+
			"  --domain rmm.example.com     automatic HTTPS certificate from Let's Encrypt (recommended)\n"+
			"  --tls-cert FILE --tls-key FILE   your own certificate\n"+
			"  --trusted-proxy 127.0.0.1    HTTPS is handled by a reverse proxy on this address\n"+
			"  --listen 127.0.0.1:8080      only reachable from this machine\n"+
			"  --insecure-http              plain HTTP anyway (testing on a private network only)", c.Listen)
	}
	return nil
}

type Server struct {
	cfg     Config
	st      *store.Store
	hub     *gateway.Hub
	log     *slog.Logger
	proxies *secure.Proxies
}

func New(cfg Config, log *slog.Logger) (*Server, error) {
	if err := cfg.Resolve(); err != nil {
		return nil, err
	}
	proxies, err := secure.ParseProxies(cfg.TrustedProxy)
	if err != nil {
		return nil, fmt.Errorf("--trusted-proxy: %w", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(cfg.DataDir, 0o700)
	st, master, err := OpenStore(cfg.DataDir, cfg.MasterKeyFile)
	if err != nil {
		return nil, err
	}
	signKey, err := secure.NewSigningKey(master)
	if err != nil {
		st.Close()
		return nil, err
	}
	s := &Server{cfg: cfg, st: st, log: log, proxies: proxies}
	s.hub = gateway.New(st, log, signKey, proxies.ClientIP)
	if err := s.bootstrap(); err != nil {
		st.Close()
		return nil, err
	}
	return s, nil
}

// OpenStore loads (or creates) the master key and opens the encrypted
// database in dataDir. keyFile may be empty for the default <data>/master.key.
func OpenStore(dataDir, keyFile string) (*store.Store, []byte, error) {
	if keyFile == "" {
		keyFile = filepath.Join(dataDir, "master.key")
	}
	master, err := secure.LoadOrCreateMasterKey(keyFile)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(filepath.Join(dataDir, "opnrmm.db"), store.WithEncryption(master))
	if err != nil {
		return nil, nil, err
	}
	return st, master, nil
}

// bootstrap creates the first admin account and a starter script library.
func (s *Server) bootstrap() error {
	n, err := s.st.CountUsers()
	if err != nil {
		return err
	}
	if n == 0 {
		pw := s.cfg.AdminPassword
		generated := pw == ""
		if generated {
			pw = store.RandomToken(9)
		}
		h, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err := s.st.CreateUser("admin", string(h)); err != nil {
			return err
		}
		if generated {
			// Also written to a file so service installs (no visible console) can find it.
			p := filepath.Join(s.cfg.DataDir, "initial-admin-password.txt")
			_ = os.WriteFile(p, []byte(pw+"\n"), 0o600)
			s.log.Warn("created first admin account", "username", "admin", "password", pw, "also_saved_to", p)
		}
		for _, sc := range starterScripts {
			sc := sc
			_ = s.st.SaveScript(&sc)
		}
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	api.New(s.st, s.hub, s.log, s.cfg.Version).Register(mux)
	mux.Handle("GET /agent/ws", s.hub)
	mux.HandleFunc("GET /download/{file}", s.serveAgentDownload)
	mux.HandleFunc("GET /install.sh", s.serveInstallSh)
	mux.HandleFunc("GET /install.ps1", s.serveInstallPs1)
	mux.Handle("/", spa(web.Dist()))
	return s.edge(mux)
}

func (s *Server) Run(ctx context.Context) error {
	go s.hub.Monitor(ctx)
	main := s.httpServer(s.cfg.Listen, s.Handler())
	servers := []*http.Server{main}
	var redirect http.Handler = http.HandlerFunc(s.redirectToHTTPS)

	switch s.cfg.TLSMode() {
	case "acme":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(s.cfg.Domains...),
			Cache:      autocert.DirCache(filepath.Join(s.cfg.DataDir, "acme")),
			Email:      s.cfg.ACMEEmail,
		}
		if s.cfg.ACMEDirectory != "" {
			m.Client = &acme.Client{DirectoryURL: s.cfg.ACMEDirectory}
		}
		main.TLSConfig = secure.TLSConfig()
		main.TLSConfig.GetCertificate = m.GetCertificate
		main.TLSConfig.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto}
		redirect = m.HTTPHandler(redirect)
	case "files":
		cr, err := newCertReloader(s.cfg.TLSCert, s.cfg.TLSKey)
		if err != nil {
			s.st.Close()
			return err
		}
		main.TLSConfig = secure.TLSConfig()
		main.TLSConfig.GetCertificate = cr.get
	}
	if s.cfg.HTTPListen != "" && s.cfg.TLSMode() != "" {
		servers = append(servers, s.httpServer(s.cfg.HTTPListen, redirect))
	}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, srv := range servers {
			_ = srv.Shutdown(sctx)
		}
	}()
	s.log.Info("OPNRMM server listening", "addr", s.cfg.Listen, "tls", cmp.Or(s.cfg.TLSMode(), "off"),
		"redirect", s.cfg.HTTPListen, "public_url", s.cfg.PublicURL, "data", s.cfg.DataDir, "encrypted_store", s.st.Encrypted(), "version", s.cfg.Version)
	if s.cfg.TLSMode() == "" && !secure.IsLoopbackListen(s.cfg.Listen) && !s.proxies.Enabled() {
		s.log.Warn("serving plain HTTP on a network address: passwords, agent secrets and script output can be read by anyone on the path. Use --domain or --tls-cert for real deployments.")
	}

	errc := make(chan error, len(servers))
	for _, srv := range servers[1:] {
		go func() { errc <- srv.ListenAndServe() }()
	}
	go func() {
		if main.TLSConfig != nil {
			errc <- main.ListenAndServeTLS("", "")
		} else {
			errc <- main.ListenAndServe()
		}
	}()
	var err error
	for range servers {
		e := <-errc
		if err == nil && !errors.Is(e, http.ErrServerClosed) {
			err = e
			for _, srv := range servers { // one listener failed: stop the others too
				_ = srv.Close()
			}
		}
	}
	_ = s.st.Close()
	return err
}

func (s *Server) httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug), // TLS handshake noise from scanners
	}
}

// redirectToHTTPS sends plain-HTTP visitors to the HTTPS site.
func (s *Server) redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/health" { // container health checks hit this port
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
		return
	}
	target := strings.TrimRight(s.cfg.PublicURL, "/")
	if target == "" {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if _, port, _ := net.SplitHostPort(s.cfg.Listen); port != "" && port != "443" {
			host = net.JoinHostPort(host, port)
		}
		target = "https://" + host
	}
	http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
}

// Close releases the database. Run closes it itself on shutdown.
func (s *Server) Close() error { return s.st.Close() }

// spa serves the built UI, falling back to index.html for client routes.
func spa(files fs.FS) http.Handler {
	fileServer := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(files, p); err != nil {
			if _, err := fs.Stat(files, "index.html"); err != nil {
				http.Error(w, "The web UI has not been built. Run `make web` (or `make`) and rebuild the server.", 503)
				return
			}
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fileServer.ServeHTTP(w, r)
	})
}

var starterScripts = []store.Script{
	{Name: "Disk usage (Linux/macOS)", Description: "Free space on every volume", Shell: "sh", OS: "unix", Body: "df -h"},
	{Name: "Disk usage (Windows)", Description: "Free space on every drive", Shell: "powershell", OS: "windows",
		Body: "Get-PSDrive -PSProvider FileSystem | Format-Table Name,@{n='Used(GB)';e={[math]::Round($_.Used/1GB,1)}},@{n='Free(GB)';e={[math]::Round($_.Free/1GB,1)}} -AutoSize"},
	{Name: "Top processes by memory (Linux/macOS)", Description: "Ten largest processes by resident memory", Shell: "sh", OS: "unix",
		Body: "ps aux | sort -nrk 4 | head -n 10"},
	{Name: "Top processes by memory (Windows)", Description: "Ten largest processes by working set", Shell: "powershell", OS: "windows",
		Body: "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name,Id,@{n='MemMB';e={[math]::Round($_.WorkingSet64/1MB)}} | Format-Table -AutoSize"},
	{Name: "List pending OS updates (Linux)", Description: "apt, dnf or zypper, whichever is present", Shell: "sh", OS: "linux",
		Body: "if command -v apt >/dev/null; then apt list --upgradable 2>/dev/null; elif command -v dnf >/dev/null; then dnf check-update; elif command -v zypper >/dev/null; then zypper list-updates; else echo 'No supported package manager found'; fi"},
	{Name: "List pending OS updates (macOS)", Description: "softwareupdate --list", Shell: "sh", OS: "darwin", Body: "softwareupdate --list 2>&1"},
	{Name: "List pending OS updates (Windows)", Description: "Query Windows Update for missing updates", Shell: "powershell", OS: "windows",
		Body: "$s = New-Object -ComObject Microsoft.Update.Session; $r = $s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Software'\"); if ($r.Updates.Count -eq 0) { 'No pending updates' } else { $r.Updates | ForEach-Object { $_.Title } }"},
	{Name: "Network configuration (Linux/macOS)", Description: "Interfaces and addresses", Shell: "sh", OS: "unix", Body: "ip addr 2>/dev/null || ifconfig"},
	{Name: "Network configuration (Windows)", Description: "Interfaces and addresses", Shell: "powershell", OS: "windows", Body: "ipconfig /all"},
	{Name: "Uptime and logged-in users (Linux/macOS)", Description: "Who is on the machine and how long it has been up", Shell: "sh", OS: "unix", Body: "uptime; echo; who"},
	{Name: "Uptime and logged-in users (Windows)", Description: "Last boot and signed-in sessions", Shell: "powershell", OS: "windows",
		Body: "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; query user"},
}
