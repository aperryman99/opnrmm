// Package server wires together the store, agent gateway, REST API and web UI.
package server

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aperryman99/opnrmm/server/api"
	"github.com/aperryman99/opnrmm/server/gateway"
	"github.com/aperryman99/opnrmm/server/store"
	"github.com/aperryman99/opnrmm/web"
	"golang.org/x/crypto/bcrypt"
)

type Config struct {
	Listen        string
	DataDir       string
	AgentsDir     string
	PublicURL     string
	TLSCert       string
	TLSKey        string
	AdminPassword string
	Version       string
}

type Server struct {
	cfg Config
	st  *store.Store
	hub *gateway.Hub
	log *slog.Logger
}

func New(cfg Config, log *slog.Logger) (*Server, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "opnrmm.db"))
	if err != nil {
		return nil, err
	}
	if err := st.LoadOrCreateKey(filepath.Join(cfg.DataDir, "secret.key")); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, st: st, hub: gateway.New(st, log), log: log}
	if err := s.bootstrap(); err != nil {
		return nil, err
	}
	return s, nil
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
		if _, err := s.st.CreateUser("admin", string(h), store.RoleAdmin); err != nil {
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
	return securityHeaders(mux)
}

func (s *Server) Run(ctx context.Context) error {
	go s.hub.Monitor(ctx)
	srv := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	s.log.Info("OPNRMM server listening", "addr", s.cfg.Listen, "data", s.cfg.DataDir, "version", s.cfg.Version)
	var err error
	if s.cfg.TLSCert != "" {
		err = srv.ListenAndServeTLS(s.cfg.TLSCert, s.cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	_ = s.st.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close releases the database. Run closes it itself on shutdown.
func (s *Server) Close() error { return s.st.Close() }

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/agent/") {
			h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		}
		next.ServeHTTP(w, r)
	})
}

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
