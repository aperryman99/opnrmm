// Command opnrmm-server runs the OPNRMM server: REST API, agent gateway and web UI
// in one binary. It can install itself as a system service on Linux, macOS and Windows.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/aperryman99/opnrmm/internal/version"
	"github.com/aperryman99/opnrmm/server"
	"github.com/aperryman99/opnrmm/server/store"
	"github.com/kardianos/service"
	"golang.org/x/crypto/bcrypt"
)

func defaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "OPNRMM", "server")
	case "darwin":
		return "/Library/Application Support/OPNRMM/server"
	default:
		return "/var/lib/opnrmm"
	}
}

type program struct {
	cfg    server.Config
	cancel context.CancelFunc
	done   chan struct{}
}

func (p *program) Start(s service.Service) error {
	srv, err := server.New(p.cfg, slog.Default())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	go func() {
		defer close(p.done)
		if err := srv.Run(ctx); err != nil {
			slog.Error("server stopped", "err", err)
			os.Exit(1)
		}
	}()
	return nil
}

func (p *program) Stop(s service.Service) error {
	if p.cancel != nil {
		p.cancel()
		<-p.done
	}
	return nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `OPNRMM server %s

Usage:
  opnrmm-server [run] [flags]        run in the foreground
  opnrmm-server install [flags]      install and start as a system service
  opnrmm-server uninstall            stop and remove the service
  opnrmm-server start|stop|restart   control the installed service
  opnrmm-server status               show service status
  opnrmm-server reset-password [user]  set a new random password (default user: admin)
  opnrmm-server reset-2fa <user>     turn off two-factor for a user who lost their phone
  opnrmm-server version

Flags:
`, version.Version)
	flag.PrintDefaults()
}

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	flag.CommandLine = fs
	fs.Usage = usage
	cfg := server.Config{Version: version.Version}
	fs.StringVar(&cfg.Listen, "listen", envOr("OPNRMM_LISTEN", ":8080"), "address to listen on")
	fs.StringVar(&cfg.DataDir, "data", envOr("OPNRMM_DATA", defaultDataDir()), "data directory (database, secrets)")
	fs.StringVar(&cfg.AgentsDir, "agents-dir", envOr("OPNRMM_AGENTS_DIR", ""), "directory with agent binaries for /download (default: ./agents next to the server binary, else <data>/agents)")
	fs.StringVar(&cfg.PublicURL, "public-url", envOr("OPNRMM_PUBLIC_URL", ""), "URL agents use to reach this server, e.g. https://rmm.example.com")
	fs.StringVar(&cfg.TLSCert, "tls-cert", envOr("OPNRMM_TLS_CERT", ""), "TLS certificate file (optional; or terminate TLS at a reverse proxy)")
	fs.StringVar(&cfg.TLSKey, "tls-key", envOr("OPNRMM_TLS_KEY", ""), "TLS key file")
	_ = fs.Parse(args)
	cfg.AdminPassword = os.Getenv("OPNRMM_ADMIN_PASSWORD")
	if cfg.AgentsDir == "" {
		cfg.AgentsDir = filepath.Join(cfg.DataDir, "agents")
		// Release archives ship agents/ next to the server binary.
		if exe, err := os.Executable(); err == nil {
			if d := filepath.Join(filepath.Dir(exe), "agents"); dirExists(d) {
				cfg.AgentsDir = d
			}
		}
	}

	svcArgs := []string{"run", "--listen", cfg.Listen, "--data", cfg.DataDir, "--agents-dir", cfg.AgentsDir}
	if cfg.PublicURL != "" {
		svcArgs = append(svcArgs, "--public-url", cfg.PublicURL)
	}
	if cfg.TLSCert != "" {
		svcArgs = append(svcArgs, "--tls-cert", cfg.TLSCert, "--tls-key", cfg.TLSKey)
	}
	prg := &program{cfg: cfg}
	svc, err := service.New(prg, &service.Config{
		Name: "opnrmm-server", DisplayName: "OPNRMM Server", Description: "OPNRMM remote monitoring and management server",
		Arguments: svcArgs, Option: service.KeyValue{"Restart": "always", "KeepAlive": true, "RunAtLoad": true},
	})
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "run":
		if err := svc.Run(); err != nil {
			fatal(err)
		}
	case "install":
		if err := svc.Install(); err != nil {
			fatal(err)
		}
		if err := svc.Start(); err != nil {
			fatal(err)
		}
		fmt.Printf("OPNRMM server installed and started on %s.\nData directory: %s\n", cfg.Listen, cfg.DataDir)
		fmt.Printf("The first admin password is in %s (once the service has started).\n", filepath.Join(cfg.DataDir, "initial-admin-password.txt"))
	case "uninstall":
		_ = svc.Stop()
		if err := svc.Uninstall(); err != nil {
			fatal(err)
		}
		fmt.Println("OPNRMM server service removed. Data was kept in", cfg.DataDir)
	case "start", "stop", "restart":
		if err := service.Control(svc, cmd); err != nil {
			fatal(err)
		}
	case "status":
		st, err := svc.Status()
		if err != nil {
			fatal(err)
		}
		fmt.Println(map[service.Status]string{service.StatusRunning: "running", service.StatusStopped: "stopped"}[st])
	case "reset-password", "reset-2fa":
		st, err := store.Open(filepath.Join(cfg.DataDir, "opnrmm.db"))
		if err != nil {
			fatal(err)
		}
		name := "admin"
		if rest := fs.Args(); len(rest) > 0 {
			name = rest[0]
		} else if cmd == "reset-2fa" {
			fatal(fmt.Errorf("usage: opnrmm-server reset-2fa <username>"))
		}
		u, err := st.UserByName(name)
		if err != nil {
			fatal(fmt.Errorf("user %q: %w", name, err))
		}
		if cmd == "reset-2fa" {
			if err := st.DisableTOTP(u.ID); err != nil {
				fatal(err)
			}
			_ = st.DeleteUserSessions(u.ID, "")
			st.Audit("cli", "user.2fa_reset", name, "")
			fmt.Printf("Two-factor sign-in turned off for %s. They can set it up again under Settings.\n", name)
			break
		}
		pw := store.RandomToken(9)
		h, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err := st.UpdatePassword(u.ID, string(h)); err != nil {
			fatal(err)
		}
		_ = st.SetUserDisabled(u.ID, false)
		_ = st.DeleteUserSessions(u.ID, "")
		st.Audit("cli", "auth.password_reset", name, "")
		fmt.Printf("New password for %s: %s\n", name, pw)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
		os.Exit(2)
	}
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
