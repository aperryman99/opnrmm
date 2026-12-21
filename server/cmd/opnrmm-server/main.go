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
	"strings"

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
  opnrmm-server reset-password       set a new password for the admin account
  opnrmm-server verify-audit         check the audit log has not been tampered with
  opnrmm-server version

Exposing the server to the internet: see docs/security.md. The short version:
  opnrmm-server install --domain rmm.example.com --acme-email you@example.com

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
	fs.StringVar(&cfg.Listen, "listen", envOr("OPNRMM_LISTEN", ""), "address to listen on (default :443 with --domain, :8443 with --tls-cert, else 127.0.0.1:8080)")
	fs.StringVar(&cfg.HTTPListen, "http-listen", envOr("OPNRMM_HTTP_LISTEN", ""), "plain-HTTP address that redirects to HTTPS and answers Let's Encrypt challenges (default :80 with --domain)")
	var domains string
	fs.StringVar(&domains, "domain", envOr("OPNRMM_DOMAIN", ""), "public DNS name(s), comma-separated: turns on automatic HTTPS from Let's Encrypt")
	fs.StringVar(&cfg.ACMEEmail, "acme-email", envOr("OPNRMM_ACME_EMAIL", ""), "email for Let's Encrypt expiry notices (optional)")
	fs.StringVar(&cfg.ACMEDirectory, "acme-directory", envOr("OPNRMM_ACME_DIRECTORY", ""), "ACME directory URL (default Let's Encrypt production)")
	fs.StringVar(&cfg.TrustedProxy, "trusted-proxy", envOr("OPNRMM_TRUSTED_PROXY", ""), "IPs/CIDRs of a reverse proxy that terminates HTTPS, e.g. 127.0.0.1")
	fs.BoolVar(&cfg.InsecureHTTP, "insecure-http", os.Getenv("OPNRMM_INSECURE_HTTP") == "true", "allow plain HTTP on a network address (testing only)")
	fs.StringVar(&cfg.MasterKeyFile, "master-key-file", envOr("OPNRMM_MASTER_KEY_FILE", ""), "file holding the database encryption key (default <data>/master.key); or set OPNRMM_MASTER_KEY")
	fs.StringVar(&cfg.DataDir, "data", envOr("OPNRMM_DATA", defaultDataDir()), "data directory (database, secrets)")
	fs.StringVar(&cfg.AgentsDir, "agents-dir", envOr("OPNRMM_AGENTS_DIR", ""), "directory with agent binaries for /download (default: ./agents next to the server binary, else <data>/agents)")
	fs.StringVar(&cfg.PublicURL, "public-url", envOr("OPNRMM_PUBLIC_URL", ""), "URL agents use to reach this server, e.g. https://rmm.example.com")
	fs.StringVar(&cfg.TLSCert, "tls-cert", envOr("OPNRMM_TLS_CERT", ""), "TLS certificate file (optional; or terminate TLS at a reverse proxy)")
	fs.StringVar(&cfg.TLSKey, "tls-key", envOr("OPNRMM_TLS_KEY", ""), "TLS key file")
	_ = fs.Parse(args)
	for _, d := range strings.Split(domains, ",") {
		if d = strings.TrimSpace(d); d != "" {
			cfg.Domains = append(cfg.Domains, d)
		}
	}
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

	svcArgs := []string{"run", "--data", cfg.DataDir, "--agents-dir", cfg.AgentsDir}
	for _, f := range []struct{ name, val string }{
		{"--listen", cfg.Listen}, {"--http-listen", cfg.HTTPListen}, {"--public-url", cfg.PublicURL},
		{"--tls-cert", cfg.TLSCert}, {"--tls-key", cfg.TLSKey}, {"--domain", domains}, {"--acme-email", cfg.ACMEEmail},
		{"--acme-directory", cfg.ACMEDirectory}, {"--trusted-proxy", cfg.TrustedProxy}, {"--master-key-file", cfg.MasterKeyFile},
	} {
		if f.val != "" {
			svcArgs = append(svcArgs, f.name, f.val)
		}
	}
	if cfg.InsecureHTTP {
		svcArgs = append(svcArgs, "--insecure-http")
	}
	if cmd == "install" || cmd == "run" {
		check := cfg
		if err := check.Resolve(); err != nil {
			fatal(err)
		}
	}
	prg := &program{cfg: cfg}
	svc, err := service.New(prg, &service.Config{
		Name: "opnrmm-server", DisplayName: "OPNRMM Server", Description: "OPNRMM remote monitoring and management server",
		Arguments: svcArgs, Option: service.KeyValue{"Restart": "always", "KeepAlive": true, "RunAtLoad": true,
			"SystemdScript": hardenedSystemdUnit(cfg.DataDir)},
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
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil { // the sandbox needs it to exist
			fatal(err)
		}
		if err := svc.Install(); err != nil {
			fatal(err)
		}
		if err := svc.Start(); err != nil {
			fatal(err)
		}
		check := cfg
		_ = check.Resolve()
		fmt.Printf("OPNRMM server installed and started on %s.\nData directory: %s\n", check.Listen, cfg.DataDir)
		fmt.Printf("Back up %s (or your --master-key-file) somewhere safe: without it the encrypted data cannot be read.\n", filepath.Join(cfg.DataDir, "master.key"))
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
	case "reset-password":
		st, _, err := server.OpenStore(cfg.DataDir, cfg.MasterKeyFile)
		if err != nil {
			fatal(err)
		}
		u, err := st.UserByName("admin")
		if err != nil {
			fatal(fmt.Errorf("admin user: %w", err))
		}
		pw := store.RandomToken(9)
		h, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err := st.UpdatePassword(u.ID, string(h)); err != nil {
			fatal(err)
		}
		st.Audit("cli", "auth.password_reset", "admin", "")
		fmt.Println("New admin password:", pw)
	case "verify-audit":
		st, _, err := server.OpenStore(cfg.DataDir, cfg.MasterKeyFile)
		if err != nil {
			fatal(err)
		}
		n, err := st.VerifyAudit()
		if err != nil {
			fatal(fmt.Errorf("audit log check FAILED after %d good entries: %w", n, err))
		}
		fmt.Printf("Audit log OK: %d chained entries verified.\n", n)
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

// hardenedSystemdUnit is kardianos/service's default unit plus systemd
// sandboxing: the server can write only its data directory, cannot gain
// privileges, and keeps just the capability to bind ports 80/443.
func hardenedSystemdUnit(dataDir string) string {
	return `[Unit]
Description={{Description}}
ConditionFileIsExecutable={{Path | cmdEscape}}
After=network-online.target
Wants=network-online.target

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart={{Path | cmdEscape}}{{range Arguments}} {{. | cmd}}{{end}}
{{if WorkingDirectory}}WorkingDirectory={{WorkingDirectory | cmdEscape}}
{{end}}{{if Restart}}Restart={{Restart}}
{{end}}RestartSec=5
EnvironmentFile=-/etc/sysconfig/{{Name}}
EnvironmentFile=-/etc/default/{{Name}}
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=` + dataDir + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
`
}
