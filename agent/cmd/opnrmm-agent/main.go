// Command opnrmm-agent is the OPNRMM endpoint agent for Windows, macOS and Linux.
// It dials out to the server (no inbound ports) and installs itself as a
// Windows service, launchd daemon or systemd unit.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/aperryman99/opnrmm/agent/core"
	"github.com/aperryman99/opnrmm/internal/version"
	"github.com/kardianos/service"
)

type program struct {
	cfgPath string
	log     *slog.Logger

	cancel context.CancelFunc
	done   chan struct{}
}

func (p *program) Start(s service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	go func() {
		defer close(p.done)
		cfg := p.waitForConfig(ctx)
		if cfg == nil {
			return
		}
		a := &core.Agent{Cfg: cfg, ConfigPath: p.cfgPath, Version: version.Version, Log: p.log}
		_ = a.Run(ctx)
	}()
	return nil
}

// waitForConfig returns the agent config, waiting for it to appear if needed.
// The Windows installer can register the service before the device has a server
// and token; the service then idles until `opnrmm-agent configure` is run.
// It returns nil when ctx ends first.
func (p *program) waitForConfig(ctx context.Context) *core.Config {
	for logged := false; ; logged = true {
		cfg, err := core.LoadConfig(p.cfgPath)
		if err == nil && cfg.ServerURL != "" {
			return cfg
		}
		if !logged {
			p.log.Warn("not configured yet; run `opnrmm-agent configure --server URL --token TOKEN`", "config", p.cfgPath, "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(3 * time.Second):
		}
	}
}

func (p *program) Stop(s service.Service) error {
	p.cancel()
	<-p.done
	return nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `OPNRMM agent %s

Usage:
  opnrmm-agent install --server URL --token TOKEN   enroll and install as a service
  opnrmm-agent configure --server URL --token TOKEN set the server for a service that is already installed
  opnrmm-agent uninstall                             remove the service and its config
  opnrmm-agent run [--server URL --token TOKEN]      run in the foreground
  opnrmm-agent start|stop|restart|status             control the installed service
  opnrmm-agent info                                  print this device's inventory
  opnrmm-agent version

Flags:
`, version.Version)
	flag.PrintDefaults()
}

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	flag.CommandLine = fs
	fs.Usage = usage
	serverURL := fs.String("server", "", "OPNRMM server URL, e.g. https://rmm.example.com")
	token := fs.String("token", "", "enrollment token from the OPNRMM dashboard")
	cfgPath := fs.String("config", core.DefaultConfigPath(), "path to the agent config file")
	_ = fs.Parse(args)

	log := slog.Default()
	svcArgs := []string{"run"}
	if *cfgPath != core.DefaultConfigPath() {
		svcArgs = append(svcArgs, "--config", *cfgPath)
	}
	prg := &program{cfgPath: *cfgPath, log: log}
	svc, err := service.New(prg, &service.Config{
		Name: "opnrmm-agent", DisplayName: "OPNRMM Agent", Description: "OPNRMM remote monitoring and management agent",
		Arguments: svcArgs, Option: service.KeyValue{"Restart": "always", "KeepAlive": true, "RunAtLoad": true, "OnFailure": "restart"},
	})
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "install":
		writeConfig(*cfgPath, *serverURL, *token)
		_ = svc.Stop()
		_ = svc.Uninstall() // allow re-install over an existing agent
		if err := svc.Install(); err != nil {
			fatal(err)
		}
		if err := svc.Start(); err != nil {
			fatal(err)
		}
		fmt.Println("OPNRMM agent installed as a service and started. It will appear in the dashboard within a few seconds.")
	case "configure":
		writeConfig(*cfgPath, *serverURL, *token)
		// A service that is already enrolled only reads its config at startup.
		if st, err := svc.Status(); err == nil && st == service.StatusRunning {
			if err := svc.Restart(); err != nil {
				fatal(fmt.Errorf("config saved, but restarting the service failed: %w", err))
			}
		}
		fmt.Println("OPNRMM agent configured for", *serverURL)
	case "uninstall":
		_ = svc.Stop()
		if err := svc.Uninstall(); err != nil {
			fatal(err)
		}
		_ = os.Remove(*cfgPath)
		fmt.Println("OPNRMM agent removed.")
	case "run":
		cfg, err := core.LoadConfig(*cfgPath)
		if *serverURL != "" && *token != "" && (err != nil || cfg.AgentID == "") {
			cfg = &core.Config{ServerURL: strings.TrimRight(*serverURL, "/"), EnrollToken: *token}
			err = cfg.Save(*cfgPath)
		}
		if err != nil && service.Interactive() {
			fatal(fmt.Errorf("no usable config at %s: %w (run `opnrmm-agent install --server URL --token TOKEN`)", *cfgPath, err))
		}
		if err := svc.Run(); err != nil {
			fatal(err)
		}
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
	case "info":
		inv := core.CollectInventory(context.Background())
		fmt.Printf("%+v\n", inv)
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
		os.Exit(2)
	}
}

// writeConfig validates the enrollment details and saves them, or exits.
func writeConfig(path, serverURL, token string) {
	if serverURL == "" || token == "" {
		fatal(fmt.Errorf("--server and --token are required (copy them from the dashboard's Add device page)"))
	}
	if _, err := core.WSURL(serverURL); err != nil {
		fatal(err)
	}
	cfg := &core.Config{ServerURL: strings.TrimRight(serverURL, "/"), EnrollToken: token}
	if err := cfg.Save(path); err != nil {
		fatal(fmt.Errorf("writing config (are you root/Administrator?): %w", err))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
