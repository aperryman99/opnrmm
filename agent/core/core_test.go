package core

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/aperryman99/opnrmm/internal/protocol"
)

func TestWSURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://a:8080":        "ws://a:8080/agent/ws",
		"https://rmm.example/": "wss://rmm.example/agent/ws",
		"https://x/sub":        "wss://x/sub/agent/ws",
	} {
		got, err := WSURL(in)
		if err != nil || got != want {
			t.Errorf("WSURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := WSURL("ftp://x"); err == nil {
		t.Error("expected error for ftp scheme")
	}
}

func TestRunScriptExitCodeAndTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	r := RunScript(context.Background(), protocol.RunScript{JobID: "1", Shell: "sh", Script: "echo out; echo err >&2; exit 4", TimeoutSec: 10})
	if r.ExitCode != 4 || strings.TrimSpace(r.Stdout) != "out" || strings.TrimSpace(r.Stderr) != "err" {
		t.Fatalf("unexpected result: %+v", r)
	}
	r = RunScript(context.Background(), protocol.RunScript{JobID: "2", Shell: "sh", Script: "sleep 5", TimeoutSec: 1})
	if r.Error != "timeout" {
		t.Fatalf("expected timeout, got %+v", r)
	}
}

func TestCollect(t *testing.T) {
	inv := CollectInventory(context.Background())
	if inv.Hostname == "" || inv.OS != runtime.GOOS || inv.CPUCores == 0 {
		t.Fatalf("incomplete inventory: %+v", inv)
	}
}
