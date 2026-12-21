package server

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aperryman99/opnrmm/agent/core"
	"github.com/aperryman99/opnrmm/server/store"
)

// TestAgentEndToEnd enrolls a real agent against an in-process server,
// runs a script on it and checks the result comes back.
func TestAgentEndToEnd(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := New(Config{DataDir: dir, AdminPassword: "test-password", Version: "test"}, log)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer srv.Close()
	defer ts.Close()

	tok, err := srv.st.CreateEnrollToken("test", "Lab", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "agent.json")
	ag := &core.Agent{Cfg: &core.Config{ServerURL: ts.URL, EnrollToken: tok.Token}, ConfigPath: cfgPath, Version: "test", Log: log}
	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() { ag.Run(ctx); close(agentDone) }()
	defer func() { cancel(); <-agentDone }()

	var dev *store.Device
	waitFor(t, "device enrolled and online", func() bool {
		devs, _ := srv.st.ListDevices()
		if len(devs) == 1 && srv.hub.Online(devs[0].ID) {
			dev = devs[0]
			return true
		}
		return false
	})
	if dev.Site != "Lab" || dev.OS != runtime.GOOS {
		t.Fatalf("unexpected device: site=%q os=%q", dev.Site, dev.OS)
	}
	// The agent saves its credentials right after the server's welcome.
	waitFor(t, "agent credentials saved", func() bool {
		saved, err := core.LoadConfig(cfgPath)
		return err == nil && saved.AgentID == dev.ID && saved.AgentSecret != "" && saved.EnrollToken == "" && saved.ServerKey != ""
	})

	shell, script := "sh", "echo opnrmm-ok"
	if runtime.GOOS == "windows" {
		shell, script = "powershell", "Write-Output 'opnrmm-ok'"
	}
	job := &store.Job{ID: store.RandomToken(8), DeviceID: dev.ID, Name: "t", Shell: shell, Body: script, Status: "queued", CreatedBy: "test"}
	if err := srv.st.CreateJob(job); err != nil {
		t.Fatal(err)
	}
	if err := srv.hub.DispatchJob(job, 30); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "job finished", func() bool {
		j, _ := srv.st.GetJob(job.ID)
		job = j
		return j != nil && j.Status != "running" && j.Status != "queued"
	})
	if job.Status != "success" || !strings.Contains(job.Stdout, "opnrmm-ok") {
		t.Fatalf("job: status=%s stdout=%q stderr=%q err=%q", job.Status, job.Stdout, job.Stderr, job.Error)
	}

	// A wrong secret must be rejected.
	ok, _ := srv.st.AuthDevice(dev.ID, "wrong")
	if ok {
		t.Fatal("wrong secret accepted")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
