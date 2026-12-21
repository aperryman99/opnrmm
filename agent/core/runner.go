package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/aperryman99/opnrmm/internal/protocol"
)

const maxOutput = 1 << 20 // 1 MiB per stream

// capped is a writer that keeps at most maxOutput bytes.
type capped struct {
	buf       bytes.Buffer
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

func (c *capped) String() string {
	if c.truncated {
		return c.buf.String() + "\n[output truncated]"
	}
	return c.buf.String()
}

func lookFirst(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// command builds the interpreter invocation for a script file.
func command(shell string) (ext string, argv func(file string) []string, err error) {
	if shell == "auto" {
		switch runtime.GOOS {
		case "windows":
			shell = "powershell"
		case "darwin":
			shell = "zsh"
		default:
			shell = "bash"
			if lookFirst("bash") == "" {
				shell = "sh"
			}
		}
	}
	switch shell {
	case "bash", "sh", "zsh":
		bin := lookFirst(shell)
		if bin == "" {
			return "", nil, fmt.Errorf("%s is not installed on this device", shell)
		}
		return ".sh", func(f string) []string { return []string{bin, f} }, nil
	case "powershell", "pwsh":
		bin := lookFirst(shell)
		if bin == "" && shell == "powershell" {
			bin = lookFirst("pwsh") // PowerShell 7 on macOS/Linux
		}
		if bin == "" {
			return "", nil, errors.New("PowerShell is not installed on this device")
		}
		return ".ps1", func(f string) []string {
			return []string{bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", f}
		}, nil
	case "cmd":
		if runtime.GOOS != "windows" {
			return "", nil, errors.New("cmd is only available on Windows")
		}
		return ".bat", func(f string) []string { return []string{"cmd.exe", "/D", "/C", f} }, nil
	case "python":
		bin := lookFirst("python3", "python")
		if bin == "" {
			return "", nil, errors.New("Python is not installed on this device")
		}
		return ".py", func(f string) []string { return []string{bin, f} }, nil
	}
	return "", nil, fmt.Errorf("unknown shell %q", shell)
}

// RunScript executes a script with a timeout and returns its result.
func RunScript(ctx context.Context, req protocol.RunScript) protocol.JobResult {
	res := protocol.JobResult{JobID: req.JobID, ExitCode: -1}
	start := time.Now()
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	ext, argv, err := command(req.Shell)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	f, err := os.CreateTemp("", "opnrmm-*"+ext)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer os.Remove(f.Name())
	body := req.Script
	if ext == ".ps1" {
		body = "\ufeff" + body // BOM so Windows PowerShell 5.1 reads UTF-8
	}
	if _, err := f.WriteString(body); err != nil {
		f.Close()
		res.Error = err.Error()
		return res
	}
	f.Close()

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	a := argv(f.Name())
	cmd := exec.CommandContext(cctx, a[0], a[1:]...)
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	res.Stdout, res.Stderr = stdout.String(), stderr.String()
	var ee *exec.ExitError
	switch {
	case errors.Is(cctx.Err(), context.DeadlineExceeded):
		res.Error = "timeout"
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		res.Error = err.Error()
	default:
		res.ExitCode = 0
	}
	return res
}
