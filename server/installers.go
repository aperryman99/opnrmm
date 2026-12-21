package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var tokenRe = regexp.MustCompile(`^[a-f0-9]{16,64}$`)

// agentFile maps os/arch to the binary name produced by `make agents`.
func agentFile(goos, arch string) string {
	name := fmt.Sprintf("opnrmm-agent-%s-%s", goos, arch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

func (s *Server) publicURL(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	scheme := "http"
	if isHTTPS(r) { // X-Forwarded-Proto is only believed from a trusted proxy
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// serveAgentDownload serves GET /download/{file} from the agents directory.
func (s *Server) serveAgentDownload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.PathValue("file"))
	if !strings.HasPrefix(name, "opnrmm-agent-") {
		http.NotFound(w, r)
		return
	}
	p := filepath.Join(s.cfg.AgentsDir, name)
	if _, err := os.Stat(p); err != nil {
		http.Error(w, "agent binary not built on this server; run `make agents` or download a release", 404)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	http.ServeFile(w, r, p)
}

// serveInstallSh serves GET /install.sh?token=... for Linux and macOS.
func (s *Server) serveInstallSh(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if !tokenRe.MatchString(tok) {
		http.Error(w, "missing or invalid token", 400)
		return
	}
	base := s.publicURL(r)
	w.Header().Set("Content-Type", "text/x-shellscript")
	fmt.Fprintf(w, `#!/bin/sh
# OPNRMM agent installer for Linux and macOS
set -eu
SERVER=%q
TOKEN=%q
if [ "$(id -u)" -ne 0 ]; then echo "Please run as root (sudo)." >&2; exit 1; fi
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
case "$OS" in linux|darwin) ;; *) echo "Unsupported OS: $OS" >&2; exit 1 ;; esac
DEST=/usr/local/bin/opnrmm-agent
mkdir -p /usr/local/bin
echo "Downloading OPNRMM agent for $OS/$ARCH..."
TMP=$(mktemp)
if command -v curl >/dev/null 2>&1; then curl -fsSL "$SERVER/download/opnrmm-agent-$OS-$ARCH" -o "$TMP"; else wget -qO "$TMP" "$SERVER/download/opnrmm-agent-$OS-$ARCH"; fi
install -m 0755 "$TMP" "$DEST"; rm -f "$TMP"
"$DEST" install --server "$SERVER" --token "$TOKEN"
echo "OPNRMM agent installed and running."
`, base, tok)
}

// serveInstallPs1 serves GET /install.ps1?token=... for Windows.
func (s *Server) serveInstallPs1(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if !tokenRe.MatchString(tok) {
		http.Error(w, "missing or invalid token", 400)
		return
	}
	base := s.publicURL(r)
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, `# OPNRMM agent installer for Windows (run in an elevated PowerShell)
$ErrorActionPreference = 'Stop'
$Server = '%s'
$Token = '%s'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Please run PowerShell as Administrator.' }
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$Dir = Join-Path $env:ProgramFiles 'OPNRMM'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Exe = Join-Path $Dir 'opnrmm-agent.exe'
Write-Host "Downloading OPNRMM agent for windows/$Arch..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri "$Server/download/opnrmm-agent-windows-$Arch.exe" -OutFile $Exe
& $Exe install --server $Server --token $Token
Write-Host 'OPNRMM agent installed and running.'
`, base, tok)
}
