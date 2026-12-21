# OPNRMM

**Open-source remote monitoring and management for Windows, macOS and Linux.**

OPNRMM is a self-hosted RMM built around three things IT teams and MSPs actually need: it has to be **reliable**, **secure**, and **easy to use**. One small agent behaves the same on every OS, the server is a single binary with the web UI built in, and nothing needs to be opened on your endpoints.

> Status: early prototype (v0.1). It works end to end, but it is not yet ready for production fleets. See the [roadmap](#roadmap).

![Device view](docs/screenshots/device.png)

| Dashboard | Devices | Add a device | Run a script |
|---|---|---|---|
| ![](docs/screenshots/dashboard.png) | ![](docs/screenshots/devices.png) | ![](docs/screenshots/add.png) | ![](docs/screenshots/run.png) |

## What it does today

| | |
|---|---|
| **Dashboard** | Fleet health, online/offline counts, OS mix, recent alerts and script runs |
| **Device inventory** | OS and version, CPU, memory, disks, IPs and MACs, logged-in users, uptime |
| **Live monitoring** | CPU, memory and disk every 15 s with 1 h to 7 d charts |
| **Alerts** | Offline devices, high CPU, memory and disk; auto-resolve when the problem clears |
| **Scripting** | Run Bash, sh, zsh, PowerShell, cmd or Python on one device or many; output and exit codes captured; jobs queue for offline devices and run when they reconnect |
| **Script library** | Shared scripts tagged by OS, with a starter set for disk usage, updates, top processes and more |
| **Process manager** | Live process list per device, end a process from the browser |
| **One-line enrollment** | Expiring, revocable install tokens per site; copy-paste installers for every OS |
| **Audit log** | Every sign-in, script run, enrollment and change is recorded |

## How it fits together

```
 ┌──────────────┐  HTTPS/WSS (outbound only)  ┌────────────────────────────────┐
 │ opnrmm-agent │ ─────────────────────────▶ │ opnrmm-server                  │
 │ Win/mac/Linux│ ◀── jobs, requests ──────── │ REST API · agent gateway · UI  │
 └──────────────┘                             │ SQLite (data dir)              │
                                              └────────────────────────────────┘
                                                        ▲  browser
```

* **Agent** (`agent/`): Go, single static binary, runs as a Windows service, launchd daemon or systemd unit. Dials out to the server over a WebSocket and reconnects with backoff.
* **Server** (`server/`): Go, single binary with the React UI embedded. SQLite by default, so there is nothing else to install.
* **Web UI** (`web/`): React + TypeScript + Vite.
* **Protocol** (`internal/protocol/`): the JSON messages between agent and server.

## Install the server

### Option 1: Docker

```sh
git clone https://github.com/aperryman99/opnrmm && cd opnrmm
OPNRMM_ADMIN_PASSWORD='choose-a-strong-password' docker compose -f deploy/docker-compose.yml up -d
```

Open `http://127.0.0.1:8080` on that machine and sign in as `admin`. To reach it from the internet with automatic HTTPS, use `deploy/docker-compose.internet.yml` instead (see [docs/security.md](docs/security.md)).

### Option 2: Native service (Linux, macOS or Windows)

Download the server archive for your platform from Releases, unpack it, and run as root/Administrator:

```sh
sudo ./opnrmm-server install --domain rmm.example.com --acme-email you@example.com
```

That installs and starts a system service (systemd, launchd or Windows Service). The first admin password is written to `initial-admin-password.txt` in the data directory (`/var/lib/opnrmm` on Linux, `/Library/Application Support/OPNRMM/server` on macOS, `%ProgramData%\OPNRMM\server` on Windows). Other commands: `uninstall`, `start`, `stop`, `restart`, `status`, `reset-password`, `verify-audit`.

`--domain` turns on automatic HTTPS from Let's Encrypt (point the DNS name at the server and open ports 80 and 443 first). You can also use your own certificate (`--tls-cert`/`--tls-key`) or a reverse proxy (`--listen 127.0.0.1:8080 --trusted-proxy 127.0.0.1`). Without any of these the server only listens on `127.0.0.1`, and it refuses to serve plain HTTP on a network address. Back up `master.key` from the data directory: the database is encrypted with it. The full guide is in [docs/security.md](docs/security.md).

## Add devices

In the UI go to **Add device**, create an install token, and run the command it shows on the device:

* **Windows** (elevated PowerShell): `iwr -useb 'https://rmm.example.com/install.ps1?token=…' | iex`
* **macOS / Linux**: `curl -fsSL 'https://rmm.example.com/install.sh?token=…' | sudo sh`

Or install by hand: `opnrmm-agent install --server https://rmm.example.com --token <token>`. Remove with `opnrmm-agent uninstall`.

## Build from source

Requires Go 1.24+ and Node 22+.

```sh
make            # web UI + server + agent for this machine → dist/
make agents     # agent binaries for every OS/arch → dist/agents/
make dev        # build everything and run a local server on :8080 (admin / admin12345)
make release    # all server and agent binaries
```

For UI work run `make dev` in one terminal and `cd web && npm run dev` in another (Vite proxies the API to :8080).

## Security model

* Agents only dial out; no inbound ports on endpoints.
* HTTPS everywhere: automatic Let's Encrypt certificates, TLS 1.2+ with post-quantum key exchange on TLS 1.3, HSTS, and no plain HTTP on network addresses unless you explicitly allow it.
* Sensitive data is encrypted at rest with AES-256-GCM (scripts, commands, output, inventory, enrollment tokens) under a master key you can keep outside the server.
* Every command is signed with the server's Ed25519 key; agents pin the key at enrollment and refuse unsigned, altered, replayed or misaddressed commands.
* Enrollment tokens expire and can be revoked; each agent gets its own random secret, stored hashed on the server and in an owner-only file on the device.
* Admin passwords are bcrypt-hashed; sessions are HttpOnly, SameSite=Strict cookies with a CSRF header check; failed sign-ins and agent handshakes are rate-limited.
* Tamper-evident audit log (HMAC chain, `opnrmm-server verify-audit`).
* Strict security headers and CSP on the web UI; sandboxed systemd unit and locked-down containers.

Details and the internet deployment guide: [docs/security.md](docs/security.md). Planned: mutual TLS per agent, RBAC and SSO. Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Roadmap

- [ ] Multiple users, roles (RBAC) and OIDC SSO
- [x] Signed commands verified on the endpoint
- [ ] mTLS agent identity
- [ ] Patch management (Windows Update, softwareupdate, apt/dnf/zypper) with approval rings
- [ ] Scheduled scripts and policies-as-code (YAML)
- [ ] Remote shell and file browser, then WebRTC remote desktop
- [ ] Email, Slack, Teams and webhook notifications
- [ ] Signed MSI, notarized PKG, DEB/RPM packages
- [ ] PostgreSQL backend for large fleets

## License

Apache-2.0. See [LICENSE](LICENSE).
