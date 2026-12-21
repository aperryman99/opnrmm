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

Open `http://<your-server>:8080` and sign in as `admin`.

### Option 2: Native service (Linux, macOS or Windows)

Download the server archive for your platform from Releases, unpack it, and run as root/Administrator:

```sh
sudo ./opnrmm-server install --public-url https://rmm.example.com
```

That installs and starts a system service (systemd, launchd or Windows Service). The first admin password is written to `initial-admin-password.txt` in the data directory (`/var/lib/opnrmm` on Linux, `/Library/Application Support/OPNRMM/server` on macOS, `%ProgramData%\OPNRMM\server` on Windows). Other commands: `uninstall`, `start`, `stop`, `restart`, `status`, `reset-password [user]`, `reset-2fa <user>`.

Put the server behind HTTPS for anything beyond a lab: either a reverse proxy (Caddy, nginx, Traefik) or `--tls-cert` / `--tls-key`.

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

## Security model (prototype)

* Agents only dial out; no inbound ports on endpoints.
* Enrollment tokens expire and can be revoked; each agent gets its own random secret, stored hashed on the server and in an owner-only file on the device.
* Multiple user accounts with three roles: **Admin** (everything, including users and security settings), **Technician** (run scripts, manage devices, scripts and alerts) and **Viewer** (read-only). The server enforces roles on every API call, and there is always at least one active admin.
* Two-factor sign-in with any authenticator app (TOTP, RFC 6238): set it up under Settings by scanning a QR code. You get 10 single-use recovery codes. Used codes cannot be replayed, and TOTP seeds are encrypted at rest with a key kept outside the database (`secret.key` in the data directory). Admins can require two-factor for everyone; users without it then set it up at their next sign-in.
* Passwords are bcrypt-hashed; sessions are HttpOnly, SameSite=Strict cookies with a CSRF header check; failed passwords and codes are rate-limited per IP. Changing a password, turning on two-factor or disabling an account signs out other sessions.
* Locked out? On the server run `opnrmm-server reset-password <user>` or `opnrmm-server reset-2fa <user>`.
* Every administrative action is written to the audit log.
* Strict security headers and CSP on the web UI.

Planned (see the project plan): mutual TLS per agent, signed scripts verified on the endpoint, SSO (OIDC) and passkeys, and a hash-chained audit log. Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Roadmap

- [x] Multiple users, roles and two-factor sign-in (TOTP)
- [ ] OIDC SSO and passkeys (WebAuthn)
- [ ] mTLS agent identity and signed scripts
- [ ] Patch management (Windows Update, softwareupdate, apt/dnf/zypper) with approval rings
- [ ] Scheduled scripts and policies-as-code (YAML)
- [ ] Remote shell and file browser, then WebRTC remote desktop
- [ ] Email, Slack, Teams and webhook notifications
- [ ] Signed MSI, notarized PKG, DEB/RPM packages
- [ ] PostgreSQL backend for large fleets

## License

Apache-2.0. See [LICENSE](LICENSE).
