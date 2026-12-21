# OPNRMM security guide

An RMM server can run commands as root/SYSTEM on every machine it manages, so it is one of the most valuable targets on a network. This page covers what OPNRMM does to protect itself, and how to put it on the internet safely.

No software is impossible to break into. The goal is defence in depth: several independent layers, so that one mistake or one stolen secret is not enough to take over your fleet.

## What the server does for you

### Encryption in transit

* **Automatic HTTPS.** `--domain rmm.example.com` gets a free certificate from Let's Encrypt, renews it on its own, and redirects port 80 to HTTPS. You can also bring your own certificate with `--tls-cert`/`--tls-key` (renewed files are picked up without a restart) or terminate HTTPS at a reverse proxy.
* **Modern TLS only.** TLS 1.2 is the minimum, with forward-secret AEAD ciphers only. TLS 1.3 connections use the post-quantum hybrid key exchange X25519MLKEM768 when the client supports it.
* **No accidental plain HTTP.** Without TLS, the server listens on `127.0.0.1` only. It refuses to start on a network address without HTTPS unless you pass `--trusted-proxy` (HTTPS is done by your proxy) or the explicit `--insecure-http` escape hatch. It also refuses an `http://` public URL, because agents would then send their credentials in the clear.
* **HSTS** tells browsers to use HTTPS only for two years. Session cookies are always marked `Secure` over HTTPS.

### Encryption at rest

* The server creates a 256-bit **master key** on first start (`<data>/master.key`, readable only by the service account). You can keep it somewhere else with `--master-key-file`, or pass it in the `OPNRMM_MASTER_KEY` environment variable (base64) from a secrets manager.
* Sensitive data in the database is encrypted with **AES-256-GCM** using a key derived from the master key: script bodies, the commands sent to each device, their output and errors, device inventory (IP and MAC addresses, logged-in users, disks) and enrollment tokens. Each value has its own random nonce, and is bound to its column, so ciphertext cannot be moved around or edited without detection.
* Enrollment tokens and agent secrets are looked up by SHA-256 hash, and agent secrets are compared in constant time.
* The database, its WAL files and the data directory are owner-only (`0600`/`0700`), and SQLite `secure_delete` overwrites deleted rows.
* An existing v0.1 database is encrypted in place the first time the new server starts.

**Back up the master key separately from the database.** If you lose it, the encrypted data cannot be recovered. If an attacker gets the database backup without the key, they get nothing useful.

### Agents only run commands the server signed

* The server has an **Ed25519 signing key** derived from the master key. Every command it sends (run script, list processes, kill process) is signed together with the target device ID, a timestamp and the full payload.
* Each agent **pins the server's public key** the first time it connects, and from then on refuses any command that is unsigned, signed by another key, addressed to another device, older than 15 minutes, or a replay of a command it already ran.
* This means that even someone who can intercept or inject traffic between agent and server (a compromised proxy, a mis-issued certificate, a hijacked DNS record) cannot make your machines run anything.
* If the server presents a different key later, the agent refuses to connect and logs why. Re-enroll the device if you rebuilt the server without its master key.

### Abuse resistance

* Failed agent handshakes are rate-limited per IP (20 per 15 minutes), unauthenticated agent connections are capped, and an unauthenticated connection may only send a small hello message.
* Browsers cannot open the agent socket (requests with an `Origin` header are refused), so a malicious web page cannot use it.
* A device can only report results for its own jobs, and only once, so a compromised endpoint cannot rewrite another machine's output.
* When `--domain` is set, requests for any other host name are refused, which blocks Host-header tricks and DNS rebinding.
* Strict headers on the web UI: a Content Security Policy with no inline scripts, no framing (`frame-ancestors 'none'`), `no-referrer`, and cross-origin isolation headers.
* With `--trusted-proxy`, `X-Forwarded-For` and `X-Forwarded-Proto` are believed only from the proxy addresses you list, so internet clients cannot fake their IP to dodge rate limits.

### Tamper-evident audit log

Every audit entry carries an HMAC-SHA256 that chains it to the entry before, keyed from the master key. Run `opnrmm-server verify-audit` to check that no entry was edited, inserted or removed from the middle of the log. (Someone holding both the database and the master key could rewrite the whole chain, so also ship logs off the box if you need stronger guarantees.)

### Locked-down service

On Linux the systemd unit is sandboxed: the server can write only its data directory, cannot gain new privileges, keeps only the capability to bind ports 80/443, and gets a restricted system-call filter, private `/tmp` and no access to `/home` or devices. The Docker images run as a non-root user with a read-only filesystem and all capabilities dropped.

## Putting the server on the internet

The simplest safe setup takes about ten minutes.

1. **Get a server** with a public IP (for example a small VPS or Oracle Cloud's free ARM instance). Keep the OS updated; turn on automatic security updates (`unattended-upgrades` on Ubuntu/Debian).
2. **Point a DNS name at it.** Create an `A` record such as `rmm.example.com` pointing to the server's public IP.
3. **Open only ports 80 and 443.** Allow inbound TCP 80 and 443 in your cloud firewall (on Oracle Cloud: the subnet's Security List *and* the instance's own firewall, e.g. `sudo iptables`/`firewalld`). Keep SSH (22) limited to your own IP, and use SSH keys, not passwords.
4. **Install with automatic HTTPS:**

   ```sh
   sudo ./opnrmm-server install --domain rmm.example.com --acme-email you@example.com
   ```

   Or with Docker:

   ```sh
   OPNRMM_DOMAIN=rmm.example.com OPNRMM_ACME_EMAIL=you@example.com \
     docker compose -f deploy/docker-compose.internet.yml up -d
   ```

5. **Open `https://rmm.example.com`**, sign in, and change the admin password straight away. Turn on two-factor authentication for every account once it is available.
6. **Back up** the data directory (`/var/lib/opnrmm`) and, separately, `master.key`. Test a restore.
7. **Install agents** with the command shown on the Add device page. It uses your `https://` address automatically.

### Already have a reverse proxy?

If you run Caddy, nginx or Traefik in front, keep OPNRMM on localhost and tell it to trust the proxy:

```sh
sudo ./opnrmm-server install --listen 127.0.0.1:8080 --trusted-proxy 127.0.0.1 --public-url https://rmm.example.com
```

Caddy example (`Caddyfile`):

```
rmm.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

The proxy must pass WebSocket upgrades for `/agent/ws` (Caddy does by default; for nginx set `proxy_http_version 1.1` and the `Upgrade`/`Connection` headers).

### Even less exposure

If only you and your machines need to reach the server, you can avoid exposing the dashboard to the internet at all:

* Put the server and your admin laptop on a private overlay network such as **Tailscale** or **WireGuard**, and expose only `/agent/ws` publicly through your proxy, or keep everything on the overlay.
* Or restrict the dashboard paths (`/`, `/api/`) to your office IPs at the proxy or firewall, and leave `/agent/ws`, `/install.sh`, `/install.ps1` and `/download/` open for endpoints.

## Operational checklist

- [ ] HTTPS on, port 80 only redirects
- [ ] Only ports 80/443 open (plus SSH from your IP)
- [ ] Admin password changed from the generated one; 2FA on for every account
- [ ] `master.key` backed up somewhere other than the server
- [ ] Regular database backups, and a tested restore
- [ ] OS automatic security updates on
- [ ] `opnrmm-server verify-audit` run periodically (e.g. from cron) with alerts on failure
- [ ] Unused enrollment tokens revoked; short expiry for new ones

## Reporting a vulnerability

Please report privately; see [SECURITY.md](../SECURITY.md).
