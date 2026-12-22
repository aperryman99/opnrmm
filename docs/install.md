# Installing OPNRMM

Install the **server** on one machine, then the **agent** on each device you want to manage. Download both from the [Releases page](https://github.com/aperryman99/opnrmm/releases).

The installers are not code-signed yet. Windows shows a SmartScreen prompt (**More info**, then **Run anyway**). macOS blocks the first open; allow it under **System Settings > Privacy & Security > Open Anyway**. Fedora and RHEL need `--nogpgcheck`. Compare the file with `SHA256SUMS` from the release first.

## 1. Install the server

| System | Install |
|---|---|
| Windows | Open the `opnrmm-server` MSI |
| macOS | Open the `opnrmm-server` PKG |
| Debian, Ubuntu | `sudo apt install ./opnrmm-server-*.deb` |
| Fedora, RHEL | `sudo dnf install --nogpgcheck ./opnrmm-server-*.rpm` |

The server runs as a system service. Open http://127.0.0.1:8080 on that machine and sign in as `admin`. The first password is in:

| System | File (needs administrator or root) |
|---|---|
| Windows | `C:\ProgramData\OPNRMM\server\initial-admin-password.txt` |
| macOS | `/Library/Application Support/OPNRMM/server/initial-admin-password.txt` |
| Linux | `/var/lib/opnrmm/initial-admin-password.txt` |

## 2. Let devices reach it

A new server only accepts connections from its own machine. To manage other devices, set its address, with a TLS certificate so that passwords and commands are encrypted in transit.

macOS and Linux:

```sh
sudo opnrmm-server install --listen :8443 --public-url https://rmm.example.com:8443 --tls-cert /path/cert.pem --tls-key /path/key.pem
```

Windows, in an elevated Command Prompt:

```bat
msiexec /i opnrmm-server-VERSION-windows-x64.msi REINSTALL=ALL REINSTALLMODE=vomus SERVER_ARGS="--listen :8443 --public-url https://rmm.example.com:8443 --tls-cert C:\certs\cert.pem --tls-key C:\certs\key.pem"
```

Or leave the server on `127.0.0.1:8080` and put a reverse proxy such as Caddy in front. Open the port in the machine's firewall. Upgrades keep these settings.

## 3. Install the agent

In the dashboard, open **Add device** and create a token.

| System | Install |
|---|---|
| Windows | Open the `opnrmm-agent` MSI and enter the server address and token |
| Windows, silent | `msiexec /i opnrmm-agent-VERSION-windows-x64.msi /qn SERVER_URL=https://rmm.example.com TOKEN=...` |
| macOS | Open the `opnrmm-agent` PKG, then run the command below |
| Debian, Ubuntu | `sudo apt install ./opnrmm-agent-*.deb`, then run the command below |
| Fedora, RHEL | `sudo dnf install --nogpgcheck ./opnrmm-agent-*.rpm`, then run the command below |

```sh
sudo opnrmm-agent install --server https://rmm.example.com --token TOKEN
```

The one-line command on the **Add device** page does all of this without a separate download.

## Upgrade

Install the newer package over the old one. Settings, data and enrolled devices are kept.

## Remove

| System | Remove |
|---|---|
| Windows | **Settings > Apps** |
| macOS | `sudo opnrmm-server uninstall && sudo rm -rf /usr/local/opnrmm /usr/local/bin/opnrmm-server`, or `sudo opnrmm-agent uninstall && sudo rm /usr/local/bin/opnrmm-agent` |
| Debian, Ubuntu | `sudo apt remove opnrmm-server` or `opnrmm-agent` |
| Fedora, RHEL | `sudo dnf remove opnrmm-server` or `opnrmm-agent` |

The server's database stays in its data folder until you delete it. On Windows the agent's credentials also stay, in `C:\ProgramData\OPNRMM\agent.json`.
