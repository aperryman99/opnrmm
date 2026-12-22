Early prototype for a lab or trusted network. **Do not expose this server to the internet yet:** two-factor sign-in, encryption of stored data and signed agent commands are still in review ([#1](https://github.com/aperryman99/opnrmm/pull/1), [#2](https://github.com/aperryman99/opnrmm/pull/2)) and are not in this release.

| | Server | Agent (on each device) |
|---|---|---|
| **Windows** | `opnrmm-server-VERSION-windows-x64.msi` | `opnrmm-agent-VERSION-windows-x64.msi` (or `arm64`) |
| **macOS** 12+ | `opnrmm-server-VERSION-macos-universal.pkg` | `opnrmm-agent-VERSION-macos-universal.pkg` |
| **Debian, Ubuntu** | `opnrmm-server-VERSION-linux-amd64.deb` (or `arm64`) | `opnrmm-agent-VERSION-linux-amd64.deb` (or `arm64`) |
| **Fedora, RHEL, SUSE** | `opnrmm-server-VERSION-linux-amd64.rpm` (or `arm64`) | `opnrmm-agent-VERSION-linux-amd64.rpm` (or `arm64`) |

The server installer starts the server and dashboard at http://127.0.0.1:8080. It only accepts connections from the same machine until you change that. The [installation guide](https://github.com/aperryman99/opnrmm/blob/TAG/docs/install.md) shows how, and where to find the first admin password.

The installers are **not code-signed yet**, so Windows SmartScreen and macOS Gatekeeper will warn before opening them, and `dnf` needs `--nogpgcheck`. Check downloads against `SHA256SUMS`.

The `.zip`/`.tar.gz` archives and bare agent binaries are for manual installs.
