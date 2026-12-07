# Installing and Upgrading to CLIVPN v1.10.0

## Supported Hosts
- Debian / Ubuntu on `amd64` and `arm64`.
- Supported release artifacts published on GitHub Releases (`Sad0asc0Sh/clivpn`):
  - `clivpn-linux-amd64`
  - `clivpn-linux-arm64`
  - `clivpn-bench-agent-linux-amd64`
  - `clivpn-bench-agent-linux-arm64`
  - `clivpn-bench-agent-windows-amd64.exe`
  - `SHA256SUMS`

---

## 1. One-Command Fresh Panel Install

Run on the Panel host as `root`:

```bash
curl -fsSL https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/v1.10.0/scripts/install.sh -o /tmp/clivpn-install.sh
sudo bash /tmp/clivpn-install.sh --panel --version v1.10.0
```

Add `--install-docker --deploy-n8n` if you want the installer to install Docker (only if missing) and deploy/configure the dedicated local `n8n:3.4.4` automation container.

`scripts/install.sh` performs preflight checks (OS/arch/disk/memory/network), installs only missing dependencies, downloads `clivpn-linux-${ARCH}` + `SHA256SUMS` into a private staging directory, verifies the SHA-256 digest before swapping binaries, executes `clivpn version` as a pre-swap smoke test, installs `systemd/clivpn.service`, and runs:

```bash
clivpn setup --all --panel
```

Check panel & component health afterwards:

```bash
clivpn setup --status
```

---

## 2. One-Command Upgrade from v1.9.3 (Zero-Loss Preservation)

Run on an existing `v1.9.3` Panel or Node host:

```bash
curl -fsSL https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/v1.10.0/scripts/install.sh -o /tmp/clivpn-install.sh
sudo bash /tmp/clivpn-install.sh --version v1.10.0
```

What is automatically preserved during `v1.9.3` → `v1.10.0`:
- Existing `/etc/clivpn/config.yaml` and manually configured `3x-ui`, Telegram, Cloudflare, and AI credentials/paths.
- Existing SQLite database (`/var/lib/clivpn/clivpn.db`), historical telemetry, manual inbound protections, and Node identity.
- Existing `v1.9.x` Node bearer tokens (`settings["node_tokens"]`) are idempotently migrated into hashed `node_credentials` during startup reconciliation so already-enrolled Nodes keep functioning without immediate re-installation.
- Existing `n8n` containers and databases are preserved unless drift or missing bundled workflows require reconciliation.
- If checksum verification, smoke test, or `clivpn setup` fails, the installer automatically restores the previous binary from its `0700` backup directory.

---

## 3. Secret-Safe Node Enrollment (`clivpn fleet` + `clivpn join`)

### Step A: Issue a short-lived single-use token on the Panel
```bash
clivpn fleet enroll-token --node-id node-eu-1 --ttl 15m
```
This stores only the SHA-256 hash in SQLite `node_enrollments` and outputs a command using `CLIVPN_ENROLL_TOKEN` + `--pin <sha256>` (never `--token` CLI arguments or `?token=` query strings).

### Step B: Join or install on the Node host
For a host that already has `clivpn`:
```bash
export CLIVPN_ENROLL_TOKEN='clivpn_enr_...'
clivpn join --panel-url https://panel.example.com:8443 --node-id node-eu-1 --pin <PANEL_CERT_SHA256>
```
Or install + enroll directly via `scripts/install.sh`:
```bash
install -m 0600 /dev/null /tmp/enroll.tok
printf '%s\n' 'clivpn_enr_...' > /tmp/enroll.tok
sudo bash /tmp/clivpn-install.sh \
  --node \
  --panel-url https://panel.example.com:8443 \
  --node-id node-eu-1 \
  --pin <PANEL_CERT_SHA256> \
  --token-file /tmp/enroll.tok
rm -f /tmp/enroll.tok
```
Once enrolled, the Node exchanges the single-use enrollment token for a bound per-node credential (`clivpn_nd_*`) written with `0600` permissions, and sends HMAC-SHA256 signed heartbeats over pinned HTTPS TLS with bounded exponential reconnect backoff.

Manage fleet lifecycle from the Panel:
```bash
clivpn fleet status
clivpn fleet upgrade --node-id node-eu-1 --version v1.10.0 --sha256 <HEX>
clivpn fleet revoke --node-id node-eu-1
```

---

## 4. External Prerequisites Not Provisioned Automatically

To enable real Iranian ISP performance measurements after setup:
1. Deploy/register at least one operator-owned benchmark endpoint (`clivpn endpoint add` / `clivpn endpoint serve`).
2. Enroll external field agents (`clivpn agent register --name ... --expected-isp IR|MO|MCL|SH`) and run `clivpn-bench-agent` inside the target ISP networks.
Until real field agents and endpoints are active, CLIVPN truthfully reports `insufficient_evidence` rather than fabricating ISP speeds.
