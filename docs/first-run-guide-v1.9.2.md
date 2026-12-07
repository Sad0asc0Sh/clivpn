# CLIVPN v1.9.2 First-Run & Upgrade Guide

## 1. Fresh Installation or Upgrade from v1.9.1

Run the unified, resumable guided initializer on the panel host:

```bash
clivpn init
```

Useful flags:
- `--resume`: continue from the last SQLite `init_last_state` checkpoint after an interrupted setup or restart.
- `--non-interactive`: converge safely without interactive prompts (ideal for upgrades and automation).
- `--deploy-n8n`: deploy the bundled pinned self-hosted `n8n` container (`3.4.4`) with `allow_insecure_loopback: true` on `127.0.0.1:5678` and import/verify the 4 bundled workflows.
- `--json`: machine-readable summary of all 13 initialization steps, `doctor` checks, readiness state, and remaining manual prerequisites.

**Important guarantees:**
- Existing 3x-ui, Telegram, Cloudflare, and AI credentials and manually configured `node_labels` / protections are preserved.
- Secrets entered interactively for Cloudflare or AI are stored in `0600` files (`cloudflare.token`, `ai.key`) next to `config.yaml` and are never printed to logs or stdout.
- `clivpn init` never silently authorizes `controlled_auto`.

## 2. Authorizing `controlled_auto` (Optional)

Deterministic monitoring (`monitor`/`shadow`) and approval-gated recovery (`approval`) work without extra authorization. To permit automated DNS failover on explicitly authorized service endpoints:
1. Ensure Cloudflare API token (`cloudflare_token_file` or env) and `allowed_zones` are configured, plus `clivpn dns register-endpoint` for your service.
2. Add `automation.controlled_auto_authorized_by: "<admin-id>"` in `config.yaml`.
3. Restart `clivpn`, then switch mode via `clivpn settings set --mode controlled_auto` or Telegram **اتوپایلت هوشمند**.

## 3. Enrolling External Iranian ISP Field Agents

Passive `AF_PACKET` collection on a VPS reflects server-side flows rather than independent Iranian eyeball performance. External `clivpn-bench-agent` probes across **TCI, Irancell, MCI, and Shatel** cannot be auto-provisioned from the panel host. Enroll each external probe manually:

```bash
clivpn benchmark agent add --name mci-probe --isp MCI
```

Without active field probes, Telegram **کیفیت و سلامت** truthfully displays:
`هنوز اندازه‌گیری معتبر ثبت نشده است.`

## 4. Telegram Control Panel Navigation (v1.9.2)

The primary keyboard opens directly on the live dashboard with **4 operational sections + persistent Emergency Stop**:
1. **اتوپایلت هوشمند** — Policy posture, incidents, approval queue, recovery history, mode sync, AI brief.
2. **کیفیت و سلامت** — Separated Speed (download/upload) vs Gaming (RTT/jitter/loss), 4-operator coverage, contextual passive diagnosis.
3. **اینباندها و سرورها** — Paginated server & inbound list, manual protection locks, 3x-ui sync, Smart Subscription status, DNS endpoints.
4. **تنظیمات** — Routine operator settings (mode, objective, allowed resources, protections, integrations status, AI budget, notifications, Emergency Stop) plus a single **عیب‌یابی و جزئیات فنی** entry for kernel, doctor, capability catalog, and isolated lab views.

**Security reminder:** Never send API keys or bot tokens in ordinary Telegram messages; configure secrets on the host with `clivpn init` or `0600` credential files.
