# Automation Security Model (`v1.9.0`)

CLIVPN Milestone 5–6 is engineered under strict fail-closed and least-privilege constraints so automation cannot amplify outages, exfiltrate secrets, overwrite external operator work, or bypass access controls.

- **Emergency Stop & Manual Inbound Protection**: `EngageEmergencyStop` halts `automation`, `dnsmanager`, `orchestration`, `remediate`, and `benchmark/scheduler` together using their existing persistent gates, requires explicit operator acknowledgment to release (restoring prior pause flags), and never blocks read-only monitoring or verified rollback. Protected inbounds (`inbound_protections`) refuse automated mutations in both `remediate` and `automation`.
- **n8n Security Baseline**: `n8n` `1.95.3` is rejected; minimum reviewed version is `3.4.4`, management container binds to loopback (`127.0.0.1`) with `N8N_PUBLIC_API_DISABLED=true`, and external API mode is read-only.
- **AI Budgets**: Daily and per-episode AI provider call caps (`ai_request_log`) enforce offline deterministic fallback without granting tool/MCP/command access.

## 1. Hard-Coded Configuration Invariants

`internal/config.Load` permanently overrides security-critical boundaries regardless of YAML input (verified by `config_test.go` and `.github/workflows/verify.yml`):

- `cfg.Optimizer.Mode = "shadow"` & `cfg.Optimizer.AutoApply = false`
- `cfg.Capability.DiscoveryMode = "read_only"`
- `cfg.Lab.Mode = "isolated"` & `cfg.Lab.AllowProductionAccess = false`
- `cfg.Automation.AllowSubscriptionRewrite = false`
- `cfg.DNSManager.AllowWildcardPerms = false`
- `cfg.N8N.RequireSignedCallbacks = true`

Wildcard entries (e.g., `*.example.com` or `*`) in `dns_manager.allowed_zones` are rejected at config load time, and external `api_base_url` / `n8n.base_url` values must use `https://` unless pointing at loopback with `allow_insecure_loopback: true`.

## 2. Package Isolation Boundaries

Both direct and transitive imports are verified in CI (`go list -deps` and `go list -f`) so read-only benchmark, experiment, capability, profile, lab, and optimizer packages cannot import `remediate`, `mcp`, `xui`, `subproxy`, `tuner`, `dnsmanager`, `orchestration`, or `automation`.

## 3. AI Supervisor Non-Authorization Boundary

`internal/ai/supervisor.go` filters all incident summaries through `SanitizeIncidentInput` (stripping raw IPs, UUIDs, bearer tokens, proxy URIs, and keys) and permanently locks `CanAuthorizeMutation = false` and `AdvisoryOnly = true`. Deterministic fallback templates take over automatically whenever AI endpoints are disabled, unreachable, or slow.

## 4. Credential & Template Hygiene

- Provider API tokens and n8n signing secrets support environment variables (`APITokenEnv`, `SigningSecretEnv`) and `0600` files (`APITokenFile`, `SigningSecretFile`); raw tokens are tagged `json:"-"` and excluded from CLI JSON, SQLite audit trails, Telegram views, and n8n outbox history.
- Importable n8n templates reject `executeCommand`, `ssh`, `ftp`, file read/write, and `graphql` nodes (`orchestration.ValidateWorkflowTemplates`) and restrict HTTP callbacks strictly to `$env.CLIVPN_CALLBACK_URL`.
- Cloudflare adapter never registers HTTP `DELETE` requests and restricts edits to records bearing the `clivpn-owner=<tag>` marker within `allowed_zones`.

## 5. Circuit Breakers, Drift Quarantine & Operator Controls

- **Pause Controls**: Independent persistent switches for global automation (`automation_paused`), DNS recovery (`dns_paused`), and n8n integration (`n8n_paused`). Read-only monitoring, incident reporting, and manual rollback remain functional during pauses.
- **Per-Service Freeze & Quarantine**: Any external DNS drift, conflicting post-write observation, or failed compensating rollback immediately transitions the operation to `conflict_detected` / `manual_intervention_required` and sets `service_endpoints.frozen = 1`.
- **Oscillation & Retry Caps**: Cooldown timers (`cooldown_seconds`), bounded window counters (`oscillation_window_seconds`, `max_actions_per_window`), concurrency caps, and stale-evidence cutoffs prevent automated flapping.
