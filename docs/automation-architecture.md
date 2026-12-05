# CLIVPN Milestone 5–6 Unified Autopilot Architecture (`v1.9.0`)

## Unified Control Plane Loop (`automation.NewRuntime`)

```
ServiceProber / Telemetry ──▶ Unified Incident Detector (durable episode ID, 12 categories)
                                        │ (single-writer CoordinationLease)
                                        ▼
                            Advisory AI Supervisor (Sanitize + daily/episode budget + offline fallback; CanAuthorizeMutation=false)
                                        │
                                        ▼
                     Deterministic Policy Engine (monitor|shadow|approval|controlled_auto)
                                        │
                     [Safety Controller: emergency stop / pause / freeze / protected inbounds / cooldown / freshness]
                                        │
               ┌────────────────────────┴────────────────────────┐
               ▼                                                 ▼
   Zero-Touch n8n 3.4.4                              Transactional DNS Recovery Engine
   (setup + outbox + HMAC)                           (snapshot + lock + write + readback + TLS health)
```

## Incident Categories (12 Canonical Classes)

1. `dns_resolution_failure` — Authoritative/recursive resolution fails.
2. `dns_record_inconsistency` — Observed answers diverge from expected managed state.
3. `tls_certificate_failure` — TLS handshake error or expired/invalid certificate.
4. `endpoint_unavailable` — TCP connectivity unavailable across confirmed sources.
5. `application_health_failure` — TCP connects, but HTTP/application probe fails (`>=500` / error).
6. `node_offline` — Hosting node telemetry offline.
7. `resource_exhaustion` — CPU/Memory/Disk `>=95%` or FD usage `>=90%`.
8. `performance_degradation` — Goodput `<40%` of baseline, `>=15%` loss, or `>=600ms` RTT.
9. `measurement_infrastructure_failure` — Probe infrastructure itself unhealthy/stale.
10. `widespread_network_incident` — `>=2` independent nodes or `>=2` ISPs degraded simultaneously; single-service DNS changes suppressed.
11. `insufficient_evidence` — Below `confirm_windows`, `min_independent_observations`, or expired past `max_evidence_age_seconds`.
12. `unknown_root_cause` — Conflicting or ICMP-only observations (`icmp_only=true`).

## Policy Modes

| Mode | Plan Created | Notification Workflow | Automatic DNS Execution |
|---|---|---|---|
| `monitor` | `proposed` | Optional audit only | Never |
| `shadow` (default) | `proposed` | `incident_notification` | Never |
| `approval` | `awaiting_approval` | `incident_notification` | Only on explicit operator `ApprovePlan` |
| `controlled_auto` | `approved` (if low-risk + config-authorized) | Full lifecycle | Only allowlisted low-risk plans when `controlled_auto_authorized_by` is set |

## Safety & Subscription Compatibility Guarantees

- ICMP unreachability while TLS/DNS/HTTP remain healthy sets `icmp_only=true` and forces `ProposedAction = "diagnostic_only"`, `PolicyEligible = false`.
- AI incident summaries never influence policy eligibility (`CanAuthorizeMutation = false`, `AdvisoryOnly = true`), and automatically fall back to deterministic template diagnostics when OpenAI endpoints are disabled or failing.
- Preferred recovery preserves the existing public hostname (`failover_dns_endpoint`), retains client credentials and `⚡ Speed` / `🎮 Gaming` subscription profiles untouched (`automation.allow_subscription_rewrite = false`).
- Persistent pause controls (`automation_paused`, `dns_paused`, `n8n_paused`) and per-service freezes halt mutations immediately while preserving monitoring and manual rollback.
