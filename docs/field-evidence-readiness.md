# Field Evidence Readiness & Iranian ISP Separation (`v1.7.0`)

`internal/benchmark/readiness.go` (`BuildFieldReadinessReport`) enforces an explicit, machine-checked barrier between **local real-runtime laboratory validation** and **live Iranian ISP operational readiness**.

## Current Readiness Status in `v1.7.0`

| Target Domain / ISP | Readiness Code (`FieldReadinessStatus`) | Coverage Status | Verified Agents / Windows | `deployment_authorized` |
|---|---|---|---|---|
| Local Isolated Container Lab (`xray v26.11.9`, `sing-box v1.14.7`) | Real runtime container gate **VERIFIED** (`4` profiles passed, `0` leaks) | Controlled loopback tunnel only | n/a (lab) | **`false`** |
| `TCI` (مخابرات) | `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` | `INSUFFICIENT_EVIDENCE` | `0` / `0` | **`false`** |
| `Irancell` (ایرانسل) | `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` | `INSUFFICIENT_EVIDENCE` | `0` / `0` | **`false`** |
| `MCI` (همراه اول) | `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` | `INSUFFICIENT_EVIDENCE` | `0` / `0` | **`false`** |
| `Shatel` (شاتل) | `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` | `INSUFFICIENT_EVIDENCE` | `0` / `0` | **`false`** |

Even after multiple real container runs succeed (`LabSummary.RealRuntimeVerified == true`), every target Iranian ISP with zero corroborated live field agents reports `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` (and `UNVALIDATED_INSUFFICIENT_EVIDENCE` if lab validation hasn't passed either). Live operational readiness requires corroborated multi-agent, multi-window measurements collected from real authorized probes inside the target ISP's ASN (`internal/geoip` family matching).

## Persian Operator CLI & Telegram Surface

**CLI commands (`cmd/clivpn/milestone4.go`, `cmd/clivpn/milestone3.go`)**:
- `clivpn aio lab doctor [--config path] [--json]` — checks Docker isolation backend availability, image, capabilities (`netns`, `ro`, `cap_drop`), and config bounds.
- `clivpn aio lab runtimes [--verify --core xray --version 26.11.9 --bin path --sha256 hex --pin-dir dir] [--json]` — lists pinned catalog, verified artifacts, revocation state, or registers a cryptographically verified artifact.
- `clivpn aio lab research --profile id [--rev 1] [--core xray] [--dl-bytes N] [--ul-bytes N] [--json]` — queues and executes bounded isolated lab research (disabled by default unless explicitly configured & Docker verified).
- `clivpn aio lab inspect --run-id id [--json]` / `pause` / `resume` / `recover` — inspects 12-stage logs, probe metrics, resource snapshots, pauses/resumes queue, or recovers interrupted jobs.
- `clivpn aio profile validate <id> [--rev N]` — accepts both positional profile ID and `--id`.
- `clivpn aio capability mtu --profile id [--rev N]` & `clivpn aio coverage --readiness` — reports MTU compatibility and separated Lab-vs-ISP readiness.
- `clivpn lab-probe` — air-gapped internal container probe runner (`--network=container:<coreCID>`).

**Read-only Telegram Admin Views (`internal/tgbot/milestone4_views.go`, Persian default)**:
- `m4:menu` (`منوی آزمایشگاه واقعی M4`) — verified artifact count, queue depth, real-validated knowledge count, isolation mode, read-only warning.
- `m4:runtimes` (`باینری‌های تاییدشده هسته`) — pinned catalog & ELF/SHA-256 verification/revocation status.
- `m4:knowledge` (`دانش پژوهشی آزمایشگاه`) — recent `RealRuntimeValidated` vs `Synthetic` findings (`deploy=false`).
- `m4:mtu` (`ارزیابی سازگاری MTU`) — per-protocol MTU verdicts and explicit prohibition on NIC/MSS changes.
- `m4:readiness` (`آمادگی واقعی در برابر آزمایشگاه`) — clear side-by-side display showing Lab status vs `INSUFFICIENT_EVIDENCE` for `TCI`, `Irancell`, `MCI`, `Shatel`.

All `m4:*` views require admin authorization (`isAdmin`) and expose zero mutation/apply callbacks.

## Remaining Blockers Before Production/Field Recommendation

1. No live authorized `clivpn-bench-agent` deployments inside Iranian ISPs (`TCI`, `Irancell`, `MCI`, `Shatel`) or controlled Iranian test endpoints exist yet.
2. Rootless containers drop `CAP_NET_ADMIN`, keeping kernel-level WireGuard TUN forwarding `UNAVAILABLE` inside `--cap-drop=ALL` containers (config syntax check passes, live TUN packet flow remains untested without dedicated privileged lab netns).
3. Autonomous production optimization (`optimizer.auto_apply`) remains forcibly disabled by design until dedicated multi-milestone operational rollout gates are explicitly approved.
