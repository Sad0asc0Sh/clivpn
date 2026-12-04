# Runtime Artifact Trust, Verification & Pinning (`v1.7.0`)

`internal/capability/runtime_artifacts.go` and `internal/capability/registry.go` ensure that real laboratory executions accept only cryptographically attested, architecture-matched, immutable runtime binaries.

## Pinned Approved Upstream Catalog (`ApprovedUpstreamCatalog`)

| Core | Version | Release Tag | Platform/Arch | Verified Archive SHA-256 | Extracted Binary SHA-256 (Linux amd64) |
|---|---|---|---|---|---|
| `xray-core` | `26.11.9` | `v26.11.9` | `linux/amd64` | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` | `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d` |
| `sing-box` | `1.14.7` | `v1.14.7` | `linux/amd64` | `eeefe94753321ecf679d5f12e5e7c287889304be50a7185b975a55a6e900fc39` | `00a78b2ba82f699d903eece0099241a907ea949625d52021534e783dcefe3999` |

`CLIVPN` does **not** automatically download binaries inside the background daemon. Operators or CI explicitly fetch, inspect, verify, and register artifacts via `clivpn aio lab runtimes --verify --core=... --version=... --bin=... --sha256=...`.

## Verification Rules (`VerifyRuntimeArtifact`)

1. **Path & Symlink Hygiene**: `os.Lstat` rejects symbolic links by default (`ErrArtifactSymlinkRejected`) and checks against forbidden production paths.
2. **Expected Digest Presence**: Missing or malformed (<64 hex chars) `--sha256` fails closed (`ErrArtifactUntrusted`).
3. **ELF64 Architecture Verification (`InspectELFBinary` / `debug/elf`)**:
   For `platform=linux`, verifies valid ELF64 magic and exact CPU machine (`amd64 -> EM_X86_64`, `arm64 -> EM_AARCH64`), rejecting wrong-arch or truncated binaries (`ErrArtifactArchitectureMismatch`).
4. **Constant-Time Digest Match**: Computes streaming SHA-256 and compares against expected SHA-256 using `subtle.ConstantTimeCompare`.
5. **Immutable Pinning (`PinArtifactCopy`) & TOCTOU Rehash**:
   Optionally pins a read-only `0555` binary copy into an operator pin directory, then Stage 1 (`artifact_trust`) re-hashes the resolved non-symlink path immediately before container mount.
6. **Version Support & Revocation (`Registry`)**:
   - `IsCoreVersionSupported` checks minimum supported baseline (`v1.8.0+` / `26.x` for Xray, `v1.8.0+` for sing-box) and fails closed on obsolete versions.
   - `RevokeRuntimeArtifact` marks compromised or retired binaries revoked in memory and SQLite (`lab_runtime_artifacts.revoked = 1`), causing `capability.Registry.Evaluate` and `lab.Runner` Stage 1 to block execution and `InvalidateObservationsForCore` to invalidate prior stale observations.

## Security Boundaries

- Unverified local files (`ArtifactSourceUnverifiedLocal`) cannot satisfy `RequireRealRuntime`.
- Replacing a binary on disk after registration causes Stage 1 (`artifact_trust`) TOCTOU constant-time rehash to fail closed cleanly.
- Verified binaries are mounted strictly read-only (`:ro`) into unprivileged `--network=none` containers.
