# Protocol Capability Registry (`internal/capability`)

Schema version: `cap-registry/v1`.

## Core Principle: Never Blur Evidence Layers

The registry separates five orthogonal questions in `EvaluationResult`:

1. **Upstream Specification (`SpecState`)**: What a protocol/transport version range documents upstream (`SUPPORTED`, `UNSUPPORTED`, `DEPRECATED`, `UNKNOWN`).
2. **Local Core Binary (`LocalCoreSupported`)**: Whether an explicitly configured binary on the host passes path safety, SHA-256 verification, and bounded `<core> version` inspection.
3. **Panel Exposure (`PanelExposed`)**: What the installed `3x-ui` panel exposes read-only (`ListInbounds`, `MCP Initialize + ListTools`).
4. **Client Compatibility (`ClientCompatible`)**: Whether `client_version` meets `ClientMinVersion` when supplied; missing `client_version` stays `UNKNOWN`.
5. **Laboratory Validation (`LabValidated`)**: Whether an isolated laboratory run independently validated the combination.

## Fail-Closed State Semantics

| State | Usable? | Meaning |
|---|---|---|
| `SUPPORTED` | Yes | Locally verified and not conflicted/deprecated/expired |
| `REQUIRES_VALIDATION` | No | Spec supports it, but local binary/lab check has not confirmed it |
| `UNKNOWN` | No | Missing definition, unknown version, or expired observation (fail closed) |
| `CONFLICTING_EVIDENCE` | No | Contradictory observations or binary SHA-256 digest mismatch (fail closed) |
| `DEPRECATED` | No | Deprecated upstream (e.g., non-AEAD VMess `alter_id > 0`) |
| `UNSUPPORTED` | No | Explicitly unsupported combination (e.g., Xray native Hysteria2) |

## Bounded Read-Only Discovery

- `DiscoverBinary`: validates absolute paths without shell metacharacters, computes file SHA-256 against optional `ExpectedSHA256`, executes only predefined `version` arguments with `cmd.Env = []string{}` and `cmd.WaitDelay = 100ms`, caps stdout/stderr at 64 KiB, never downloads binaries, and reports missing binaries honestly as `Available=false` (`binary_not_found`).
- `DiscoverPanel`: reads `xui.Client.Login()` + `ListInbounds()` and `mcp.Client.Initialize()` + `ListTools()` via the narrow `PanelMetadataReader` interface (isolated in `cmd/clivpn`), never invoking `tools/call` or write APIs.
