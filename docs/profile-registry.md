# Immutable Laboratory Profile Registry (`internal/profile`)

Schema version: `lab-profile/v1`.

## Design Rules

- **Immutability**: Every `(profile_id, revision)` pair is digest-addressed via canonical SHA-256 (`ComputeConfigDigest`). Attempting to create an existing `(profile_id, revision)` returns `storage.ErrConflict` without modifying prior state.
- **Lineage**: Child revisions reference `parent_revision < revision` and cannot branch from a `REVOKED` parent.
- **Credential Hygiene**: Profiles must reference symbolic `lab-secret://...` URIs in `spec.credential_ref` and `secret_refs`. Inline UUIDs, PEM private keys, Bearer/API tokens, raw passwords, and production host paths (`/etc/clivpn`, `/var/lib/clivpn`, `/etc/x-ui`, `/usr/local/x-ui`, `docker.sock`) fail deterministic validation immediately.
- **No Invented Defaults or Non-Applicable Fields**: Unrecognized parameters in `extra_fields` remain forbidden in executable lab validation, `alter_id > 0` fails deprecation checks, and `wireguard_mtu` is rejected on non-WireGuard transports.

## Lifecycle States

- `DRAFT`
- `SCHEMA_VALIDATED` (strictly `runtime_verified: false`, `production_deployable: false`)
- `LAB_VALIDATED` (`production_deployable: false` — lab success never authorizes production deployment)
- `VALIDATION_FAILED`
- `INCOMPATIBLE`
- `STALE`
- `REVOKED`

Note: No `PRODUCTION_APPROVED` or deployable state exists in Milestone 3.
