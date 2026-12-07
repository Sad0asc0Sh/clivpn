#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="$ROOT_DIR/scripts/install.sh"

echo "[test_install] 1. Syntax & static security checks..."
bash -n "$INSTALL_SH"

# Zero insecure TLS flags in installer or sync/api.go
if grep -nE 'curl[[:space:]]+-[a-zA-Z]*k|--insecure' "$INSTALL_SH" "$ROOT_DIR/internal/sync/api.go"; then
  echo "FAIL: insecure curl -k / --insecure detected" >&2
  exit 1
fi
# No ?token= query-string auth in sync/api.go
if grep -nF 'Query().Get("token")' "$ROOT_DIR/internal/sync/api.go"; then
  echo "FAIL: query-string token auth still present in internal/sync/api.go" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "Unsupported test arch $ARCH"; exit 1 ;;
esac

TMP_ROOT="$(mktemp -d /tmp/clivpn-inst-test.XXXXXX)"
cleanup() { rm -rf "$TMP_ROOT"; }
trap cleanup EXIT

make_stub_bin() {
  local dest="$1" ver="$2" setup_rc="${3:-0}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "version" ]]; then
  echo "clivpn $ver"
  exit 0
fi
if [[ "\${1:-}" == "n8n" && "\${2:-}" == "install-templates" ]]; then
  exit 0
fi
if [[ "\${1:-}" == "setup" ]]; then
  exit $setup_rc
fi
exit 0
EOF
  chmod 0755 "$dest"
}

echo "[test_install] 2. Reject plaintext --token on CLI argv..."
if bash "$INSTALL_SH" --node --panel-url https://127.0.0.1:9443 --node-id n1 --token SECRET123 >/dev/null 2>&1; then
  echo "FAIL: --token on CLI argv should have been rejected" >&2
  exit 1
fi

echo "[test_install] 3. Fresh verified Panel install + SHA256SUMS + config preservation..."
ART_DIR="$TMP_ROOT/artifacts"
mkdir -p "$ART_DIR"
make_stub_bin "$ART_DIR/clivpn-linux-$GOARCH" "v1.10.0" 0
(cd "$ART_DIR" && sha256sum "clivpn-linux-$GOARCH" > SHA256SUMS)

MOCK_ENV="$TMP_ROOT/host1"
mkdir -p "$MOCK_ENV/bin" "$MOCK_ENV/etc" "$MOCK_ENV/data" "$MOCK_ENV/systemd"
CLIVPN_BIN_PATH="$MOCK_ENV/bin/clivpn" \
CLIVPN_ETC_DIR="$MOCK_ENV/etc" \
CLIVPN_DATA_DIR="$MOCK_ENV/data" \
CLIVPN_SYSTEMD_DIR="$MOCK_ENV/systemd" \
CLIVPN_SKIP_SYSTEMCTL=1 \
CLIVPN_SKIP_APT=1 \
CLIVPN_SKIP_NET_CHECK=1 \
CLIVPN_ALLOW_NONROOT_TEST=1 \
  bash "$INSTALL_SH" --panel --binary "$ART_DIR/clivpn-linux-$GOARCH" --checksums-file "$ART_DIR/SHA256SUMS" --non-interactive --yes

[[ "$("$MOCK_ENV/bin/clivpn" version)" == "clivpn v1.10.0" ]]
[[ -f "$MOCK_ENV/systemd/clivpn.service" ]]
grep -q "StartLimitBurst=5" "$MOCK_ENV/systemd/clivpn.service"
grep -q "NoNewPrivileges=true" "$MOCK_ENV/systemd/clivpn.service"
[[ -f "$MOCK_ENV/data/bin/SHA256SUMS" ]]

echo "[test_install] 4. Abort on corrupted checksum without touching live binary..."
if CLIVPN_BIN_PATH="$MOCK_ENV/bin/clivpn" \
  CLIVPN_ETC_DIR="$MOCK_ENV/etc" \
  CLIVPN_DATA_DIR="$MOCK_ENV/data" \
  CLIVPN_SYSTEMD_DIR="$MOCK_ENV/systemd" \
  CLIVPN_SKIP_SYSTEMCTL=1 \
  CLIVPN_SKIP_APT=1 \
  CLIVPN_SKIP_NET_CHECK=1 \
  CLIVPN_ALLOW_NONROOT_TEST=1 \
  bash "$INSTALL_SH" --panel --binary "$ART_DIR/clivpn-linux-$GOARCH" --checksum "$(printf '0%.0s' {1..64})" --non-interactive >/dev/null 2>&1; then
  echo "FAIL: corrupted checksum was accepted" >&2
  exit 1
fi

echo "[test_install] 5. Upgrade from simulated v1.9.3 preserving credentials + rollback on failed upgrade..."
V193_HOST="$TMP_ROOT/host_v193"
mkdir -p "$V193_HOST/bin" "$V193_HOST/etc" "$V193_HOST/data" "$V193_HOST/systemd"
make_stub_bin "$V193_HOST/bin/clivpn" "v1.9.3" 0
cat > "$V193_HOST/etc/config.yaml" <<'EOF'
mode: panel
panel:
  api_token: "preserve-me-token"
EOF
printf 'SQLITE_STUB' > "$V193_HOST/data/clivpn.db"

# Bad upgrade binary where 'setup' exits 1 -> must roll back to v1.9.3 & preserve config.yaml + DB
make_stub_bin "$ART_DIR/bad-upgrade" "v1.10.0-broken" 1
bad_sha="$(sha256sum "$ART_DIR/bad-upgrade" | awk '{print $1}')"
if CLIVPN_BIN_PATH="$V193_HOST/bin/clivpn" \
  CLIVPN_ETC_DIR="$V193_HOST/etc" \
  CLIVPN_DATA_DIR="$V193_HOST/data" \
  CLIVPN_SYSTEMD_DIR="$V193_HOST/systemd" \
  CLIVPN_SKIP_SYSTEMCTL=1 \
  CLIVPN_SKIP_APT=1 \
  CLIVPN_SKIP_NET_CHECK=1 \
  CLIVPN_ALLOW_NONROOT_TEST=1 \
  bash "$INSTALL_SH" --upgrade --binary "$ART_DIR/bad-upgrade" --checksum "$bad_sha" --non-interactive >/dev/null 2>&1; then
  echo "FAIL: broken upgrade should have failed and rolled back" >&2
  exit 1
fi
[[ "$("$V193_HOST/bin/clivpn" version)" == "clivpn v1.9.3" ]] || { echo "FAIL: binary not rolled back to v1.9.3" >&2; exit 1; }
grep -q "preserve-me-token" "$V193_HOST/etc/config.yaml" || { echo "FAIL: config.yaml lost during rollback" >&2; exit 1; }
[[ "$(cat "$V193_HOST/data/clivpn.db")" == "SQLITE_STUB" ]] || { echo "FAIL: db modified during rollback" >&2; exit 1; }

echo "[test_install] 6. Abort on pre-swap smoke failure without replacing live binary..."
SMOKE_FAIL="$ART_DIR/smoke-fail"
cat > "$SMOKE_FAIL" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod 0755 "$SMOKE_FAIL"
smoke_sha="$(sha256sum "$SMOKE_FAIL" | awk '{print $1}')"
if CLIVPN_BIN_PATH="$V193_HOST/bin/clivpn" \
  CLIVPN_ETC_DIR="$V193_HOST/etc" \
  CLIVPN_DATA_DIR="$V193_HOST/data" \
  CLIVPN_SYSTEMD_DIR="$V193_HOST/systemd" \
  CLIVPN_SKIP_SYSTEMCTL=1 \
  CLIVPN_SKIP_APT=1 \
  CLIVPN_SKIP_NET_CHECK=1 \
  CLIVPN_ALLOW_NONROOT_TEST=1 \
  bash "$INSTALL_SH" --upgrade --binary "$SMOKE_FAIL" --checksum "$smoke_sha" --non-interactive >/dev/null 2>&1; then
  echo "FAIL: binary failing pre-swap smoke test was installed" >&2
  exit 1
fi
[[ "$("$V193_HOST/bin/clivpn" version)" == "clivpn v1.9.3" ]] || { echo "FAIL: live binary overwritten on pre-swap smoke fail" >&2; exit 1; }

echo "[test_install] 7. Abort on missing SHA256SUMS from remote download..."
NO_SUMS_DIR="$TMP_ROOT/nosums"
mkdir -p "$NO_SUMS_DIR"
make_stub_bin "$NO_SUMS_DIR/clivpn-linux-$GOARCH" "v1.10.0" 0
if CLIVPN_GITHUB_BASE="file://$NO_SUMS_DIR" \
  CLIVPN_BIN_PATH="$V193_HOST/bin/clivpn" \
  CLIVPN_ETC_DIR="$V193_HOST/etc" \
  CLIVPN_DATA_DIR="$V193_HOST/data" \
  CLIVPN_SYSTEMD_DIR="$V193_HOST/systemd" \
  CLIVPN_SKIP_SYSTEMCTL=1 \
  CLIVPN_SKIP_APT=1 \
  CLIVPN_SKIP_NET_CHECK=1 \
  CLIVPN_ALLOW_NONROOT_TEST=1 \
  bash "$INSTALL_SH" --upgrade --non-interactive >/dev/null 2>&1; then
  echo "FAIL: installer accepted binary when SHA256SUMS was missing" >&2
  exit 1
fi

echo "[test_install] PASS: all installer hardening checks passed."
