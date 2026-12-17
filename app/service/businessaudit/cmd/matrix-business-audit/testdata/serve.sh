#!/bin/sh
set -eu
# Give the test process private files despite Docker Desktop's synthetic
# mode bits. Mounts are versioned snapshots, so the SQL fence is essential.
umask 077
d="$(mktemp -d /dev/shm/audit.XXXXXXXX)"
for f in config cert private; do cat "/run/secrets/$f" > "$d/$f"; done
mkdir "$d/policy"
cat /run/secrets/terms > "$d/policy/$TEST_POLICY_NAME"
chmod 0400 "$d/policy/$TEST_POLICY_NAME"
if [ -n "${TEST_SECOND_POLICY:-}" ]; then
  cat /run/secrets/second > "$d/policy/$TEST_SECOND_POLICY"
  chmod 0400 "$d/policy/$TEST_SECOND_POLICY"
fi
chmod 0500 "$d/policy"
export MATRIX_BUSINESS_AUDIT_CONFIG_FILE="$d/config" MATRIX_BUSINESS_AUDIT_POLICY_DIR="$d/policy"
export MATRIX_BUSINESS_AUDIT_TLS_KEY_FILE="$d/private" MATRIX_BUSINESS_AUDIT_TLS_CERT_FILE="$d/cert"
exec /matrix-business-audit
