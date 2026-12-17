#!/bin/sh
set -eu
# Docker Desktop projects read-only Windows files with synthesized mode bits.
# Apply the process credential policy inside the workload's private memory.
umask 077
d="$(mktemp -d /dev/shm/tenancy.XXXXXXXX)"
for f in db auth cert private; do cat "/run/secrets/$f" > "$d/$f"; done
export MATRIX_TENANCY_DATABASE_DSN_FILE="$d/db" MATRIX_TENANCY_CREDENTIALS_FILE="$d/auth" MATRIX_TENANCY_TLS_KEY_FILE="$d/private" MATRIX_TENANCY_TLS_CERT_FILE="$d/cert"
if [ -f /run/secrets/plan ]; then
  cat /run/secrets/plan > "$d/plan"
  export MATRIX_TENANCY_PLAN_FILE="$d/plan"
fi
exec /matrix-tenancy
