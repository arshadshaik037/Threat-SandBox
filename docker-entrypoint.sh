#!/bin/sh
set -eu

mkdir -p "${THREAT_SANDBOX_UPLOADS:-/data/uploads}"
mkdir -p /data/vm-queue
chown sandbox:sandbox /data/vm-queue
chown sandbox:sandbox "${THREAT_SANDBOX_UPLOADS:-/data/uploads}"

exec gosu sandbox gunicorn \
  --bind "0.0.0.0:${PORT:-8080}" \
  --worker-class gthread \
  --workers 1 \
  --threads 32 \
  --timeout 0 \
  app:app
