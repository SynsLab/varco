#!/bin/sh
set -eu

CFG="${VARCO_CONFIG:-/etc/varco/varco.yaml}"
STATE="${VARCO_STATE_DIR:-/var/lib/varco}"

if [ ! -f "$STATE/auth.sha256" ]; then
  echo "[varco] First boot detected — running varco init..."
  varco init \
    --config "$CFG" \
    --mode "${VARCO_MODE:-expose}" \
    --listen "${VARCO_LISTEN:-0.0.0.0:8443}" \
    --workspace "${VARCO_WORKSPACE:-/var/lib/varco/workspace}" \
    --state-dir "$STATE"
fi

exec varco "$@" --config "$CFG"
