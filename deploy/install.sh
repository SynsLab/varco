#!/bin/sh
set -eu

# One-line Linux installer for varco:
#   curl -fsSL https://raw.githubusercontent.com/SynsLab/varco/main/deploy/install.sh | sudo sh

REPO="${VARCO_REPO:-SynsLab/varco}"
VERSION="${VARCO_VERSION:-latest}"
MODE="${VARCO_MODE:-expose}"
LISTEN="${VARCO_LISTEN:-0.0.0.0:8443}"
WORKSPACE="${VARCO_WORKSPACE:-/var/lib/varco/workspace}"
# Optional: pip packages (SQL drivers) installed in /opt/varco/venv for sql_command connectors,
# e.g. VARCO_DB_DRIVERS="psycopg[binary] pymssql oracledb".
DB_DRIVERS="${VARCO_DB_DRIVERS:-}"
CONNECTORS_DIR="${VARCO_CONNECTORS_DIR:-/opt/varco/connectors}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: install.sh must be run as root (use sudo)." >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$OS" != "linux" ]; then
  echo "Warning: systemd setup is Linux-only (detected $OS)." >&2
fi

if ! id -u varco >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin varco 2>/dev/null \
    || adduser -S -H -s /sbin/nologin varco
fi

mkdir -p /etc/varco /var/lib/varco "$WORKSPACE"

if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
elif [ "$VERSION" = "edge" ]; then
  BASE="https://github.com/${REPO}/releases/download/edge"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
fi
FILE="varco_${OS}_${ARCH}"
URL="${BASE}/${FILE}"

echo "[varco] Downloading ${URL}..."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o "$TMP/$FILE"
  curl -fsSL "${BASE}/checksums.txt" -o "$TMP/checksums.txt"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP/$FILE" "$URL"
  wget -qO "$TMP/checksums.txt" "${BASE}/checksums.txt"
else
  echo "Error: curl or wget is required." >&2
  exit 1
fi

# Verify the binary against the release checksums (falls back to a warning if
# sha256sum is unavailable, e.g. minimal BusyBox images).
if command -v sha256sum >/dev/null 2>&1; then
  want="$(grep " ${FILE}\$" "$TMP/checksums.txt" | awk '{print $1}')"
  if [ -z "$want" ]; then
    echo "Error: no checksum found for ${FILE} in checksums.txt." >&2
    exit 1
  fi
  got="$(sha256sum "$TMP/$FILE" | awk '{print $1}')"
  if [ "$want" != "$got" ]; then
    echo "Error: checksum mismatch for ${FILE}." >&2
    echo "  expected: $want" >&2
    echo "  actual:   $got" >&2
    exit 1
  fi
  echo "[varco] Checksum verified."
else
  echo "Warning: sha256sum not found, skipping checksum verification." >&2
fi

install -m 0755 "$TMP/$FILE" /usr/local/bin/varco

# Reference SQL connector (read-only, root-owned: the agent must not be able to modify it).
# Best effort: older releases do not ship it.
mkdir -p "$CONNECTORS_DIR"
CONN_OK=""
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "${BASE}/sql_dbapi.py" -o "$TMP/sql_dbapi.py" 2>/dev/null && CONN_OK=1
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP/sql_dbapi.py" "${BASE}/sql_dbapi.py" 2>/dev/null && CONN_OK=1
fi
if [ -n "$CONN_OK" ]; then
  install -m 0644 -o root -g root "$TMP/sql_dbapi.py" "$CONNECTORS_DIR/sql_dbapi.py"
  echo "[varco] SQL connector installed in $CONNECTORS_DIR/sql_dbapi.py"
fi

if [ -n "$DB_DRIVERS" ]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required for VARCO_DB_DRIVERS." >&2
    exit 1
  fi
  python3 -m venv /opt/varco/venv
  # shellcheck disable=SC2086
  /opt/varco/venv/bin/pip install --quiet --upgrade $DB_DRIVERS
  echo "[varco] SQL drivers installed in /opt/varco/venv ($DB_DRIVERS)"
fi

chown -R varco:varco /etc/varco /var/lib/varco "$WORKSPACE"

if [ ! -f /var/lib/varco/auth.sha256 ]; then
  su -s /bin/sh varco -c "/usr/local/bin/varco init --mode '$MODE' --listen '$LISTEN' --workspace '$WORKSPACE'"
fi

if command -v systemctl >/dev/null 2>&1; then
  cat >/etc/systemd/system/varco.service <<'EOF'
[Unit]
Description=varco - OS-sandboxed gateway for AI agents
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=varco
Group=varco
ExecStart=/usr/local/bin/varco serve --config /etc/varco/varco.yaml
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/varco
ReadOnlyPaths=/etc/varco

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable varco
  # restart (not just start) so an upgrade runs the new binary; the config and API key are kept.
  systemctl restart varco
  echo "[varco] Service (re)started via systemd."
fi
