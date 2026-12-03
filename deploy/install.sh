#!/bin/sh
set -eu

# One-line Linux installer for varco:
#   curl -fsSL https://raw.githubusercontent.com/SynsLab/varco/main/deploy/install.sh | sudo sh

REPO="${VARCO_REPO:-SynsLab/varco}"
VERSION="${VARCO_VERSION:-latest}"
MODE="${VARCO_MODE:-expose}"
LISTEN="${VARCO_LISTEN:-0.0.0.0:8443}"
WORKSPACE="${VARCO_WORKSPACE:-/var/lib/varco/workspace}"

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
  URL="https://github.com/${REPO}/releases/latest/download/varco_${OS}_${ARCH}"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/varco_${OS}_${ARCH}"
fi

echo "[varco] Downloading ${URL}..."
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o /usr/local/bin/varco
elif command -v wget >/dev/null 2>&1; then
  wget -qO /usr/local/bin/varco "$URL"
else
  echo "Error: curl or wget is required." >&2
  exit 1
fi
chmod 0755 /usr/local/bin/varco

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
  systemctl enable --now varco
  echo "[varco] Service started via systemd."
fi
