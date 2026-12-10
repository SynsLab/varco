# Install, update and operate varco

Every operation is one command.

## VM (Linux, systemd)

| Goal | Command |
| :--- | :--- |
| Install latest | `curl -fsSL https://raw.githubusercontent.com/SynsLab/varco/main/deploy/install.sh \| sudo sh` |
| Install a pinned version | `... \| sudo VARCO_VERSION=v1.2.3 sh` (or `VARCO_VERSION=edge` for the build of `main`) |
| Install + SQL drivers | `... \| sudo VARCO_DB_DRIVERS="psycopg[binary] pymssql oracledb" sh` (needs `python3`) |
| Check for a new release | `varco update --check` |
| Update in place | `sudo varco update --restart` (downloads, **verifies the SHA-256**, atomically replaces the binary, restarts the service) |
| Update to a given version | `sudo varco update --version v1.2.3 --restart` |
| Update via the installer | rerun the install command: it keeps the config, API key and workspace, and restarts the service |
| Reload secrets only | `sudo systemctl reload varco` or `kill -HUP $(pidof varco)` (no restart) |
| Roll back | `sudo varco update --version v1.2.2 --restart` |
| Show version / status | `varco version`, `varco status` |

Installed layout: binary `/usr/local/bin/varco`, config `/etc/varco/`, state `/var/lib/varco/`, workspace `/var/lib/varco/workspace`, SQL connector `/opt/varco/connectors/sql_dbapi.py` (root-owned, outside the workspace), drivers venv `/opt/varco/venv`.

Use them in `varco.yaml`:

```yaml
connections:
  erp:
    type: sql_command
    command: /opt/varco/venv/bin/python
    args: [/opt/varco/connectors/sql_dbapi.py, --driver, pymssql, --connect-env, DB_CONNECT]
    secrets: [DB_CONNECT]
```

## Docker

| Goal | Command |
| :--- | :--- |
| Run | `cd deploy/docker && docker compose up -d` (image `ghcr.io/synslab/varco`) |
| Pin a version | `VARCO_VERSION=1.2.3 docker compose up -d` |
| Update | `docker compose pull && docker compose up -d` (or `make upgrade-docker`) |
| Image with Python + SQL drivers | `make docker-full`, or `docker compose build --build-arg PIP_PACKAGES="psycopg[binary] pymssql" --build-arg EXTRA_APK="python3 py3-pip"` (set `EXTRA_APK` / `PIP_PACKAGES` in `.env`) |
| Reload secrets | `docker compose kill -s HUP varco` |

The image contains the connector at `/opt/varco/connectors/sql_dbapi.py` and, when built with `PIP_PACKAGES`, the drivers in `/opt/varco/venv`. Config (`varco_config`), state (`varco_state`) and workspace are volumes and survive updates.

## Release pipeline

- Tag `vX.Y.Z` → binaries (linux/darwin, amd64/arm64), `checksums.txt`, `sql_dbapi.py` and a multi-arch image on GHCR.
- Push to `main` → rolling pre-release `edge` (tests must pass).

## Build from source

`make build` (binaries in `bin/`), `make docker-build`, `go build -tags nosql ./cmd/varco` (no database driver).
