FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/varco ./cmd/varco \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/varco-relay ./cmd/varco-relay

FROM alpine:3.25

# EXTRA_APK adds tooling agents commonly need (system packages cannot be installed at
# runtime: the rootfs is read-only for the agent). Example "full" profile:
#   docker build -f deploy/docker/Dockerfile \
#     --build-arg EXTRA_APK="python3 py3-pip curl git postgresql-client freetds unixodbc" -t varco:full .
ARG EXTRA_APK=""
# PIP_PACKAGES creates /opt/varco/venv with SQL drivers for sql_command connectors (needs python3
# and py3-pip in EXTRA_APK), e.g. PIP_PACKAGES="psycopg[binary] pymssql".
ARG PIP_PACKAGES=""

RUN apk add --no-cache ca-certificates bubblewrap ${EXTRA_APK} \
    && apk upgrade --no-cache \
    && addgroup -S varco \
    && adduser -S -G varco -H -s /sbin/nologin varco \
    && mkdir -p /etc/varco /var/lib/varco/workspace \
    && chown -R varco:varco /etc/varco /var/lib/varco

COPY --from=builder /out/varco /usr/local/bin/varco
# Reference connectors live outside the workspace and are root-owned (read-only for the agent).
COPY connectors/sql_dbapi.py /opt/varco/connectors/sql_dbapi.py
RUN chmod 0644 /opt/varco/connectors/sql_dbapi.py \
    && if [ -n "$PIP_PACKAGES" ]; then \
         python3 -m venv /opt/varco/venv && /opt/varco/venv/bin/pip install --no-cache-dir $PIP_PACKAGES; \
       fi
COPY --from=builder /out/varco-relay /usr/local/bin/varco-relay
COPY deploy/docker/entrypoint.sh /usr/local/bin/varco-entrypoint.sh
RUN chmod +x /usr/local/bin/varco-entrypoint.sh

USER varco
WORKDIR /var/lib/varco/workspace

EXPOSE 8443

ENV VARCO_CONFIG=/etc/varco/varco.yaml \
    VARCO_MODE=expose \
    VARCO_LISTEN=0.0.0.0:8443 \
    VARCO_WORKSPACE=/var/lib/varco/workspace \
    VARCO_STATE_DIR=/var/lib/varco

ENTRYPOINT ["/usr/local/bin/varco-entrypoint.sh"]
CMD ["serve"]
