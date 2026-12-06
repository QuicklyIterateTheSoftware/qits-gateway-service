# qits-gateway-service: one static Go binary on UBI minimal. WireGuard and the TCP/IP stack run in
# the process, so the container needs no NET_ADMIN, no sysctl and no root.
#
# Build from the repository root:
#
#     docker build -f docker/Dockerfile --build-arg QITS_DOMAIN=<domain> \
#       --secret id=qits-client-id,src=<file> --secret id=qits-client-secret,src=<file> .
#
# MODULES COME THROUGH THE PLATFORM, never from proxy.golang.org: GOPROXY is the platform
# registry's hosted modules, then qits-mirror's cache of proxy.golang.org, then off. The go-service
# recipe passes GOPROXY and GONOSUMDB as build args; without them both are derived from
# QITS_DOMAIN. Both hosts are gated: the RUN that downloads turns the two secrets into a netrc
# (login = id, password = secret). go.mod and go.sum are copied first, so the download is a cached
# layer until they change, and the build runs with GOPROXY=off. The contract tests are the module
# contracts/, which .dockerignore leaves out: the image needs no qits module.

ARG QITS_DOMAIN=wohlben.eu

# --- build: the static binary -----------------------------------------------------------------
FROM mirror.qits.${QITS_DOMAIN}/hub/library/golang:1.27 AS build
ARG QITS_DOMAIN
ARG GOPROXY
ARG GONOSUMDB
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=qits-client-id \
    --mount=type=secret,id=qits-client-secret \
    set -eu; \
    GOPROXY="${GOPROXY:-https://registry.qits.$QITS_DOMAIN/artifacts/go/go,https://mirror.qits.$QITS_DOMAIN/mirror/go/golang,off}"; \
    GONOSUMDB="${GONOSUMDB:-qits.$QITS_DOMAIN}"; \
    export GOPROXY GONOSUMDB; \
    id="$(cat /run/secrets/qits-client-id 2>/dev/null || true)"; \
    secret="$(cat /run/secrets/qits-client-secret 2>/dev/null || true)"; \
    if [ -n "$secret" ]; then \
      NETRC=/tmp/qits-netrc; export NETRC; \
      (umask 077; printf 'machine registry.qits.%s login %s password %s\nmachine mirror.qits.%s login %s password %s\n' \
        "$QITS_DOMAIN" "$id" "$secret" "$QITS_DOMAIN" "$id" "$secret" > "$NETRC"); \
    fi; \
    status=0; \
    go mod download || status=$?; \
    rm -f /tmp/qits-netrc; \
    exit "$status"
COPY . .
RUN GOPROXY=off go build -trimpath -ldflags '-s -w' -o /out/qits-gateway-service .

# --- runtime ------------------------------------------------------------------------------------
# curl-minimal is already there, for the deployer's health check.
FROM mirror.qits.${QITS_DOMAIN}/redhat/ubi9/ubi-minimal:9.6
WORKDIR /work

COPY --from=build --chown=1001:root /out/qits-gateway-service /work/qits-gateway-service

# The mount points, created here so they are OWNED: docker seeds a fresh named volume from the
# image's directory at the mount path, ownership included. /import/edge-wireguard is the private
# edge's volume, mounted read-only from the cutover on.
RUN mkdir -p /state /import/edge-wireguard && chown 1001:root /state && chmod 0770 /state

ENV HOME=/tmp
EXPOSE 8080 47812/udp
USER 1001
ENTRYPOINT ["/work/qits-gateway-service"]
