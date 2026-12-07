# AGENTS.md: qits-gateway-service

The WireGuard gateway. README.md says what it does; this file is the rules for changing it.

## Build

    go vet ./... && go test ./...
    cd contracts && go vet ./... && go test ./...

No test skips: a test runs or fails.

## Rules

- **Production code imports no qits module** (owner ruling, qits-3259). The root `go.mod` requires
  only `golang.zx2c4.com/wireguard`, `gvisor.dev/gvisor`, `golang.org/x/sys` and what they require.
  Anything a qits library would give you, write it here with the standard library. Tests that need
  a qits module go in `contracts/`.
- **Release rarely.** Every release resets every flow through the tunnel.
- **No NET_ADMIN, no TUN, no root.** Packets stay in the gVisor stack.
- **No open mode.** Without the idp client the gateway does not start.
- **Never report a key peers do not know** (`internal/report`), and never replace a reported key
  (`internal/key`) while the gateway holds the tunnel.
- **A standby gateway never reports** (`config.HoldsTunnel` false: no mount at the import
  directory). It clears the reported mark and deletes its own network-access row.
- **Peers change one at a time.** Never `replace_peers` on the device.
- **Contracts are the library's.** A new outbound call needs a row in `contracts/contracts_test.go`
  (`TestEveryCallHasAPact`). The gateway serves no API, so it has no OpenAPI document; an API
  added later needs `docs/openapi.yml`, `TestOpenAPI` and golden masters for every operation.
- The module path is `qits.<QITS_DOMAIN>/qits-gateway-service`; addresses come from the environment.
