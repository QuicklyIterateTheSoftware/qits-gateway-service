# qits-gateway-service

The platform's WireGuard gateway (qits-3259). Peers (nodes, the companion, phones, laptops) dial
it, and it forwards their flows into `qits-private` from its own address there. Application:
`qits-gateway`.

WireGuard (wireguard-go) and the TCP/IP stack (gVisor netstack) both run in this one process. The
container needs no TUN device, no `NET_ADMIN`, no sysctl and no root.

## What it does

- **Forwards flows.** It accepts a peer's TCP SYN only after its own dial to the destination
  succeeded, and answers RST otherwise. A UDP session closes after 60 s without a datagram.
  ICMP echo is answered for `100.96.0.1` only.

  | Destination | Goes to |
  |---|---|
  | `100.96.0.1:53` UDP and TCP | `<env>-qits-dns:5300` while that alias resolves, else RST (TCP) or no answer (UDP) |
  | any other port of `100.96.0.1`, 80 and 443 too | refused |
  | an address in a routed CIDR (`10.231.0.0/20`) | that address, as addressed |
  | anything else | refused: the gateway is no way out of the platform |

  Nothing goes to the private edge (qits-3261): a name answers its service's own address, so
  `100.96.0.1` serves DNS only. Before qits-dns runs (a cold boot), peers get no DNS through the
  tunnel; the gateway starts and is ready regardless, and follows the alias within 5 s once it
  resolves.

  Services see the gateway's own address. The flow log says which peer opened a flow.
- **Keeps the peers.** At boot it sets the peers saved in `/state/peers.json`, with their last
  endpoints and a 25 s keepalive, so it starts the handshakes itself; a peer's keepalive goes off
  after its first handshake. Then it long-polls
  `GET /network-access/api/private-edges/{application}/peers` and applies each difference to one
  peer. Every 10 s it reads the endpoints from the device and saves them when they changed.
- **Reports itself.** `PUT /network-access/api/private-edges/{application}` with its key, public
  address (the apex A record, checked every 5 minutes), listen port, tunnel, MTU, domain and
  `routedCidrs`. See "Standby and cutover" for when it does not, and for the standby gateway
  deleting its own row.
- **Logs flows.** One record per flow on logger `qits.gateway.flow`, and one every 5 minutes for a
  long flow (`"interim": true`):
  `{start, end, peerId, peerName, peerKind, peerTunnelIp, peerEndpoint, proto, dstIp, dstPort,
  dstAlias?, bytesIn, bytesOut, result, durationMs}`. `bytesIn` is what the peer sent, `bytesOut`
  what it received. `result` is `ok`, `refused`, `timeout`, `reset` or `unreachable`. Handshakes,
  endpoint changes and peer changes are on `qits.gateway.peer`. Logs go to stdout as JSON lines and,
  as OTLP/HTTP protobuf (the only form qits-observability takes), to qits-observability with the
  gateway's bearer, under `OTEL_SERVICE_NAME` and the deployer's `OTEL_RESOURCE_ATTRIBUTES`.
- **Health.** `/gateway/q/health/live`, `/ready` and `/gateway/q/health` on port 8080. Ready means:
  the device runs (so UDP is bound) and a peer set is applied. The saved snapshot counts, and on a
  cold boot no snapshot is the empty set, so the gateway is ready without network-access. The
  probes are not in an OpenAPI document: the gateway serves no API.

## The key

`/state/private.key` (base64 of 32 bytes, the edge's format) with its record in `/state/key.json`:

- no key yet: copy `/import/edge-wireguard/private.key` (the private edge's volume, read-only), or
  generate one when there is none (a cold boot);
- a generated key that was never reported gives way to the edge's key once the import volume holds
  one;
- a key that was reported is never replaced.

At boot it also reads the edge's `/import/edge-wireguard/endpoints.json`
(`{"peers":[{"publicKey","endpoint"}],"savedAt"}`) and takes its endpoints where the file is newer
than its own snapshot. `peers.json` has the same shape, plus each peer's id, kind, name and tunnel
address, and the revision.

## Standby and cutover

The standby deployment (`.config/qits/deployments.yml` today) declares no publish, no
`takes_over_publishes_from` and no mount of the edge's volume. So it holds a generated key. It
keeps the peers in step but no peer can reach it.

**Standby is decided by the mount.** The gateway holds the tunnel only when
`/import/edge-wireguard` is a mount point (`/proc/self/mountinfo`): only the cutover spec mounts the
edge's volume there, together with the publish of 47812/udp. The setting
`QITS_GATEWAY_HOLDS_TUNNEL=true|false` overrides the check. The start log says which it is and why.

A standby gateway never reports, whatever its state volume says. At start it clears the key's
reported mark and deletes its own row once (`DELETE /network-access/api/private-edges/{application}`).
So a rollback of the cutover (the gateway redeployed standby) needs no manual step: network-access
renders configs against the private edge again. No row (404) and a network-access without that API
(405) are harmless; any other answer is retried.

A gateway that holds the tunnel does not report a key it never reported while network-access names a
private edge with another key: that report would make network-access render every config with a key
no peer knows. It reports when network-access names no edge (a cold boot) or the same key.

The cutover (T3.6) adds to `deployments.yml`: `publish_mode: host`, `publishes: 47812:47812/udp`,
`takes_over_publishes_from: qits-edge-private` and
`volumes: private:state:/state, shared:qits-edge-private-wireguard:/import/edge-wireguard:ro`. At
that start the edge's key replaces the generated one, the edge's endpoints are read, the gateway
starts the handshakes, and the report goes out because the keys match.

## Why it imports no qits module

Every release resets every flow through the tunnel. So the production module (`go.mod`) requires
only wireguard-go, gVisor and their dependencies, and a bump of a qits library does not touch it.
The idp client, the health probes and the log export are small standard-library code here.

The contract tests are the module `contracts/`, which requires qits-integrations-golib and
qits-idp-golden-masters. A bump moves only `contracts/go.mod`.

## Settings

The deployer sets `QITS_DOMAIN`, `QITS_ENVIRONMENT`, `QITS_APPLICATION` and
`QITS_RESOURCE_IDP_URL|CLIENT_ID|CLIENT_SECRET` (`resources: idp:client`). Without the idp client
the gateway does not start. The rest have defaults:

| Variable | Default |
|---|---|
| `QITS_GATEWAY_LISTEN_PORT` | `47812` |
| `QITS_GATEWAY_ADDRESS` | `100.96.0.1/24` |
| `QITS_GATEWAY_MTU` | `1380` |
| `QITS_GATEWAY_ROUTED_CIDRS` | `10.231.0.0/20` (comma separated) |
| `QITS_GATEWAY_DNS_ALIAS` | `<env>-qits-dns` |
| `QITS_GATEWAY_DNS_PORT` | `5300` |
| `QITS_GATEWAY_PUBLIC_ADDRESS` | none: the apex A record of `QITS_DOMAIN` |
| `QITS_GATEWAY_STATE_DIR`, `QITS_GATEWAY_IMPORT_DIR` | `/state`, `/import/edge-wireguard` |
| `QITS_GATEWAY_HTTP_ADDR` | `:8080` |
| `QITS_GATEWAY_POLL_WAIT` | `25s` |
| `QITS_NETWORK_ACCESS_URL` | `https://network-access.qits.<domain>` |
| `QITS_TELEMETRY_ENDPOINT` | `https://observability.qits.<domain>/observability/api/otel`; empty turns the export off |
| `QITS_GATEWAY_HOLDS_TUNNEL` | none: holds the tunnel when `QITS_GATEWAY_IMPORT_DIR` is a mount point |
| `QITS_GATEWAY_LOG_LEVEL` | `info` (`debug` adds wireguard-go's log) |

## Building and tests

    go vet ./... && go test ./...
    cd contracts && go vet ./... && go test ./...

`internal/app` proves the data plane in one process: a second wireguard-go on its own netstack is a
peer, and reaches a TCP and a UDP test service by their 10.231 addresses and qits-dns at `100.96.0.1:53`
through the gateway, and is refused on its other ports. It also restarts the gateway with network-access down and checks
that the saved peer is set and the gateway starts the handshake.

The contract tests link libpact_ffi 0.5.12 (the ci-slot image has it in `/usr/local/lib`;
elsewhere run with `CGO_LDFLAGS=-L<dir> LD_LIBRARY_PATH=<dir>`). Rewrite `pacts/` with
`QITS_GOLDEN_UPDATE=true`.
