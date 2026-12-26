# qits-gateway-service

The platform's WireGuard gateway (qits-3259). Peers (nodes, the companion, phones, laptops) dial
it, and it forwards their flows into `qits-private` from its own address there. Application:
`qits-gateway`.

WireGuard (wireguard-go) and a network stack (gVisor) run in this one process; the Linux kernel
carries the peers' TCP connections (see "TCP through the kernel"). It runs as 1001, without sysctls.

## What it does

- **Forwards flows.** It accepts a peer's TCP SYN only after its own dial to the destination
  succeeded, and answers RST otherwise. A UDP session closes after 60 s without a datagram. A DNS
  session (port 53) closes 0.5 s after every query on it was answered, or 10 s after its last
  datagram while a query still waits (qits-5358). A peer's TCP connection ends about 2 minutes after the peer stops
  answering (keepalive and user timeout). ICMP echo is answered for `100.96.0.1` only.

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
  `routedCidrs`. A key it never reported is reported only when network-access names no edge or
  the same key; otherwise configs would name a key no peer knows. It never deletes its own row.
- **Logs flows.** One record per flow on logger `qits.gateway.flow`, and one every 5 minutes for a
  long flow (`"interim": true`):
  `{start, end, peerId, peerName, peerKind, peerTunnelIp, peerEndpoint, proto, dstIp, dstPort,
  dstAlias?, bytesIn, bytesOut, result, durationMs}`. `bytesIn` is what the peer sent, `bytesOut`
  what it received. `result` is `ok`, `refused`, `timeout`, `reset`, `unreachable` or `shed` (see
  "Memory"). Handshakes,
  endpoint changes and peer changes are on `qits.gateway.peer`. Logs go to stdout as JSON lines and,
  as OTLP/HTTP protobuf (the only form qits-observability takes), to qits-observability with the
  gateway's bearer, under `OTEL_SERVICE_NAME` and the deployer's `OTEL_RESOURCE_ATTRIBUTES`.
- **Health.** `/gateway/q/health/live`, `/ready` and `/gateway/q/health` on port 8080. Ready means:
  the device runs (so UDP is bound) and a peer set is applied. The saved snapshot counts, and on a
  cold boot no snapshot is the empty set, so the gateway is ready without network-access. The
  probes are not in an OpenAPI document: the gateway serves no API.

## TCP through the kernel

The route to a peer may lose packets. gVisor has only reno and cubic, which slow down at each loss:
at 2 % loss one download ran at 0.8 MB/s. The kernel has BBR and reached 21 MB/s in the same
simulation (qits-5389). So `internal/kerneltcp` hands each accepted connection to the kernel:

1. A peer's SYN goes to gVisor, and the gateway dials the service. When that fails, gVisor answers RST.
2. Else the SYN goes to the kernel, through the TUN device `qits-tcp0`, and so do all later packets of
   that connection. UDP, DNS over UDP and ICMP stay in gVisor.
3. The kernel sees a stand-in address from `198.18.0.0/15` for each connection, and the gateway
   rewrites the addresses both ways. The container needs no route, firewall rule or sysctl for this.

The TUN device needs `NET_ADMIN` (`cap_add` in `.config/qits/deployments.yml`). The binary raises it
by its file capability at start and gives it up before it takes a packet. When it is missing, the
gateway warns "the kernel does not carry the peers' TCP connections" and gVisor carries them.

The `load` record says which stack carries TCP (`tcpStack`: `kernel` or `gvisor`). BBR sends more
packets again than cubic does; a high `tcpRetransmits` is no fault by itself.

## Memory

The gateway holds every peer flow in its own memory (qits-3554). These rules keep it inside the
container's limit (`memory:` in `.config/qits/deployments.yml`):

- **Soft limit.** At start it reads the cgroup limit (`/sys/fs/cgroup/memory.max`) and sets the Go
  runtime's soft limit a fifth below it, at least 32 MiB below. A `GOMEMLIMIT` that is lower stays.
- **Buffers per flow.** A TCP flow's send buffer is 512 KiB, its receive buffer 256 KiB. The kernel
  counts its own overhead too and holds about 1.25 MiB for a flow whose peer does not read,
  the buffer towards the service (128 KiB) included. In gVisor neither grows past 512 KiB (its
  defaults: 1 MiB, growing to 4 MiB). A peer that reads slower
  than a service sends fills the send buffer, so this bounds what one flow holds. A UDP session
  holds two 64 KiB read buffers; a DNS session holds none while it waits, only one of a shared pool
  while it relays an answer.
- **Flow limits.** At most 1024 TCP flows and 512 UDP sessions. At the limit the flow idle longest
  (no byte for 15 s) is reset to make room; with no idle flow the new one is refused. For a new UDP
  session, a DNS session whose queries were all answered is closed first. That is the normal end of
  a lookup: its record says `ok`, and it does not count as shed. So only lookups that still wait
  fill the limit: by itself it allows 34000 lookups per second at 15 ms an answer, but 51 per second
  when no answer comes.
- **Memory pressure.** When the live heap and the kernel's socket memory pass 75 % of the soft limit, new flows are refused and
  every second a tenth of the idle flows are reset, longest idle first.
- A shed or refused flow has `result: shed` in the flow log. A WARN with the counts is logged at
  most every 10 s.
- **Load log.** Every minute an INFO record `load` on `qits.gateway`: `tcpFlows`, `udpFlows`,
  `bufferedBytes` (what waits to be read or acknowledged; in gVisor the whole send buffer of each
  stalled flow counts instead),
  `stalledFlows`, `heapLiveBytes`, `heapInUseBytes`, `runtimeBytes`, `goroutines`,
  `socketBytes` (the kernel's), `memoryLimitBytes`, `shedTotal`, `refusedTotal`, `tcpStack`,
  `tcpSegmentsSent`, `tcpRetransmits`,
  `tcpFastRetransmit`, `tcpSackRecovery`, `tcpTimeouts`, `tcpSpuriousRecovery`. The `tcp*` counters
  are cumulative since the start; `tcpRetransmits` ÷ `tcpSegmentsSent` between two records is the
  retransmit share of what the gateway sent to peers (qits-5360).

## Restarts and the host's conntrack table

The tunnel port is published in host mode, so docker DNATs UDP 47812 to the task's address on
`docker_gwbridge`. A new task gets a new address. Docker (29.7.2) clears the UDP conntrack entries
whose original destination port is 47812 when it sets up the new task's port mapping. It does not
clear an entry the old task opened itself (original source port 47812: the gateway's handshake to a
saved endpoint at boot). The peer's packets keep matching that entry's reply side, go to the old
address and are lost, and they keep the entry alive. The new task's own packets leave from another
host port, which a peer behind NAT drops. The peer stays cut off.

The gateway cannot change the host's conntrack table. Two minutes after a start it logs a WARN
naming the saved peers that made no handshake yet (offline, or held this way). The cleanup belongs
on the node, on every start of the task (qits-3554).

## The key

`/state/private.key` (base64 of 32 bytes) with its record in `/state/key.json`, in the private
volume `qits-gateway-state`. Every peer config names its public key, so it is the tunnel's identity.

- **A key in the state volume is used as it is.** The live key is the private edge's, which the
  gateway copied there at the cutover (qits-3259). The edge's volume is no longer mounted or read
  (qits-3261).
- **No key there**: the gateway asks network-access (`GET /network-access/api/private-edge`) which
  key it renders configs with.
  - None (404, a cold boot): it generates a key and logs a WARN.
  - One: the state volume lost the key, and a new key would cut off every peer. The gateway refuses
    to start and names the key. Restore `private.key` from the node's volume. To start with a new
    key on purpose, delete the row first (`qits network-access delete-edge`); every peer then needs
    a new config.
  - No answer: it asks again every 5 s for 2 minutes, then refuses to start. Nothing is generated.

At start it logs the key: `the WireGuard key from the state volume` with `publicKey`, `origin` and
`reported`, then `the gateway is up` with `publicKey`.

`peers.json` holds the peers: each peer's id, key, kind, name, tunnel address and last endpoint,
and the revision.

**The only holder.** Since the private edge is retired (qits-3261) the gateway always holds the
tunnel. There is no standby mode. The settings that chose it (`QITS_GATEWAY_HOLDS_TUNNEL`,
`QITS_GATEWAY_IMPORT_DIR`) are refused at start. One task runs, `stop-first`, because two tasks with
one key would fight over every peer's endpoint.

47812/udp is the gateway's own. It took the port over from qits-edge-private at the cutover; the
deployer keeps a port taken from a retired application with the taker (qits-deployments 5e9499ad).

## Why it imports no qits module

Every release resets every flow through the tunnel. So the production module (`go.mod`) requires
only wireguard-go, gVisor and their dependencies, and a bump of a qits library does not touch it.
The idp client, the health probes and the log export are small standard-library code here.

The contract tests are the module `contracts/`, which requires qits-integrations-golib and
qits-idp-golden-masters. A bump moves only `contracts/go.mod`.

Such a release ships the image that already runs: the platform builds images with a fixed
timestamp, so the same binary and base give the same layers, and qits-deployments keeps the running
task when the image's layers and runtime config and the rest of the service are unchanged
(qits-4730). The manifest digest is not compared: BuildKit's inline cache in the image config
differs per build. The deployment is
recorded with `[image unchanged since <version>; task kept]` and the tunnel stays up.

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
| `QITS_GATEWAY_STATE_DIR` | `/state` |
| `QITS_GATEWAY_HTTP_ADDR` | `:8080` |
| `QITS_GATEWAY_POLL_WAIT` | `25s` |
| `QITS_NETWORK_ACCESS_URL` | `https://network-access.qits.<domain>` |
| `QITS_TELEMETRY_ENDPOINT` | `https://observability.qits.<domain>/observability/api/otel`; empty turns the export off |
| `QITS_GATEWAY_LOG_LEVEL` | `info` (`debug` adds wireguard-go's log) |

## Building and tests

    go vet ./... && go test ./...
    cd contracts && go vet ./... && go test ./...

`internal/app` proves the data plane in one process: a second wireguard-go on its own netstack is a
peer, and reaches a TCP and a UDP test service by their 10.231 addresses and qits-dns at `100.96.0.1:53`
through the gateway, and is refused on its other ports. It also restarts the gateway with network-access down and checks
that the saved peer is set and the gateway starts the handshake. `load_test.go` opens more flows
than the limit to a service that sends without pause, to a peer that reads nothing: it checks the
limit, the buffers per flow and the heap, and that all of it is freed when the flows close.
`dns_test.go` makes 2000 lookups at 200 per second, each from a new port, and checks slow answers,
the limit without answers, and queries that arrive while their port's session closes.

The contract tests link libpact_ffi 0.5.12 (the ci-slot image has it in `/usr/local/lib`;
elsewhere run with `CGO_LDFLAGS=-L<dir> LD_LIBRARY_PATH=<dir>`). Rewrite `pacts/` with
`QITS_GOLDEN_UPDATE=true`.
