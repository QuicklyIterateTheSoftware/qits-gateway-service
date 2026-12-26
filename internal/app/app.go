// Package app puts the gateway together: the key, the network stack, the
// WireGuard device on it, the forwarder, the peers and the flow log. main.go
// and the in-process tests start the same Gateway.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"qits.wohlben.eu/qits-gateway-service/internal/config"
	"qits.wohlben.eu/qits-gateway-service/internal/device"
	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/forward"
	"qits.wohlben.eu/qits-gateway-service/internal/health"
	"qits.wohlben.eu/qits-gateway-service/internal/key"
	"qits.wohlben.eu/qits-gateway-service/internal/memlimit"
	"qits.wohlben.eu/qits-gateway-service/internal/netstack"
	"qits.wohlben.eu/qits-gateway-service/internal/peers"
)

// Options are what a Gateway is started with.
type Options struct {
	Config config.Config
	// Bind is WireGuard's UDP socket; nil binds Config.ListenPort.
	Bind conn.Bind
	// Poller is the peer long-poll.
	Poller peers.Poller
	// Named says which key network-access renders configs with; it is asked
	// only when the state volume holds no key (key.Load).
	Named key.Named
	// Lookup and Dial replace the forwarder's resolver and dialer (tests).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	// Log is the gateway's own logger, PeerLog the peer events', FlowLog the flows'.
	Log, PeerLog, FlowLog *slog.Logger
	// UDPIdle replaces the 60 s UDP idle close (tests).
	UDPIdle time.Duration
	// Limits bound the open flows; zero values are the defaults.
	Limits forward.Limits
	// Pressure replaces the memory check that sheds flows (tests); nil is
	// memlimit.Pressure(PressureShare).
	Pressure func() bool
}

// PressureShare: above this share of the soft memory limit in live heap, the
// gateway refuses new flows and closes idle ones.
const PressureShare = 0.75

// LoadInterval is how often the load is logged.
const LoadInterval = time.Minute

// Gateway is the running data plane.
type Gateway struct {
	Key       *key.Key
	TUN       *netstack.TUN
	Device    *device.Device
	Forwarder *forward.Forwarder
	Peers     *peers.Manager
	Flows     *flowlog.Log
	Probes    *health.Probes

	log    *slog.Logger
	closed chan struct{}
}

// Start loads the key, brings the device up and restores the saved peers. It
// does not ask network-access: Run does.
func Start(o Options) (*Gateway, error) {
	c := o.Config
	k, err := key.Load(c.StateDir, o.Named)
	if err != nil {
		return nil, err
	}
	if k.Changed == "generated" {
		o.Log.Warn("generated a new WireGuard key: the state volume held none and network-access names no edge (a cold boot)", "publicKey", k.Public)
	} else {
		o.Log.Info("the WireGuard key from the state volume", "publicKey", k.Public, "origin", k.Origin, "reported", k.Reported)
	}
	t, err := netstack.New(c.TunnelAddress(), c.MTU)
	if err != nil {
		return nil, err
	}
	g := &Gateway{Key: k, TUN: t, log: o.Log, closed: make(chan struct{})}
	pm := &peers.Manager{Poller: o.Poller, StateDir: c.StateDir, Log: o.PeerLog, Wait: c.PollWait}
	g.Peers = pm
	g.Flows = &flowlog.Log{Peers: pm.Lookup, Emit: emitter(o.FlowLog)}
	pressure := o.Pressure
	if pressure == nil {
		pressure = func() bool { return memlimit.Pressure(PressureShare) }
	}
	g.Forwarder = &forward.Forwarder{
		Rules: forward.Rules{
			Self: c.TunnelAddress(), Routed: c.RoutedCIDRs,
			DNSAlias: c.DNSAlias, DNSPort: c.DNSPort,
		},
		Lookup: o.Lookup, Dial: o.Dial, Flows: g.Flows, Log: o.Log, UDPIdle: o.UDPIdle,
		Limits: o.Limits, Pressure: pressure, Stack: t.Stack,
	}
	t.Forward(g.Forwarder.TCP, g.Forwarder.UDP)
	d, err := device.Up(t, o.Bind, k.Private, c.ListenPort, o.Log.With("component", "wireguard"))
	if err != nil {
		t.Close()
		return nil, err
	}
	g.Device = d
	pm.Device = d
	if err := pm.Boot(); err != nil {
		d.Close()
		return nil, err
	}
	go func() {
		<-d.Wait()
		close(g.closed)
	}()
	g.Probes = &health.Probes{
		Live: []health.Check{{Name: "device", Fn: g.up}},
		Ready: []health.Check{
			{Name: "device", Fn: g.up},
			{Name: "peers", Fn: func() error {
				if !pm.Ready() {
					return errors.New("no peer set applied yet")
				}
				return nil
			}},
		},
	}
	port, _ := d.ListenPort()
	o.Log.Info("the gateway is up", "publicKey", k.Public, "listenPort", port,
		"tunnel", c.Address.String(), "peers", pm.Count())
	return g, nil
}

func (g *Gateway) up() error {
	select {
	case <-g.closed:
		return errors.New("the WireGuard device stopped")
	default:
		return nil
	}
}

// Run long-polls the peers, saves endpoints every 10 s, ticks the flow log,
// sheds flows under memory pressure and logs the load every minute, until
// ctx ends.
func (g *Gateway) Run(ctx context.Context) {
	go g.Peers.RunSync(ctx, 10*time.Second)
	go g.Flows.Run(ctx.Done())
	go g.Forwarder.Run(ctx.Done())
	go g.runLoad(ctx)
	g.Peers.RunPoll(ctx)
}

func (g *Gateway) runLoad(ctx context.Context) {
	t := time.NewTicker(LoadInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.LogLoad()
		}
	}
}

// LogLoad writes one "load" record: open flows, bytes the stack buffers for
// them, the heap and the memory limit (qits-3554), and the stack's TCP sender
// counters, cumulative since the start (qits-5360).
func (g *Gateway) LogLoad() {
	st := g.Forwarder.Stats()
	tcp := g.TUN.Stack.Stats().TCP
	h := memlimit.Read()
	g.log.Info("load",
		"tcpFlows", st.TCP, "udpFlows", st.UDP, "bufferedBytes", st.Buffered, "stalledFlows", st.Stalled,
		"heapLiveBytes", h.Live, "heapInUseBytes", h.InUse, "runtimeBytes", h.Total,
		"goroutines", h.Goroutines, "memoryLimitBytes", memlimit.Limit(),
		"shedTotal", st.Shed, "refusedTotal", st.Refused,
		"tcpSegmentsSent", tcp.SegmentsSent.Value(), "tcpRetransmits", tcp.Retransmits.Value(),
		"tcpFastRetransmit", tcp.FastRetransmit.Value(), "tcpSackRecovery", tcp.SACKRecovery.Value(),
		"tcpTimeouts", tcp.Timeouts.Value(), "tcpSpuriousRecovery", tcp.SpuriousRecovery.Value())
}

// Close stops the device and the stack.
func (g *Gateway) Close() {
	g.Device.Close()
	g.TUN.Close()
}

func emitter(log *slog.Logger) func(flowlog.Record) {
	return func(r flowlog.Record) {
		attrs := []slog.Attr{
			slog.String("start", r.Start.UTC().Format(time.RFC3339Nano)),
			slog.String("end", r.End.UTC().Format(time.RFC3339Nano)),
			slog.String("peerId", r.PeerID), slog.String("peerName", r.PeerName), slog.String("peerKind", r.PeerKind),
			slog.String("peerTunnelIp", r.PeerTunnelIP), slog.String("peerEndpoint", r.PeerEndpoint),
			slog.String("proto", r.Proto), slog.String("dstIp", r.DstIP), slog.Int("dstPort", int(r.DstPort)),
		}
		if r.DstAlias != "" {
			attrs = append(attrs, slog.String("dstAlias", r.DstAlias))
		}
		attrs = append(attrs,
			slog.Int64("bytesIn", r.BytesIn), slog.Int64("bytesOut", r.BytesOut),
			slog.String("result", r.Result), slog.Int64("durationMs", r.DurationMs))
		if r.Interim {
			attrs = append(attrs, slog.Bool("interim", true))
		}
		log.LogAttrs(context.Background(), slog.LevelInfo, "flow", attrs...)
	}
}
