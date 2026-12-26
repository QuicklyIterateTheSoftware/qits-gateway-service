// Package forward terminates peers' TCP and UDP flows in the gateway's network
// stack and dials each one on the peer's behalf from the gateway's address on
// qits-private.
//
// The rules (qits-3259, reconcile.md):
//
//   - 100.96.0.1:53, UDP and TCP, goes to <env>-qits-dns:5300 while that alias
//     resolves; else a TCP peer gets a RST and a UDP query no answer;
//   - any other port of 100.96.0.1 is refused, 80 and 443 too: a name answers
//     its service's own address, not the gateway's (qits-3261);
//   - an address in a routed CIDR (10.231.0.0/20) is dialled as addressed;
//   - every other address is refused: the gateway is not a way out of the
//     platform.
//
// A TCP SYN is accepted only after the gateway's own dial succeeded; a failed
// dial answers RST. A UDP session closes after UDPIdle without a datagram, a
// DNS session (port 53) DNSLinger after its queries were answered, or DNSIdle
// after its last datagram while one was not. Limits bound the open flows.
package forward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/kerneltcp"
)

// Rules say where a flow goes.
type Rules struct {
	// Self is the gateway's tunnel address, 100.96.0.1.
	Self netip.Addr
	// Routed are the networks dialled as addressed.
	Routed []netip.Prefix
	// DNSAlias is qits-dns' alias.
	DNSAlias string
	// DNSPort is qits-dns' tunnel-view port.
	DNSPort int
}

// Target is where a flow is dialled.
type Target struct {
	// Addr is the address dialled, ip:port.
	Addr netip.AddrPort
	// Alias is the wire alias a fixed address resolved through, or "".
	Alias string
}

// errRefused: no rule takes the destination.
var errRefused = errors.New("no rule forwards this destination")

// errUnresolved: the alias a rule needs does not resolve.
var errUnresolved = errors.New("the alias does not resolve")

// Forwarder holds the rules and dials the flows.
type Forwarder struct {
	Rules Rules
	// Lookup resolves an alias to IPv4 addresses; nil is the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial dials a target; nil is a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Flows is the flow log.
	Flows *flowlog.Log
	// DialTimeout bounds the gateway's own dial; zero is 5 s.
	DialTimeout time.Duration
	// UDPIdle closes a quiet UDP session; zero is 60 s.
	UDPIdle time.Duration
	// DNSIdle closes a quiet UDP session to port 53 while a query of it waits
	// for its answer; zero is 10 s.
	DNSIdle time.Duration
	// DNSLinger closes a UDP session to port 53 once every query of it was
	// answered; zero is 500 ms. A DNS client uses a new port for most queries,
	// so these sessions are many.
	DNSLinger time.Duration
	// Stack is the stack the flows come from. A DNS session leaves it before
	// it closes, so that a query arriving then opens a new session; nil skips
	// that step.
	Stack *stack.Stack
	// Kernel carries the accepted TCP connections (qits-5389); nil: gVisor
	// carries them itself.
	Kernel *kerneltcp.Device
	// Limits bound the open flows.
	Limits Limits
	// Pressure is true when the heap is near the memory limit: new flows are
	// refused and idle flows are closed. nil is never.
	Pressure func() bool
	// Log is for failures of the forwarder itself.
	Log *slog.Logger
	// AliasTTL is how long a lookup of an alias is reused; zero is 5 s. It is
	// short, so a new or moved qits-dns is followed within seconds.
	AliasTTL time.Duration

	cache sync.Map // alias → cached
	table table
}

// Keepalive and user timeout of a peer's TCP connection. gVisor's defaults
// keep a flow to a vanished peer for over 2 hours; these end it in about
// 2 minutes and free its buffers.
const (
	keepaliveIdle     = 60 * time.Second
	keepaliveInterval = 15 * time.Second
	keepaliveCount    = 4
	userTimeout       = 2 * time.Minute
)

// upstreamBuffer bounds what the kernel holds of a service's answer that the
// peer does not read; by itself it grows to 6 MiB. The services are less than
// a millisecond away, so this still carries over 1 Gbit/s.
const upstreamBuffer = 128 << 10

type cached struct {
	addr netip.Addr
	ok   bool
	at   time.Time
}

// Static decides what can be decided without a lookup: whether a rule takes
// the destination at all. It is the check a UDP datagram gets before the
// gateway opens a session for it.
func (r Rules) Static(proto string, dst netip.AddrPort) error {
	if dst.Addr() == r.Self {
		if dst.Port() == 53 {
			return nil
		}
		return errRefused
	}
	for _, p := range r.Routed {
		if p.Contains(dst.Addr()) {
			return nil
		}
	}
	return errRefused
}

// Resolve applies the rules to one destination.
func (f *Forwarder) Resolve(ctx context.Context, proto string, dst netip.AddrPort) (Target, error) {
	r := f.Rules
	if err := r.Static(proto, dst); err != nil {
		return Target{}, err
	}
	if dst.Addr() != r.Self {
		return Target{Addr: dst}, nil
	}
	// Port 53: Static refuses every other port of Self.
	if a, ok := f.resolve(ctx, r.DNSAlias); ok {
		return Target{Addr: netip.AddrPortFrom(a, uint16(r.DNSPort)), Alias: r.DNSAlias}, nil
	}
	return Target{Alias: r.DNSAlias}, errUnresolved
}

func (f *Forwarder) resolve(ctx context.Context, alias string) (netip.Addr, bool) {
	if alias == "" {
		return netip.Addr{}, false
	}
	if v, ok := f.cache.Load(alias); ok {
		c := v.(cached)
		ttl := f.AliasTTL
		if ttl == 0 {
			ttl = 5 * time.Second
		}
		if time.Since(c.at) < ttl {
			return c.addr, c.ok
		}
	}
	lookup := f.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, alias)
	c := cached{at: time.Now()}
	if err == nil {
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() {
				c.addr, c.ok = a, true
				break
			}
		}
	}
	f.cache.Store(alias, c)
	return c.addr, c.ok
}

func (f *Forwarder) dial(ctx context.Context, network string, t Target) (net.Conn, error) {
	timeout := f.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if f.Dial != nil {
		return f.Dial(ctx, network, t.Addr.String())
	}
	var d net.Dialer
	return d.DialContext(ctx, network, t.Addr.String())
}

// classify maps a failure to a flow result.
func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, errRefused), errors.Is(err, syscall.ECONNREFUSED):
		return flowlog.Refused
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return flowlog.Timeout
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return flowlog.Reset
	default:
		return flowlog.Unreachable
	}
}

func addrPort(a interface{ As4() [4]byte }, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(a.As4()), port)
}

// TCP handles one SYN.
func (f *Forwarder) TCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	src := addrPort(id.RemoteAddress, id.RemotePort)
	dst := addrPort(id.LocalAddress, id.LocalPort)
	flow := f.Flows.Start("tcp", src, dst)
	refuse := func() {
		if f.Kernel != nil {
			f.Kernel.Discard(src, dst)
		}
		req.Complete(true)
	}
	sl := f.admit("tcp")
	if sl == nil {
		refuse()
		flow.End(flowlog.Shed)
		return
	}
	defer f.release(sl)
	ctx := context.Background()
	target, err := f.Resolve(ctx, "tcp", dst)
	if target.Alias != "" {
		flow.Alias(target.Alias)
	}
	if err != nil {
		refuse()
		flow.End(resultOf(err))
		return
	}
	upstream, err := f.dial(ctx, "tcp", target)
	if err != nil {
		refuse()
		flow.End(classify(err))
		return
	}
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(upstreamBuffer)
	}
	peer, ok := f.acceptPeer(req, src, dst)
	if !ok {
		upstream.Close()
		flow.End(flowlog.Reset)
		return
	}
	sl.attach(func() {
		// A reset frees the buffers at once; a close would keep sending them.
		peer.Abort()
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		upstream.Close()
	}, func() (int64, bool) {
		// A write to the peer that blocks means its send buffer is full.
		stalled := sl.stalled()
		return peer.held(stalled), stalled
	})
	in := func(n int64) { flow.In(n); sl.touch() }
	out := func(n int64) { flow.Out(n); sl.touch() }
	flow.End(sl.result(relayTCP(&blockWatch{Conn: peer, s: sl}, upstream, in, out)))
}

// peerConn is an accepted connection of a peer.
type peerConn interface {
	net.Conn
	// Abort resets it.
	Abort()
	// held is the bytes the network stack holds for it; stalled: its send
	// buffer is full.
	held(stalled bool) int64
}

// acceptPeer completes the peer's handshake, in the kernel or in gVisor.
func (f *Forwarder) acceptPeer(req *tcp.ForwarderRequest, src, dst netip.AddrPort) (peerConn, bool) {
	if f.Kernel != nil {
		taken := false
		c, err := f.Kernel.Open(src, dst, func() { taken = true; req.Complete(false) })
		if err != nil {
			if !taken {
				req.Complete(true)
			}
			return nil, false
		}
		c.Watch(keepaliveIdle, keepaliveInterval, keepaliveCount, userTimeout)
		return kernelPeer{c}, true
	}
	var wq waiter.Queue
	ep, tcpErr := req.CreateEndpoint(&wq)
	if tcpErr != nil {
		req.Complete(true)
		return nil, false
	}
	req.Complete(false)
	ep.SocketOptions().SetKeepAlive(true)
	idle, interval, uto := tcpip.KeepaliveIdleOption(keepaliveIdle), tcpip.KeepaliveIntervalOption(keepaliveInterval), tcpip.TCPUserTimeoutOption(userTimeout)
	_ = ep.SetSockOpt(&idle)
	_ = ep.SetSockOpt(&interval)
	_ = ep.SetSockOpt(&uto)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, keepaliveCount)
	return &stackPeer{TCPConn: gonet.NewTCPConn(&wq, ep), ep: ep}, true
}

type kernelPeer struct{ *kerneltcp.Conn }

func (p kernelPeer) held(bool) int64 { return p.Queued() }

type stackPeer struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

func (p *stackPeer) Abort() { p.ep.Abort() }

// held: gVisor tells what waits to be read, not what waits to be sent.
func (p *stackPeer) held(stalled bool) int64 {
	n, _ := p.ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
	bytes := int64(max(n, 0))
	if stalled {
		bytes += p.ep.SocketOptions().GetSendBufferSize()
	}
	return bytes
}

func resultOf(err error) string {
	if errors.Is(err, errUnresolved) {
		return flowlog.Unreachable
	}
	return classify(err)
}

type halfCloser interface{ CloseWrite() error }

// relayTCP copies both ways until both are done. A clean end of one side
// (EOF) is passed on as a half-close. Any error closes both sides: else a
// silent service would hold the other side, and its buffers, for ever.
func relayTCP(peer, upstream net.Conn, in, out func(int64)) string {
	var reset atomic.Bool
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn, count func(int64)) {
		defer wg.Done()
		_, err := io.Copy(countingWriter{dst, count}, src)
		if err != nil {
			if classify(err) == flowlog.Reset {
				reset.Store(true)
				// A reset on one side resets the other.
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
			}
			dst.Close()
			src.Close()
			return
		}
		if hc, ok := dst.(halfCloser); ok {
			_ = hc.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go pipe(upstream, peer, in)
	go pipe(peer, upstream, out)
	wg.Wait()
	peer.Close()
	upstream.Close()
	if reset.Load() {
		return flowlog.Reset
	}
	return flowlog.OK
}

type countingWriter struct {
	w     io.Writer
	count func(int64)
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.count(int64(n))
	return n, err
}

// UDP handles the first datagram of a session.
func (f *Forwarder) UDP(req *udp.ForwarderRequest) {
	id := req.ID()
	src := addrPort(id.RemoteAddress, id.RemotePort)
	dst := addrPort(id.LocalAddress, id.LocalPort)
	if err := f.Rules.Static("udp", dst); err != nil {
		f.Flows.Start("udp", src, dst).End(flowlog.Refused)
		return
	}
	sl := f.admit("udp")
	if sl == nil {
		f.Flows.Start("udp", src, dst).End(flowlog.Shed)
		return
	}
	var wq waiter.Queue
	ep, tcpErr := req.CreateEndpoint(&wq)
	if tcpErr != nil {
		f.release(sl)
		if f.Log != nil {
			f.Log.Warn("a UDP session could not be opened", "src", src, "dst", dst, "error", tcpErr.String())
		}
		return
	}
	flow := f.Flows.Start("udp", src, dst)
	peer := gonet.NewUDPConn(&wq, ep)
	var dns *dnsSession
	if dst.Port() == 53 {
		dns = f.dnsSession(req, &wq, ep, peer, sl)
	}
	go f.relayUDP(peer, ep, dst, flow, sl, dns)
}

// relayUDP dials the session's destination and relays until the session ends.
// dns is set for a session to port 53.
func (f *Forwarder) relayUDP(peer *gonet.UDPConn, ep tcpip.Endpoint, dst netip.AddrPort, flow *flowlog.Flow, sl *slot, dns *dnsSession) {
	defer f.release(sl)
	defer peer.Close()
	ctx := context.Background()
	target, err := f.Resolve(ctx, "udp", dst)
	if target.Alias != "" {
		flow.Alias(target.Alias)
	}
	if err != nil {
		flow.End(resultOf(err))
		return
	}
	upstream, err := f.dial(ctx, "udp", target)
	if err != nil {
		flow.End(classify(err))
		return
	}
	defer upstream.Close()
	if dns != nil {
		dns.relay(upstream, flow.In, flow.Out)
		flow.End(sl.result(flowlog.OK))
		return
	}
	idle := f.UDPIdle
	if idle <= 0 {
		idle = 60 * time.Second
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	stop := func() { once.Do(func() { peer.Close(); upstream.Close() }) }
	sl.attach(stop, func() (int64, bool) {
		n, _ := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
		return int64(max(n, 0)), false
	})
	var wg sync.WaitGroup
	pipe := func(from, to net.Conn, count func(int64)) {
		defer wg.Done()
		defer stop()
		buf := make([]byte, 65535)
		for {
			_ = from.SetReadDeadline(time.Now().Add(idle))
			n, err := from.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < idle {
					continue
				}
				return
			}
			last.Store(time.Now().UnixNano())
			sl.touch()
			count(int64(n))
			if _, err := to.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pipe(peer, upstream, flow.In)
	go pipe(upstream, peer, flow.Out)
	wg.Wait()
	flow.End(sl.result(flowlog.OK))
}

// String is a target as host:port, for logs.
func (t Target) String() string {
	if t.Alias != "" {
		return t.Alias + "(" + t.Addr.String() + ")"
	}
	return t.Addr.Addr().String() + ":" + strconv.Itoa(int(t.Addr.Port()))
}
