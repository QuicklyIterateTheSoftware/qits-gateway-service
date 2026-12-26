package app

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"qits.wohlben.eu/qits-gateway-service/internal/config"
	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/key"
	"qits.wohlben.eu/qits-gateway-service/internal/peers"
)

// The in-process proof of the data plane (qits-3259 T3.2, T3.3, T3.5): a
// second wireguard-go on its own netstack is a peer; it reaches a TCP and a
// UDP service by their 10.231 addresses through the gateway, and the fixed
// ports of 100.96.0.1 follow the forwarding rules.

const (
	peerID       = "0e6b4f39-6f0e-4a55-9a1e-0c3a1e7c2a11"
	peerTunnelIP = "100.96.0.10"
	dnsAlias     = "dev-qits-dns"
	edgeAlias    = "dev-qits-edge-private"
)

// world is the fake qits-private: the aliases, the addresses they resolve to,
// and the local listeners that stand for them.
type world struct {
	dnsUp, edgeUp atomic.Bool
	targets       map[string]string // "proto ip:port" → local address
}

func (w *world) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	switch {
	case host == dnsAlias && w.dnsUp.Load():
		return []netip.Addr{netip.MustParseAddr("10.231.1.53")}, nil
	case host == edgeAlias && w.edgeUp.Load():
		return []netip.Addr{netip.MustParseAddr("10.231.1.80")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (w *world) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	local, ok := w.targets[network+" "+addr]
	if !ok {
		// An address nothing listens on: a refused dial.
		local = w.targets[network+" closed"]
	}
	var d net.Dialer
	return d.DialContext(ctx, network, local)
}

// tcpService answers every line with "<name>:<line>".
func tcpService(t *testing.T, name string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					fmt.Fprintf(c, "%s:%s", name, line)
				}
			}()
		}
	}()
	return l.Addr().String()
}

// udpService answers every datagram with "<name>:<datagram>".
func udpService(t *testing.T, name string) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(append([]byte(name+":"), buf[:n]...), from)
		}
	}()
	return c.LocalAddr().String()
}

func closedPort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

type flows struct {
	mu   sync.Mutex
	list []flowlog.Record
}

func (f *flows) add(r flowlog.Record) {
	f.mu.Lock()
	f.list = append(f.list, r)
	f.mu.Unlock()
}

// waitFor returns the first final record matching match, waiting up to 5 s.
func (f *flows) waitFor(t *testing.T, what string, match func(flowlog.Record) bool) flowlog.Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		for _, r := range f.list {
			if !r.Interim && match(r) {
				f.mu.Unlock()
				return r
			}
		}
		f.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no flow record for %s; records: %+v", what, f.list)
	return flowlog.Record{}
}

// stubPoller answers the first poll with the peers, then waits for ctx.
type stubPoller struct {
	answer peers.Answer
	polls  atomic.Int32
}

func (p *stubPoller) Poll(ctx context.Context, after string, _ time.Duration) (peers.Answer, error) {
	p.polls.Add(1)
	if after != p.answer.Revision {
		return p.answer, nil
	}
	<-ctx.Done()
	return peers.Answer{}, ctx.Err()
}

// blockedPoller never answers: network-access is down.
type blockedPoller struct{ polls atomic.Int32 }

func (p *blockedPoller) Poll(ctx context.Context, _ string, _ time.Duration) (peers.Answer, error) {
	p.polls.Add(1)
	<-ctx.Done()
	return peers.Answer{}, ctx.Err()
}

func testLogger(t *testing.T) *slog.Logger {
	if testing.Verbose() {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testConfig(state string) config.Config {
	return config.Config{
		Domain: "example.test", Environment: "dev", Application: "qits-gateway",
		StateDir: state, ListenPort: 0,
		Address: netip.MustParsePrefix("100.96.0.1/24"), MTU: 1380,
		RoutedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.231.0.0/20")},
		DNSAlias:    dnsAlias, DNSPort: 5300,
		PollWait: 25 * time.Second,
	}
}

func startGateway(t *testing.T, cfg config.Config, w *world, poller peers.Poller, rec *flows, more ...func(*Options)) (*Gateway, int) {
	t.Helper()
	log := testLogger(t)
	o := Options{
		Config: cfg, Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: 2 * time.Second,
	}
	for _, f := range more {
		f(&o)
	}
	g, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	g.Forwarder.AliasTTL = -1 // follow the fake aliases at once
	if rec != nil {
		g.Flows.Emit = rec.add
	}
	port, err := g.Device.ListenPort()
	if err != nil {
		t.Fatal(err)
	}
	return g, port
}

// testPeer is a WireGuard peer on its own netstack, as a phone or node is.
type testPeer struct {
	dev    *device.Device
	net    *netstack.Net
	public string
}

func newTestPeer(t *testing.T, gatewayKey string, gatewayPort int) *testPeer {
	t.Helper()
	private := make([]byte, 32)
	for i := range private {
		private[i] = byte(i*7 + 3)
	}
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	public, err := key.Public(private)
	if err != nil {
		t.Fatal(err)
	}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(peerTunnelIP)}, nil, 1380)
	if err != nil {
		t.Fatal(err)
	}
	logger := device.NewLogger(device.LogLevelSilent, "")
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
	gw, _ := base64.StdEncoding.DecodeString(gatewayKey)
	conf := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nendpoint=127.0.0.1:%d\n"+
		"allowed_ip=100.96.0.1/32\nallowed_ip=10.231.0.0/20\nallowed_ip=192.168.0.0/16\n",
		hex.EncodeToString(private), hex.EncodeToString(gw), gatewayPort)
	if err := dev.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	return &testPeer{dev: dev, net: tnet, public: public}
}

func (p *testPeer) answer() peers.Answer {
	return peers.Answer{Revision: "r1", Peers: []peers.Peer{{
		PeerID: peerID, Kind: "DEVICE", Name: "laptop", PublicKey: p.public, TunnelIP: peerTunnelIP,
	}}}
}

func (p *testPeer) lastHandshake(t *testing.T) time.Time {
	raw, err := p.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var sec, nsec int64
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			fmt.Sscan(v, &sec)
		}
		if v, ok := strings.CutPrefix(line, "last_handshake_time_nsec="); ok {
			fmt.Sscan(v, &nsec)
		}
	}
	return time.Unix(sec, nsec)
}

func (p *testPeer) tcp(t *testing.T, addr, line string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := p.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(addr))
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "%s\n", line); err != nil {
		return "", err
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(got), err
}

func (p *testPeer) udp(t *testing.T, addr, msg string) (string, error) {
	t.Helper()
	c, err := p.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(addr))
	if err != nil {
		return "", err
	}
	defer c.Close()
	buf := make([]byte, 2048)
	// The first datagram may race the handshake: send again until answered.
	for range 10 {
		if _, err := c.Write([]byte(msg)); err != nil {
			return "", err
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := c.Read(buf)
		if err == nil {
			return string(buf[:n]), nil
		}
	}
	return "", errors.New("no UDP answer")
}

func newWorld(t *testing.T) *world {
	w := &world{targets: map[string]string{
		"tcp 10.231.0.5:7000":  tcpService(t, "tcp-service"),
		"udp 10.231.0.5:7001":  udpService(t, "udp-service"),
		"udp 10.231.1.53:5300": udpService(t, "qits-dns"),
		"tcp 10.231.1.53:5300": tcpService(t, "qits-dns"),
		"udp 10.231.1.80:5300": udpService(t, "edge-dns"),
		"tcp 10.231.1.80:5300": tcpService(t, "edge-dns"),
		"tcp 10.231.1.80:80":   tcpService(t, "edge-http"),
		"tcp 10.231.1.80:443":  tcpService(t, "edge-https"),
		"tcp closed":           closedPort(t),
		"udp closed":           "127.0.0.1:9",
	}}
	w.dnsUp.Store(true)
	w.edgeUp.Store(true)
	return w
}

func TestDataPlane(t *testing.T) {
	t.Run("gVisor carries TCP", func(t *testing.T) { t.Parallel(); testDataPlane(t, nil) })
	t.Run("the kernel carries TCP", func(t *testing.T) { t.Parallel(); testDataPlane(t, standInKernel) })
}

func testDataPlane(t *testing.T, kernel func(int) (tun.Device, net.Listener, error)) {
	w := newWorld(t)
	rec := &flows{}
	cfg := testConfig(t.TempDir())
	poller := &stubPoller{}
	g, port := startGateway(t, cfg, w, poller, rec, func(o *Options) { o.KernelTCP = kernel })
	defer g.Close()
	peer := newTestPeer(t, g.Key.Public, port)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })

	expect := func(what string, got string, err error, want string) {
		t.Helper()
		if err != nil || got != want {
			t.Fatalf("%s: got %q, %v; want %q", what, got, err, want)
		}
	}

	got, err := peer.tcp(t, "10.231.0.5:7000", "hello")
	expect("TCP to a 10.231 address", got, err, "tcp-service:hello")
	r := rec.waitFor(t, "the TCP flow", func(r flowlog.Record) bool { return r.DstIP == "10.231.0.5" && r.Proto == "tcp" })
	if r.PeerID != peerID || r.PeerName != "laptop" || r.PeerKind != "DEVICE" || r.PeerTunnelIP != peerTunnelIP ||
		r.Result != flowlog.OK || r.DstPort != 7000 || r.BytesIn != 6 || r.BytesOut != 18 || !strings.HasPrefix(r.PeerEndpoint, "127.0.0.1:") {
		t.Fatalf("the TCP flow record: %+v", r)
	}

	got, err = peer.udp(t, "10.231.0.5:7001", "ping")
	expect("UDP to a 10.231 address", got, err, "udp-service:ping")
	r = rec.waitFor(t, "the UDP flow (closed after the idle time)", func(r flowlog.Record) bool { return r.DstIP == "10.231.0.5" && r.Proto == "udp" })
	if r.PeerID != peerID || r.Result != flowlog.OK || r.BytesIn < 4 {
		t.Fatalf("the UDP flow record: %+v", r)
	}

	// 100.96.0.1:53 goes to qits-dns while its alias resolves.
	got, err = peer.udp(t, "100.96.0.1:53", "query")
	expect("UDP 100.96.0.1:53 with qits-dns", got, err, "qits-dns:query")
	got, err = peer.tcp(t, "100.96.0.1:53", "query")
	expect("TCP 100.96.0.1:53 with qits-dns", got, err, "qits-dns:query")
	r = rec.waitFor(t, "the DNS flow", func(r flowlog.Record) bool { return r.DstIP == "100.96.0.1" && r.Proto == "tcp" && r.DstPort == 53 })
	if r.DstAlias != dnsAlias {
		t.Fatalf("the DNS flow names alias %q, want %q", r.DstAlias, dnsAlias)
	}

	// No qits-dns (a cold boot): no answer, even while the private edge's
	// alias resolves; TCP gets a RST.
	w.dnsUp.Store(false)
	if _, err := peer.udp(t, "100.96.0.1:53", "q"); err == nil {
		t.Fatal("100.96.0.1:53 answered without qits-dns")
	}
	if _, err := peer.tcp(t, "100.96.0.1:53", "q"); !isRefused(err) {
		t.Fatalf("TCP 100.96.0.1:53 without qits-dns: %v, want a refused connection", err)
	}
	rec.waitFor(t, "the unanswered DNS flow", func(r flowlog.Record) bool {
		return r.DstPort == 53 && r.Proto == "tcp" && r.Result == flowlog.Unreachable && r.DstAlias == dnsAlias
	})

	// 80 and 443 of 100.96.0.1 are refused, even while the private edge's
	// alias resolves: nothing is forwarded to the edge (qits-3261).
	for _, addr := range []string{"100.96.0.1:80", "100.96.0.1:443"} {
		if _, err := peer.tcp(t, addr, "x"); !isRefused(err) {
			t.Fatalf("%s: %v, want a refused connection", addr, err)
		}
	}
	rec.waitFor(t, "the refused 443", func(r flowlog.Record) bool {
		return r.DstIP == "100.96.0.1" && r.DstPort == 443 && r.Result == flowlog.Refused && r.DstAlias == ""
	})

	// Other ports of 100.96.0.1, refused dials and unrouted addresses: RST.
	for _, addr := range []string{"100.96.0.1:22", "10.231.0.6:7000", "192.168.1.1:80"} {
		if _, err := peer.tcp(t, addr, "x"); !isRefused(err) {
			t.Fatalf("%s: %v, want a refused connection", addr, err)
		}
	}
	rec.waitFor(t, "the refused dial", func(r flowlog.Record) bool { return r.DstIP == "10.231.0.6" && r.Result == flowlog.Refused })
	rec.waitFor(t, "the unrouted address", func(r flowlog.Record) bool { return r.DstIP == "192.168.1.1" && r.Result == flowlog.Refused })

	// ICMP echo: 100.96.0.1 answers, a forwarded address does not.
	if err := ping(peer, "100.96.0.1"); err != nil {
		t.Fatalf("ping 100.96.0.1: %v", err)
	}
	if err := ping(peer, "10.231.0.5"); err == nil {
		t.Fatal("ping 10.231.0.5 was answered by the gateway")
	}
}

func isRefused(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "reset"))
}

func ping(p *testPeer, addr string) error {
	c, err := p.net.DialContext(context.Background(), "ping4", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	// An ICMP echo request, id 1 seq 1, with its checksum.
	msg := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'q', 'i', 't', 's'}
	var sum uint32
	for i := 0; i < len(msg); i += 2 {
		sum += uint32(msg[i])<<8 | uint32(msg[i+1])
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	msg[2], msg[3] = byte(^sum>>8), byte(^sum)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1500)
	_, err = c.Read(buf)
	return err
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRestartRestoresPeers: a restarted gateway sets its peers from the
// snapshot before network-access answers, and starts the handshake to the
// saved endpoint itself (T3.3).
func TestRestartRestoresPeers(t *testing.T) {
	w := newWorld(t)
	state := t.TempDir()
	cfg := testConfig(state)
	first := &stubPoller{}
	g, port := startGateway(t, cfg, w, first, nil)
	peer := newTestPeer(t, g.Key.Public, port)
	first.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })
	if got, err := peer.tcp(t, "10.231.0.5:7000", "before"); err != nil || got != "tcp-service:before" {
		t.Fatalf("before the restart: %q, %v", got, err)
	}
	if err := g.Peers.Sync(); err != nil {
		t.Fatal(err)
	}
	cancel()
	g.Close()
	publicKey := g.Key.Public
	before := peer.lastHandshake(t)

	// Network-access is down for the second gateway.
	second := &blockedPoller{}
	g2, port2 := startGateway(t, cfg, w, second, nil)
	defer g2.Close()
	if g2.Key.Public != publicKey {
		t.Fatalf("the key changed across the restart: %s, then %s", publicKey, g2.Key.Public)
	}
	if !g2.Peers.Ready() || g2.Peers.Count() != 1 {
		t.Fatalf("after the restart: ready %v with %d peers, want the saved peer", g2.Peers.Ready(), g2.Peers.Count())
	}
	states, err := g2.Device.Peers()
	if err != nil || len(states) != 1 || !strings.HasPrefix(states[0].Endpoint, "127.0.0.1:") {
		t.Fatalf("the device after the restart: %+v, %v; want the peer at its saved endpoint", states, err)
	}
	if port2 == port {
		t.Fatalf("the second gateway bound the same port %d; the test needs a new one", port)
	}
	// The peer sends nothing: the handshake must come from the gateway.
	waitUntil(t, "the gateway starts the handshake to the saved endpoint", func() bool {
		return peer.lastHandshake(t).After(before)
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go g2.Run(ctx2)
	if got, err := peer.tcp(t, "10.231.0.5:7000", "after"); err != nil || got != "tcp-service:after" {
		t.Fatalf("after the restart: %q, %v", got, err)
	}
	if second.polls.Load() == 0 {
		t.Fatal("the second gateway never asked network-access")
	}
	// The boot keepalive ends after the handshake.
	waitUntil(t, "the boot keepalive is off", func() bool {
		_ = g2.Peers.Sync()
		states, err := g2.Device.Peers()
		return err == nil && len(states) == 1 && states[0].Keepalive == 0
	})
}

// coldBoot is network-access naming no edge.
func coldBoot() (string, bool, error) { return "", false, nil }

// The state volume lost its key while network-access names one: the gateway
// does not start, and writes no key.
func TestALostKeyRefusesToStart(t *testing.T) {
	state := t.TempDir()
	cfg := testConfig(state)
	log := testLogger(t)
	_, err := Start(Options{
		Config: cfg, Poller: &blockedPoller{}, Log: log, PeerLog: log, FlowLog: log,
		Named: func() (string, bool, error) { return "UX1HCFP1svQLMYtnaxqivGSWmVmFLPBVltU7AwaIpWw=", true, nil },
	})
	if !errors.Is(err, key.ErrKeyLost) {
		t.Fatalf("start: %v, want key.ErrKeyLost", err)
	}
	if _, err := os.Stat(state + "/private.key"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key was written: %v", err)
	}
}

// The live gateway's state: the key it took from the private edge at the
// cutover, reported. With no edge volume it starts with that key, keeps the
// mark, and does not ask network-access about the key.
func TestTheCutoverKeyIsKeptWithoutTheEdgesVolume(t *testing.T) {
	state := t.TempDir()
	raw := make([]byte, 32)
	raw[0], raw[31] = 8, 64
	if err := key.WriteFile(state+"/private.key", []byte(base64.StdEncoding.EncodeToString(raw)+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := key.WriteFile(state+"/key.json", []byte(`{"origin":"imported","reported":true}`+"\n")); err != nil {
		t.Fatal(err)
	}
	want, _ := key.Public(raw)
	log := testLogger(t)
	g, err := Start(Options{
		Config: testConfig(state), Poller: &blockedPoller{}, Log: log, PeerLog: log, FlowLog: log,
		Named: func() (string, bool, error) { t.Fatal("network-access was asked"); return "", false, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.Key.Public != want || !g.Key.Reported {
		t.Fatalf("key %s reported %v; want %s, reported", g.Key.Public, g.Key.Reported, want)
	}
}
