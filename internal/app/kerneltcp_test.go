package app

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/forward"
	"qits.wohlben.eu/qits-gateway-service/internal/kerneltcp"
)

// standInKernel is a second network stack in the kernel's place, so these
// tests need no NET_ADMIN.
func standInKernel(mtu int) (tun.Device, net.Listener, error) {
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{kerneltcp.Local}, nil, mtu)
	if err != nil {
		return nil, nil, err
	}
	ln, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(kerneltcp.Local, 4000))
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	return dev, ln, nil
}

func kernelGateway(t *testing.T, w *world, rec *flows, limits forward.Limits) (*Gateway, *testPeer) {
	t.Helper()
	log := testLogger(t)
	poller := &stubPoller{}
	g, err := Start(Options{
		Config: testConfig(t.TempDir()), Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: 2 * time.Second, Limits: limits,
		Pressure: func() bool { return false }, KernelTCP: standInKernel,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if g.kernel == nil {
		t.Fatal("the kernel does not carry TCP")
	}
	g.Flows.Emit = rec.add
	port, _ := g.Device.ListenPort()
	peer := newTestPeer(t, g.Key.Public, port)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })
	return g, peer
}

// A download arrives whole, its flow record is right, and the end of one side
// reaches the other.
func TestKernelCarriesADownload(t *testing.T) {
	const size = 5 << 20
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // until the peer's half-close
		buf := make([]byte, size)
		for i := range buf {
			buf[i] = byte(i * 31 >> 3)
		}
		_, _ = c.Write(buf)
	}()
	w := newWorld(t)
	w.targets["tcp 10.231.0.7:9000"] = l.Addr().String()
	rec := &flows{}
	_, peer := kernelGateway(t, w, rec, forward.Limits{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := peer.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.7:9000"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte("get")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || len(got) != size {
		t.Fatalf("read %d bytes, %v; want %d", len(got), err, size)
	}
	for i := range got {
		if got[i] != byte(i*31>>3) {
			t.Fatalf("byte %d is wrong", i)
		}
	}
	r := rec.waitFor(t, "the download", func(r flowlog.Record) bool { return r.DstPort == 9000 })
	if r.Result != flowlog.OK || r.BytesIn != 3 || r.BytesOut != size || r.PeerID != peerID {
		t.Fatalf("the flow record: %+v", r)
	}
}

// At the limit the gateway resets the longest idle flow, in the kernel too.
func TestKernelFlowIsShed(t *testing.T) {
	w := newWorld(t)
	rec := &flows{}
	g, peer := kernelGateway(t, w, rec, forward.Limits{MaxTCP: 1, ShedIdle: 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	idle, err := peer.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.5:7000"))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	time.Sleep(300 * time.Millisecond)
	if got, err := peer.tcp(t, "10.231.0.5:7000", "next"); err != nil || got != "tcp-service:next" {
		t.Fatalf("the next flow: %q, %v", got, err)
	}
	_ = idle.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatal("the idle flow is still open")
	}
	rec.waitFor(t, "the shed flow", func(r flowlog.Record) bool { return r.Result == flowlog.Shed })
	g.LogLoad()
}
