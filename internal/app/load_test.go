package app

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/forward"
	"qits.wohlben.eu/qits-gateway-service/internal/netstack"
)

// The memory proof of qits-3554, in one process: many flows to a service
// that sends without pause, to a peer that does not read. The gateway holds
// no more flows than its limit, each flow holds no more than its buffers, and
// all of it is freed when the flows close.

// bulkService sends to every connection until it closes.
func bulkService(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		buf := make([]byte, 32<<10)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func heapInUse() int64 {
	for range 3 {
		runtime.GC()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapInuse)
}

func TestFlowsStayBoundedAndAreReleased(t *testing.T) {
	const limit, tries = 48, 64
	w := newWorld(t)
	w.targets["tcp 10.231.0.7:9000"] = bulkService(t)
	cfg := testConfig(t.TempDir())
	poller := &stubPoller{}
	rec := &flows{}
	log := testLogger(t)
	g, err := Start(Options{
		Config: cfg, Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: 2 * time.Second,
		Limits:   forward.Limits{MaxTCP: limit, MaxUDP: limit, ShedIdle: time.Hour},
		Pressure: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.Flows.Emit = rec.add
	port, _ := g.Device.ListenPort()
	peer := newTestPeer(t, g.Key.Public, port)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })
	if _, err := peer.tcp(t, "10.231.0.5:7000", "warm"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the warm-up flow ends", func() bool { return g.Forwarder.Stats().TCP == 0 })
	baseHeap, baseRoutines := heapInUse(), runtime.NumGoroutine()

	// Open more flows than the limit; nobody reads them.
	var conns []net.Conn
	refused := 0
	for range tries {
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := peer.net.DialContextTCPAddrPort(dctx, netip.MustParseAddrPort("10.231.0.7:9000"))
		dcancel()
		if err != nil {
			refused++
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) != limit || refused != tries-limit {
		t.Fatalf("opened %d and refused %d flows; want %d and %d", len(conns), refused, limit, tries-limit)
	}
	// Let the buffers fill: the service sends until the gateway stops reading.
	time.Sleep(3 * time.Second)
	st := g.Forwarder.Stats()
	full := heapInUse()
	perFlow := (full - baseHeap) / limit
	t.Logf("%d flows, %d stalled: %d bytes buffered by the gateway, heap +%d MiB (%d KiB a flow, both ends of the tunnel)",
		st.TCP, st.Stalled, st.Buffered, (full-baseHeap)>>20, perFlow>>10)
	if st.TCP != limit {
		t.Fatalf("the gateway holds %d TCP flows, want %d", st.TCP, limit)
	}
	if st.Stalled != limit {
		t.Fatalf("%d of %d flows are stalled; the peer reads none", st.Stalled, limit)
	}
	if max := int64(limit) * 2 * netstack.MaxBuffer; st.Buffered > max {
		t.Fatalf("the gateway buffers %d bytes for %d flows; at most %d", st.Buffered, limit, max)
	}
	// The heap holds both ends of the tunnel: the test peer's stack keeps
	// about 1.2 MiB a flow. With gVisor's default buffers a flow costs about
	// 2.3 MiB here, with the gateway's bounded ones about 1.7 MiB.
	if perFlow > 2<<20 {
		t.Fatalf("each stalled flow costs %d KiB of heap; want at most 2 MiB", perFlow>>10)
	}

	// Close them all: every flow ends and its memory is freed.
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() { defer wg.Done(); c.Close() }()
	}
	wg.Wait()
	waitUntil(t, "every flow ends", func() bool {
		s := g.Forwarder.Stats()
		return s.TCP == 0 && g.Flows.Open() == 0
	})
	waitUntil(t, "the goroutines end", func() bool { return runtime.NumGoroutine() <= baseRoutines+5 })
	after := heapInUse()
	t.Logf("after close: heap %+d KiB against the start", (after-baseHeap)>>10)
	if after-baseHeap > 16<<20 {
		t.Fatalf("the heap kept %d MiB after every flow closed", (after-baseHeap)>>20)
	}
	rec.waitFor(t, "a refused flow", func(r flowlog.Record) bool { return r.Result == flowlog.Shed })
	g.LogLoad()
}

// Sessions to port 53 whose queries get no answer that can be matched (these
// are no DNS messages) end after DNSIdle, and UDP sessions past the limit are
// dropped, not opened.
func TestUDPSessionsAreBounded(t *testing.T) {
	const limit = 8
	w := newWorld(t)
	cfg := testConfig(t.TempDir())
	poller := &stubPoller{}
	log := testLogger(t)
	g, err := Start(Options{
		Config: cfg, Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: time.Hour,
		Limits:   forward.Limits{MaxUDP: limit, ShedIdle: time.Hour},
		Pressure: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.Forwarder.DNSIdle = 3 * time.Second
	port, _ := g.Device.ListenPort()
	peer := newTestPeer(t, g.Key.Public, port)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })

	// Each query from a new port is a session; the first `limit` answer.
	answered := 0
	for range limit + 4 {
		if got, err := peer.udp(t, "100.96.0.1:53", "q"); err == nil && got == "qits-dns:q" {
			answered++
		}
		if s := g.Forwarder.Stats(); s.UDP > limit {
			t.Fatalf("%d UDP sessions open, limit %d", s.UDP, limit)
		}
		if answered == limit {
			break
		}
	}
	if answered != limit {
		t.Fatalf("%d DNS queries answered, want %d", answered, limit)
	}
	// One datagram past the limit: dropped, no session.
	c, err := peer.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.231.0.5:7001"))
	if err != nil {
		t.Fatal(err)
	}
	refused := g.Forwarder.Stats().Refused
	_, _ = c.Write([]byte("over"))
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatal("a session past the limit was opened")
	}
	c.Close()
	if s := g.Forwarder.Stats(); s.UDP != limit || s.Refused != refused+1 {
		t.Fatalf("past the limit: %+v, want %d sessions and one more refused", s, limit)
	}
	// The DNS sessions end after DNSIdle; then there is room again.
	waitUntil(t, "the DNS sessions end", func() bool { return g.Forwarder.Stats().UDP == 0 })
	if got, err := peer.udp(t, "10.231.0.5:7001", "room"); err != nil || got != "udp-service:room" {
		t.Fatalf("after the DNS sessions ended: %q, %v", got, err)
	}
}
