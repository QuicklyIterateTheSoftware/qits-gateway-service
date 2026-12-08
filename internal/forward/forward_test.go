package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRules(t *testing.T) {
	up := map[string]bool{"dev-qits-dns": true, "dev-qits-edge-private": true}
	f := &Forwarder{
		Rules: Rules{
			Self: netip.MustParseAddr("100.96.0.1"), Routed: []netip.Prefix{netip.MustParsePrefix("10.231.0.0/20")},
			DNSAlias: "dev-qits-dns", EdgeAlias: "dev-qits-edge-private", DNSPort: 5300,
		},
		AliasTTL: -1,
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch {
			case host == "dev-qits-dns" && up[host]:
				return []netip.Addr{netip.MustParseAddr("10.231.1.53")}, nil
			case host == "dev-qits-edge-private" && up[host]:
				return []netip.Addr{netip.MustParseAddr("10.231.1.80")}, nil
			}
			return nil, errors.New("no such host")
		},
	}
	check := func(proto, dst, want string, wantErr error) {
		t.Helper()
		got, err := f.Resolve(context.Background(), proto, netip.MustParseAddrPort(dst))
		if !errors.Is(err, wantErr) || (err == nil && got.String() != want) {
			t.Fatalf("%s %s: %s, %v; want %s, %v", proto, dst, got, err, want, wantErr)
		}
	}
	check("udp", "100.96.0.1:53", "dev-qits-dns(10.231.1.53:5300)", nil)
	check("tcp", "100.96.0.1:53", "dev-qits-dns(10.231.1.53:5300)", nil)
	check("tcp", "100.96.0.1:443", "dev-qits-edge-private(10.231.1.80:443)", nil)
	check("tcp", "100.96.0.1:80", "dev-qits-edge-private(10.231.1.80:80)", nil)
	check("udp", "100.96.0.1:443", "", errRefused)
	check("tcp", "100.96.0.1:8080", "", errRefused)
	check("tcp", "10.231.15.255:5432", "10.231.15.255:5432", nil)
	check("tcp", "10.231.16.1:80", "", errRefused)
	check("udp", "1.1.1.1:53", "", errRefused)
	up["dev-qits-dns"] = false
	check("udp", "100.96.0.1:53", "dev-qits-edge-private(10.231.1.80:5300)", nil)
	up["dev-qits-edge-private"] = false
	check("udp", "100.96.0.1:53", "", errUnresolved)
	check("tcp", "100.96.0.1:443", "", errUnresolved)
}

// A peer side that fails (a keepalive timeout, say) must end the flow, even
// when the service stays silent and never closes. Before qits-3554 the relay
// only half-closed the service and waited on it for ever, with the flow's
// buffers and goroutines held.
func TestRelayEndsWhenOneSideFails(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	held := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			held <- c // silent: never reads, writes or closes
		}
	}()
	upstream, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case c := <-held:
			c.Close()
		default:
		}
	}()
	peer, other := net.Pipe()
	defer other.Close()
	_ = peer.SetReadDeadline(time.Now()) // the peer side fails at once
	done := make(chan string, 1)
	nop := func(int64) {}
	go func() { done <- relayTCP(peer, upstream, nop, nop) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay still holds the flow after its peer side failed")
	}
}

// The flow limit: at the limit the longest idle flow is closed to make room;
// with no idle flow the new one is refused. Slots are released at the end.
func TestLimitsShedOldestIdle(t *testing.T) {
	f := &Forwarder{Limits: Limits{MaxTCP: 2, ShedIdle: 50 * time.Millisecond}}
	aborted := map[string]bool{}
	take := func(name string) *slot {
		s := f.admit("tcp")
		if s != nil {
			s.attach(func() { aborted[name] = true }, func() (int64, bool) { return 100, true })
		}
		return s
	}
	a, b := take("a"), take("b")
	if a == nil || b == nil {
		t.Fatal("refused below the limit")
	}
	if take("c") != nil {
		t.Fatal("admitted past the limit with no idle flow")
	}
	if st := f.Stats(); st.TCP != 2 || st.Buffered != 200 || st.Stalled != 2 || st.Refused != 1 {
		t.Fatalf("stats: %+v", st)
	}
	time.Sleep(60 * time.Millisecond)
	b.touch() // b is active again; a is idle
	d := take("d")
	if d == nil || !aborted["a"] || aborted["b"] || a.result(flowlogOK) != "shed" {
		t.Fatalf("want a shed for d: admitted %v, aborted %v", d != nil, aborted)
	}
	if st := f.Stats(); st.TCP != 2 || st.Shed != 1 {
		t.Fatalf("stats after the shed: %+v", st)
	}
	f.release(a) // the relay of a ends; its slot is already free
	f.release(b)
	f.release(d)
	if st := f.Stats(); st.TCP != 0 || st.UDP != 0 {
		t.Fatalf("slots not released: %+v", st)
	}
	// Under memory pressure every new flow is refused.
	f.Pressure = func() bool { return true }
	if f.admit("udp") != nil {
		t.Fatal("admitted under memory pressure")
	}
}

const flowlogOK = "ok"

// Under memory pressure Run closes idle flows, the longest idle first.
func TestRunShedsUnderPressure(t *testing.T) {
	f := &Forwarder{Limits: Limits{ShedIdle: time.Millisecond}}
	var closed []int
	var mu sync.Mutex
	for i := range 3 {
		s := f.admit("udp")
		s.last.Store(time.Now().Add(time.Duration(i-10) * time.Second).UnixNano())
		s.attach(func() { mu.Lock(); closed = append(closed, i); mu.Unlock() }, func() (int64, bool) { return 0, false })
	}
	var pressure atomic.Bool
	pressure.Store(true)
	f.Pressure = pressure.Load
	done := make(chan struct{})
	go f.Run(done)
	deadline := time.Now().Add(3 * time.Second)
	for f.Stats().UDP == 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	pressure.Store(false)
	close(done)
	mu.Lock()
	defer mu.Unlock()
	if len(closed) == 0 || closed[0] != 0 {
		t.Fatalf("closed %v under pressure; want the longest idle (0) first", closed)
	}
}
