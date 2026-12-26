package kerneltcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

var (
	peerAddr = netip.MustParseAddrPort("100.96.0.10:50000")
	service  = netip.MustParseAddrPort("10.231.0.5:7000")
)

// fakeTUN keeps what is written to it; Read gives what send holds.
type fakeTUN struct {
	mu      sync.Mutex
	written [][]byte
	send    chan []byte
	done    chan struct{}
	once    sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{send: make(chan []byte, 8), done: make(chan struct{})}
}
func (f *fakeTUN) File() *os.File           { return nil }
func (f *fakeTUN) MTU() (int, error)        { return 1380, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) BatchSize() int           { return 1 }
func (f *fakeTUN) Close() error             { f.once.Do(func() { close(f.done) }); return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-f.send:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-f.done:
		return 0, os.ErrClosed
	}
}
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.written = append(f.written, bytes.Clone(b[offset:]))
	}
	return len(bufs), nil
}
func (f *fakeTUN) take() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.written
	f.written = nil
	return w
}

type fakeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *fakeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func (l *fakeListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(Local, 4000))
}

type fakeConn struct {
	net.Conn
	remote netip.AddrPort
}

func (c fakeConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }

// packet is a TCP packet with right checksums.
func packet(src, dst netip.AddrPort, flags byte, payload string) []byte {
	p := make([]byte, 40+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	t := tupleOf(src, dst)
	copy(p[12:20], t[:8])
	copy(p[20:24], t[8:])
	p[32], p[33] = 5<<4, flags
	copy(p[40:], payload)
	binary.BigEndian.PutUint16(p[10:], ^sum(p[:20], 0))
	binary.BigEndian.PutUint16(p[36:], ^sum(p[20:], pseudo(p)))
	return p
}

func pseudo(p []byte) uint32 { return uint32(sum(p[12:20], 0)) + 6 + uint32(len(p)-20) }

func sum(b []byte, s uint32) uint16 {
	if len(b)%2 == 1 {
		b = append(bytes.Clone(b), 0)
	}
	for i := 0; i < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func checkSums(t *testing.T, p []byte) {
	t.Helper()
	if s := sum(p[:20], 0); s != 0xffff {
		t.Fatalf("the IP checksum is wrong: %x", s)
	}
	if s := sum(p[20:], pseudo(p)); s != 0xffff {
		t.Fatalf("the TCP checksum is wrong: %x", s)
	}
}

type rig struct {
	*Device
	inner, kernel *fakeTUN
	ln            *fakeListener
}

func newRig(t *testing.T) *rig {
	r := &rig{inner: newFakeTUN(), kernel: newFakeTUN(), ln: &fakeListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}}
	d, err := New(r.inner, r.kernel, r.ln, 1380, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r.Device = d
	t.Cleanup(func() { d.Close() })
	return r
}

func (r *rig) fromPeer(t *testing.T, p []byte) {
	t.Helper()
	if _, err := r.Write([][]byte{append(make([]byte, headroom), p...)}, headroom); err != nil {
		t.Fatal(err)
	}
}

// open opens the flow and returns it with its stand-in source.
func (r *rig) open(t *testing.T) (*Conn, netip.AddrPort) {
	t.Helper()
	type opened struct {
		c   *Conn
		err error
	}
	ready := make(chan struct{})
	res := make(chan opened, 1)
	go func() {
		c, err := r.Open(peerAddr, service, func() { close(ready) })
		res <- opened{c, err}
	}()
	<-ready
	var syn []byte
	for deadline := time.Now().Add(5 * time.Second); syn == nil; time.Sleep(time.Millisecond) {
		if w := r.kernel.take(); len(w) == 1 {
			syn = w[0]
		}
		if time.Now().After(deadline) {
			t.Fatal("the kernel got no SYN")
		}
	}
	checkSums(t, syn)
	standIn := netip.AddrPortFrom(netip.AddrFrom4([4]byte(syn[12:16])), binary.BigEndian.Uint16(syn[20:]))
	if !Net.Contains(standIn.Addr()) || standIn.Addr() == Local || !bytes.Equal(syn[16:20], Local.AsSlice()) {
		t.Fatalf("the kernel's SYN is from %s to %v", standIn, syn[16:20])
	}
	a, _ := net.Pipe()
	r.ln.conns <- fakeConn{a, standIn}
	o := <-res
	if o.err != nil {
		t.Fatal(o.err)
	}
	return o.c, standIn
}

func TestPacketsOfAnOpenFlowGoToTheKernelAndBack(t *testing.T) {
	r := newRig(t)
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	if w := r.inner.take(); len(w) != 1 || len(r.kernel.take()) != 0 {
		t.Fatal("the SYN did not go to gVisor alone")
	}
	_, standIn := r.open(t)

	r.fromPeer(t, packet(peerAddr, service, 0x18, "odd"))
	w := r.kernel.take()
	if len(w) != 1 || string(w[0][40:]) != "odd" || len(r.inner.take()) != 0 {
		t.Fatalf("the kernel got %d packets", len(w))
	}
	checkSums(t, w[0])

	r.kernel.send <- packet(netip.AddrPortFrom(Local, 4000), standIn, 0x18, "answer")
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	if _, err := r.Read(bufs, sizes, headroom); err != nil {
		t.Fatal(err)
	}
	got := bufs[0][headroom : headroom+sizes[0]]
	checkSums(t, got)
	if read(got, 20) != tupleOf(service, peerAddr) || string(got[40:]) != "answer" {
		t.Fatalf("the peer got %v", got)
	}

	// A packet of the kernel for nobody is dropped.
	r.kernel.send <- packet(netip.AddrPortFrom(Local, 4000), netip.MustParseAddrPort("198.18.9.9:9"), 0x18, "")
	if _, err := r.Read(bufs, sizes, headroom); err != nil || sizes[0] != 0 {
		t.Fatalf("a packet for nobody: %d bytes, %v", sizes[0], err)
	}
}

func TestOtherPacketsStayInGVisor(t *testing.T) {
	r := newRig(t)
	udp := packet(peerAddr, service, 0, "")
	udp[9] = 17
	fragment := packet(peerAddr, service, 0x18, "")
	fragment[6] = 0x20
	for _, p := range [][]byte{udp, packet(peerAddr, service, 0x18, "unknown flow"), {0x60, 0}, fragment} {
		r.fromPeer(t, p)
	}
	if n := len(r.inner.take()); n != 3 {
		t.Fatalf("gVisor got %d packets, want 3: all but the fragment", n)
	}
	if n := len(r.kernel.take()); n != 0 {
		t.Fatalf("the kernel got %d packets", n)
	}
}

func TestARefusedSYNIsForgotten(t *testing.T) {
	r := newRig(t)
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	r.Discard(peerAddr, service)
	if _, err := r.Open(peerAddr, service, func() { t.Error("ready was called") }); err == nil {
		t.Fatal("a flow without its SYN opened")
	}
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	r.expire(time.Now().Add(synTTL + time.Second))
	if len(r.syns) != 0 {
		t.Fatal("a stale SYN is kept")
	}
}

func TestAClosedFlowLingersAndItsPortIsUsedAgain(t *testing.T) {
	r := newRig(t)
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	c, _ := r.open(t)
	r.inner.take()

	// A SYN sent again while the flow is open is the kernel's.
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	if len(r.kernel.take()) != 1 {
		t.Fatal("the kernel did not get the SYN of its open flow")
	}
	c.Close()
	r.fromPeer(t, packet(peerAddr, service, 0x11, ""))
	if len(r.kernel.take()) != 1 {
		t.Fatal("the last packets of a closed flow do not reach the kernel")
	}
	// The same port again: a new flow with a new stand-in.
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	if len(r.inner.take()) != 1 || len(r.byPeer) != 0 {
		t.Fatal("the new SYN did not go to gVisor")
	}
	c, _ = r.open(t)
	r.expire(time.Now().Add(time.Hour))
	if len(r.byKernel) != 1 {
		t.Fatal("an open flow was forgotten")
	}
	c.Abort()
	r.expire(time.Now().Add(time.Hour))
	if len(r.byKernel)+len(r.byPeer) != 0 {
		t.Fatal("a closed, quiet flow is kept")
	}
}

func TestCloseEndsReadAndOpen(t *testing.T) {
	r := newRig(t)
	r.fromPeer(t, packet(peerAddr, service, 0x02, ""))
	res := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		_, err := r.Open(peerAddr, service, func() { close(ready) })
		res <- err
	}()
	<-ready
	r.Close()
	if err := <-res; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Open after Close: %v", err)
	}
	if _, err := r.Read([][]byte{make([]byte, 1500)}, []int{0}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close: %v", err)
	}
}

func TestStandInsAreDistinctAndInTheNet(t *testing.T) {
	r := newRig(t)
	seen := map[tuple]bool{}
	for range 2*hosts + 5 {
		s := r.standIn()
		if a := netip.AddrFrom4([4]byte(s[:4])); seen[s] || !Net.Contains(a) || a == Local {
			t.Fatalf("stand-in %v", s)
		}
		seen[s] = true
	}
}

// The socket settings on a real kernel connection.
func TestConnOfTheKernel(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	other, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	k, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c := &Conn{Conn: k, f: &flow{}}
	c.Watch(time.Minute, time.Second, 4, time.Minute)
	if _, err := other.Write(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); c.Queued() != 1000; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes queued, want 1000", c.Queued())
		}
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("after CloseWrite: %v", err)
	}
	c.Abort()
	if !c.f.closed.Load() {
		t.Fatal("an aborted flow is not closed")
	}
}

func TestParseCounters(t *testing.T) {
	got := parseCounters("Ip: Forwarding\nIp: 1\nTcp: ActiveOpens OutSegs RetransSegs\nTcp: 1 200 3\n\n" +
		"TcpExt: TCPSackRecovery TCPFullUndo TCPPartialUndo TCPDSACKUndo TCPTimeouts TCPFastRetrans\nTcpExt: 4 1 2 3 5 7\n")
	want := Counters{SegmentsSent: 200, Retransmits: 3, FastRetransmit: 7, SACKRecovery: 4, Timeouts: 5, SpuriousRecovery: 6}
	if got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
	if ReadCounters().SegmentsSent == 0 {
		t.Fatal("/proc has no sent segments")
	}
}
