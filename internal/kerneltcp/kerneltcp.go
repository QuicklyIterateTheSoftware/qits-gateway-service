// Package kerneltcp lets the Linux kernel carry the gateway's TCP connections
// to the peers, over a TUN device in the container's own network namespace
// (qits-5389). gVisor has no BBR: with 2 % packet loss it sends under 1 MB/s,
// the kernel with BBR about 20 MB/s.
//
// Device sits between WireGuard and two network stacks. gVisor
// (internal/netstack) still takes every SYN, UDP datagram and ICMP message,
// so the forwarder decides about each connection as before. Once its dial
// succeeded, Open gives the peer's SYN to the kernel, and from then on the
// packets of that connection go there.
//
// The kernel never sees the real addresses. Each connection gets a stand-in
// source in Net and goes to the one listener on Local, and Device rewrites the
// addresses both ways. So the kernel needs no route, no firewall rule and no
// sysctl, and 10.231.0.0/20 stays the container's route to the services.
package kerneltcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Net holds the stand-in addresses (RFC 2544's test network, used nowhere
// else); Local is the kernel's own address in it.
var (
	Net   = netip.MustParsePrefix("198.18.0.0/15")
	Local = netip.MustParseAddr("198.18.0.1")
)

const (
	// acceptTimeout bounds the handshake after the SYN went to the kernel.
	acceptTimeout = 15 * time.Second
	// linger keeps the address mapping of a closed connection while its last
	// packets go out: it ends after this time without a packet.
	linger = 2 * time.Minute
	// synTTL drops a stored SYN that the forwarder never answered.
	synTTL = 30 * time.Second
	// maxSYNs bounds the stored SYNs; it is the forwarder's limit of
	// connections being opened, twice.
	maxSYNs = 2048
	// headroom is the space a TUN device wants in front of a packet.
	headroom = 16
)

// hosts is how many stand-in addresses there are: Net without its first two
// addresses and its last.
const hosts = 1<<17 - 3

// tuple is a packet's addresses and ports as they stand in its headers:
// source, destination, source port, destination port.
type tuple [12]byte

func (t tuple) reversed() (r tuple) {
	copy(r[0:4], t[4:8])
	copy(r[4:8], t[0:4])
	copy(r[8:10], t[10:12])
	copy(r[10:12], t[8:10])
	return r
}

func tupleOf(src, dst netip.AddrPort) (t tuple) {
	s, d := src.Addr().Unmap().As4(), dst.Addr().Unmap().As4()
	copy(t[0:4], s[:])
	copy(t[4:8], d[:])
	binary.BigEndian.PutUint16(t[8:], src.Port())
	binary.BigEndian.PutUint16(t[10:], dst.Port())
	return t
}

// flow is one connection the kernel carries.
type flow struct {
	peer     tuple // as the peer sends it
	kernel   tuple // as the kernel receives it
	accepted chan net.Conn
	closed   atomic.Bool
	last     atomic.Int64 // unix nanoseconds of the last packet
}

type storedSYN struct {
	packet []byte
	at     time.Time
}

type batch struct {
	bufs  [][]byte
	sizes []int
	n     int
	home  chan *batch
}

// Device is WireGuard's tun.Device over both stacks.
type Device struct {
	inner  tun.Device
	kernel tun.Device
	ln     net.Listener
	local  netip.AddrPort
	log    *slog.Logger

	out    chan *batch
	done   chan struct{}
	once   sync.Once
	kbufs  sync.Pool
	expiry time.Duration

	mu       sync.RWMutex
	byPeer   map[tuple]*flow
	byKernel map[tuple]*flow // by the tuple of the kernel's answers
	syns     map[tuple]storedSYN
	next     uint32
}

// New joins inner, the gVisor stack, and kernel, the TUN device whose stack
// holds ln on an address of Net. The Device owns all three.
func New(inner, kernel tun.Device, ln net.Listener, mtu int, log *slog.Logger) (*Device, error) {
	local, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil || !Net.Contains(local.Addr()) {
		return nil, fmt.Errorf("kerneltcp: the listener's address %s is not in %s", ln.Addr(), Net)
	}
	d := &Device{
		inner: inner, kernel: kernel, ln: ln, local: local, log: log,
		out: make(chan *batch), done: make(chan struct{}), expiry: linger,
		byPeer: map[tuple]*flow{}, byKernel: map[tuple]*flow{}, syns: map[tuple]storedSYN{},
	}
	go d.pump(d.inner, 32, mtu, nil)
	go d.pump(d.kernel, 4, mtu, d.fromKernel)
	go d.accept()
	go d.sweep()
	return d, nil
}

// pump reads packets from one stack for Read. take rewrites a packet, or
// returns false to drop it.
func (d *Device) pump(dev tun.Device, batches, mtu int, take func([]byte) bool) {
	home := make(chan *batch, batches)
	size := dev.BatchSize()
	for range batches {
		b := &batch{bufs: make([][]byte, size), sizes: make([]int, size), home: home}
		for i := range b.bufs {
			b.bufs[i] = make([]byte, mtu+128)
		}
		home <- b
	}
	for {
		var b *batch
		select {
		case b = <-home:
		case <-d.done:
			return
		}
		n, err := dev.Read(b.bufs, b.sizes, 0)
		if err != nil && !errors.Is(err, tun.ErrTooManySegments) {
			select {
			case <-d.done:
			default:
				d.log.Error("a network stack of the gateway stopped", "error", err)
				d.Close()
			}
			return
		}
		b.n = n
		if take != nil {
			for i := range n {
				if !take(b.bufs[i][:b.sizes[i]]) {
					b.sizes[i] = 0
				}
			}
		}
		select {
		case d.out <- b:
		case <-d.done:
			return
		}
	}
}

// Read hands WireGuard the next packets for the peers.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case b := <-d.out:
		n := min(b.n, len(bufs))
		for i := range n {
			sizes[i] = copy(bufs[i][offset:], b.bufs[i][:b.sizes[i]])
		}
		b.home <- b
		return n, nil
	case <-d.done:
		return 0, os.ErrClosed
	}
}

// Write takes the packets WireGuard decrypted: those of a connection the
// kernel carries go there, all others to gVisor. WireGuard calls it from
// several goroutines.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	kp, _ := d.kbufs.Get().(*[][]byte)
	if kp == nil {
		kp = new([][]byte)
	}
	toKernel := (*kp)[:0]
	var errs error
	for i, b := range bufs {
		switch d.toKernel(b[offset:]) {
		case routeKernel:
			toKernel = append(toKernel, b)
		case routeInner:
			if _, err := d.inner.Write(bufs[i:i+1], offset); err != nil {
				errs = errors.Join(errs, err)
			}
		}
	}
	if len(toKernel) > 0 {
		if _, err := d.kernel.Write(toKernel, offset); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	clear(toKernel)
	*kp = toKernel
	d.kbufs.Put(kp)
	return len(bufs), errs
}

type route int

const (
	routeInner route = iota
	routeKernel
	routeDrop
)

// tcpHeader is the offset of the TCP header in an IPv4 TCP packet. ok is false
// for every other packet; fragment is true for a part of one.
func tcpHeader(p []byte) (at int, fragment, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 6 {
		return 0, false, false
	}
	at = int(p[0]&15) * 4
	if binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return at, true, true
	}
	return at, false, at >= 20 && len(p) >= at+20
}

func read(p []byte, at int) (t tuple) {
	copy(t[0:8], p[12:20])
	copy(t[8:12], p[at:at+4])
	return t
}

// toKernel routes one packet from a peer and rewrites it for the kernel.
func (d *Device) toKernel(p []byte) route {
	at, fragment, ok := tcpHeader(p)
	if !ok {
		return routeInner
	}
	if fragment {
		// TCP does not fragment; gVisor would answer with a RST.
		return routeDrop
	}
	t := read(p, at)
	syn := p[at+13]&0x12 == 0x02 // SYN without ACK
	d.mu.RLock()
	f := d.byPeer[t]
	d.mu.RUnlock()
	if f != nil && !(syn && f.closed.Load()) {
		f.last.Store(time.Now().UnixNano())
		rewrite(p, at, t, f.kernel)
		return routeKernel
	}
	if syn {
		d.mu.Lock()
		defer d.mu.Unlock()
		if f != nil {
			// The peer uses the port of a closed connection again.
			d.remove(f)
		}
		if _, known := d.syns[t]; !known && len(d.syns) >= maxSYNs {
			return routeDrop // the peer sends it again
		}
		stored := make([]byte, headroom+len(p))
		copy(stored[headroom:], p)
		d.syns[t] = storedSYN{packet: stored, at: time.Now()}
	}
	return routeInner
}

// fromKernel rewrites one packet of the kernel for its peer. The kernel also
// sends packets of its own, such as IPv6 router solicitations: dropped.
func (d *Device) fromKernel(p []byte) bool {
	at, fragment, ok := tcpHeader(p)
	if !ok || fragment {
		return false
	}
	t := read(p, at)
	d.mu.RLock()
	f := d.byKernel[t]
	d.mu.RUnlock()
	if f == nil {
		return false
	}
	f.last.Store(time.Now().UnixNano())
	rewrite(p, at, t, f.peer.reversed())
	return true
}

// rewrite puts the addresses and ports of now in place of was, and corrects
// both checksums by the difference (RFC 1624).
func rewrite(p []byte, at int, was, now tuple) {
	copy(p[12:20], now[0:8])
	copy(p[at:at+4], now[8:12])
	binary.BigEndian.PutUint16(p[10:], adjust(binary.BigEndian.Uint16(p[10:]), was[:8], now[:8]))
	binary.BigEndian.PutUint16(p[at+16:], adjust(binary.BigEndian.Uint16(p[at+16:]), was[:], now[:]))
}

func adjust(sum uint16, was, now []byte) uint16 {
	s := uint32(^sum)
	for i := 0; i < len(was); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(was[i:])) + uint32(binary.BigEndian.Uint16(now[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// remove forgets a connection; d.mu is held.
func (d *Device) remove(f *flow) {
	if d.byPeer[f.peer] == f {
		delete(d.byPeer, f.peer)
	}
	delete(d.byKernel, f.kernel.reversed())
}

// Discard forgets the SYN of a connection the forwarder refused.
func (d *Device) Discard(src, dst netip.AddrPort) {
	d.mu.Lock()
	delete(d.syns, tupleOf(src, dst))
	d.mu.Unlock()
}

// Open gives the peer's SYN from src to dst to the kernel and returns the
// connection once the handshake is done. ready is called when the kernel
// takes the connection's packets: gVisor may forget the SYN then.
func (d *Device) Open(src, dst netip.AddrPort, ready func()) (*Conn, error) {
	t := tupleOf(src, dst)
	f := &flow{peer: t, accepted: make(chan net.Conn, 1)}
	f.last.Store(time.Now().UnixNano())
	d.mu.Lock()
	syn, ok := d.syns[t]
	if !ok {
		d.mu.Unlock()
		return nil, errors.New("kerneltcp: the SYN of this connection is gone")
	}
	delete(d.syns, t)
	f.kernel = d.standIn()
	d.byPeer[t] = f
	d.byKernel[f.kernel.reversed()] = f
	d.mu.Unlock()
	ready()

	p := syn.packet[headroom:]
	at, _, _ := tcpHeader(p)
	rewrite(p, at, t, f.kernel)
	if _, err := d.kernel.Write([][]byte{syn.packet}, headroom); err != nil {
		d.forget(f)
		return nil, fmt.Errorf("kerneltcp: the kernel did not take the SYN: %w", err)
	}
	timer := time.NewTimer(acceptTimeout)
	defer timer.Stop()
	select {
	case c := <-f.accepted:
		return &Conn{Conn: c, f: f}, nil
	case <-timer.C:
	case <-d.done:
	}
	d.forget(f)
	select {
	case c := <-f.accepted: // accepted while the time ran out
		abort(c)
	default:
	}
	return nil, os.ErrDeadlineExceeded
}

func (d *Device) forget(f *flow) {
	d.mu.Lock()
	d.remove(f)
	d.mu.Unlock()
}

// standIn is the next free stand-in source, to the listener; d.mu is held.
func (d *Device) standIn() tuple {
	base := binary.BigEndian.Uint32(Net.Addr().AsSlice())
	for {
		n := d.next
		d.next++
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], base+2+n%hosts)
		t := tupleOf(netip.AddrPortFrom(netip.AddrFrom4(a), uint16(1024+n/hosts%60000)), d.local)
		if _, used := d.byKernel[t.reversed()]; !used {
			return t
		}
	}
}

// accept hands each connection of the kernel to the Open that waits for it.
func (d *Device) accept() {
	for {
		c, err := d.ln.Accept()
		if err != nil {
			select {
			case <-d.done:
				return
			default:
			}
			// Out of file descriptors, or the peer left at once: go on.
			d.log.Warn("the kernel's listener failed", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			abort(c)
			continue
		}
		d.mu.RLock()
		f := d.byKernel[tupleOf(d.local, remote)]
		d.mu.RUnlock()
		if f == nil {
			abort(c)
			continue
		}
		select {
		case f.accepted <- c:
		default:
			abort(c)
		}
	}
}

func (d *Device) sweep() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.done:
			return
		case now := <-t.C:
			d.expire(now)
		}
	}
}

// expire forgets closed connections that went quiet, and stale SYNs.
func (d *Device) expire(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, f := range d.byKernel {
		if f.closed.Load() && now.UnixNano()-f.last.Load() > int64(d.expiry) {
			d.remove(f)
		}
	}
	for t, s := range d.syns {
		if now.Sub(s.at) > synTTL {
			delete(d.syns, t)
		}
	}
}

// Name is the device's name in WireGuard's logs.
func (d *Device) Name() (string, error) { return "kerneltcp", nil }

// File is nil: WireGuard does not configure the kernel's device.
func (d *Device) File() *os.File { return nil }

// Events says the device is up, once.
func (d *Device) Events() <-chan tun.Event { return d.inner.Events() }

// MTU of the tunnel.
func (d *Device) MTU() (int, error) { return d.inner.MTU() }

// BatchSize is the most packets per Read.
func (d *Device) BatchSize() int { return max(d.inner.BatchSize(), d.kernel.BatchSize()) }

// Close stops both stacks.
func (d *Device) Close() error {
	var err error
	d.once.Do(func() {
		close(d.done)
		err = errors.Join(d.ln.Close(), d.kernel.Close(), d.inner.Close())
	})
	return err
}
