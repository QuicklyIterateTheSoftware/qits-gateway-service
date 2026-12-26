package forward

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"net"
	"sync"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// A DNS client uses a new port for most queries, so a session to port 53 is
// one lookup, and it ends when that lookup is answered (qits-5358), not after
// an idle time:
//
//   - while a query waits for its answer the session stays DNSIdle after the
//     last datagram, so a slow answer still reaches the client;
//   - once every query is answered it stays DNSLinger, for a next query from
//     the same port. At the flow limit it is closed at once to make room.
//
// No query is lost to the close. The session first leaves the stack (detach),
// so the port's next datagram opens a new session; then it still serves what
// had reached it before, for dnsGrace, and only then closes.

// dnsGrace is how long a detached session waits for a datagram the stack was
// handing to it at that moment. The handover takes microseconds.
const dnsGrace = 50 * time.Millisecond

// dnsMaxWaiting bounds the queries one session keeps track of.
const dnsMaxWaiting = 64

// dnsHeader is the length of a DNS message's header; its first two bytes are
// the message id.
const dnsHeader = 12

var dnsSeed = maphash.MakeSeed()

// dnsQuery is a query without an answer yet.
type dnsQuery struct {
	id  uint16
	sum uint64 // of the whole datagram
}

// dnsWaiting are a session's queries without an answer yet.
type dnsWaiting struct {
	list []dnsQuery
	// lost: an answer can no longer be matched (a datagram that is no DNS
	// message, or more than dnsMaxWaiting queries). The session then counts
	// as waiting until it ends.
	lost bool
}

// query notes a query. The same datagram again is a retransmission: one
// answer ends both. The same id with another content (A and AAAA of a client
// that does not vary its ids) is a query of its own.
func (w *dnsWaiting) query(b []byte) {
	if w.lost {
		return
	}
	if len(b) < dnsHeader {
		w.lost, w.list = true, nil
		return
	}
	q := dnsQuery{binary.BigEndian.Uint16(b), maphash.Bytes(dnsSeed, b)}
	for _, o := range w.list {
		if o == q {
			return
		}
	}
	if len(w.list) == dnsMaxWaiting {
		w.lost, w.list = true, nil
		return
	}
	w.list = append(w.list, q)
}

// answer notes an answer: it ends one query of its id. An answer to no query
// (the second one to a retransmission) changes nothing.
func (w *dnsWaiting) answer(b []byte) {
	if len(b) < dnsHeader {
		return
	}
	id := binary.BigEndian.Uint16(b)
	for i, o := range w.list {
		if o.id == id {
			w.list = append(w.list[:i], w.list[i+1:]...)
			return
		}
	}
}

func (w *dnsWaiting) any() bool { return w.lost || len(w.list) > 0 }

// dnsSession relays one session to port 53.
type dnsSession struct {
	idle, linger time.Duration
	// detach takes the endpoint out of the stack's table.
	detach   func()
	ep       tcpip.Endpoint
	wq       *waiter.Queue
	peer     *gonet.UDPConn
	upstream net.Conn
	sl       *slot
	in, out  func(int64)

	mu       sync.Mutex
	waiting  dnsWaiting
	sending  bool // an answer is on its way to the peer
	detached bool
	closed   bool
	until    time.Time // when the session ends if nothing happens
	timer    *time.Timer
}

func (f *Forwarder) dnsSession(req *udp.ForwarderRequest, wq *waiter.Queue, ep tcpip.Endpoint, peer *gonet.UDPConn, sl *slot) *dnsSession {
	s := &dnsSession{idle: f.DNSIdle, linger: f.DNSLinger, ep: ep, wq: wq, peer: peer, sl: sl, detach: func() {}}
	if s.idle <= 0 {
		s.idle = 10 * time.Second
	}
	if s.linger <= 0 {
		s.linger = 500 * time.Millisecond
	}
	if te, ok := ep.(stack.TransportEndpoint); ok && f.Stack != nil {
		id := req.ID()
		s.detach = func() {
			// As CreateEndpoint registered it. The endpoint's own close does
			// this again, which then finds nothing of its own to remove.
			f.Stack.UnregisterTransportEndpoint([]tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber},
				udp.ProtocolNumber, id, te, ports.Flags{}, 0)
		}
	}
	return s
}

// relay copies queries and answers until the session ends.
func (s *dnsSession) relay(upstream net.Conn, in, out func(int64)) {
	s.upstream, s.in, s.out = upstream, in, out
	s.mu.Lock()
	s.until = time.Now().Add(s.idle)
	s.timer = time.AfterFunc(s.idle, s.expire)
	s.mu.Unlock()
	s.sl.attach(s.close, func() (int64, bool) {
		n, _ := s.ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
		return int64(max(n, 0)), false
	})
	s.sl.attachYield(s.yield)
	var wg sync.WaitGroup
	wg.Go(func() { defer s.close(); s.queries() })
	wg.Go(func() { defer s.close(); s.answers() })
	wg.Wait()
}

// arm sets when the session ends; the caller holds mu.
func (s *dnsSession) arm(d time.Duration) {
	if s.closed {
		return
	}
	s.until = time.Now().Add(d)
	s.timer.Reset(d)
}

// expire runs when the timer fires.
func (s *dnsSession) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed || time.Now().Before(s.until): // armed again meanwhile
	case !s.detached:
		s.detached = true
		s.detach()
		s.arm(dnsGrace)
	case s.queued():
		s.arm(dnsGrace) // queries is about to take it
	default:
		s.closeLocked()
	}
}

// yield ends an answered session now, to make room for a new flow. It returns
// false when the session has a query to serve.
func (s *dnsSession) yield() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return true
	}
	if s.sending || s.waiting.any() || s.queued() {
		return false
	}
	if !s.detached {
		s.detached = true
		s.detach()
		if s.queued() { // it came just before the detach
			s.arm(dnsGrace)
			return false
		}
	}
	s.closeLocked()
	return true
}

// queued is true when a datagram of the peer waits to be read.
func (s *dnsSession) queued() bool {
	return s.ep.Readiness(waiter.ReadableEvents)&waiter.ReadableEvents != 0
}

func (s *dnsSession) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *dnsSession) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	s.timer.Stop()
	s.peer.Close()
	s.upstream.Close()
}

// queries relays the peer's datagrams to qits-dns.
func (s *dnsSession) queries() {
	entry, readable := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp)
	s.wq.EventRegister(&entry)
	defer s.wq.EventUnregister(&entry)
	var buf bytes.Buffer // grows to the size of the session's largest query
	for {
		buf.Reset()
		err := s.take(&buf)
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			<-readable // a close wakes it too
			continue
		}
		if err != nil {
			return
		}
		s.in(int64(buf.Len()))
		if _, err := s.upstream.Write(buf.Bytes()); err != nil {
			return
		}
	}
}

// take reads one query and notes it in one step, so that the session never
// looks answered while it holds a query.
func (s *dnsSession) take(buf *bytes.Buffer) tcpip.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ep.Read(buf, tcpip.ReadOptions{}); err != nil {
		return err
	}
	s.waiting.query(buf.Bytes())
	s.sl.touch()
	s.sl.answered.Store(0)
	s.arm(s.idle)
	return nil
}

// answers relays qits-dns' datagrams to the peer.
func (s *dnsSession) answers() {
	receive := datagrams(s.upstream)
	for {
		buf, n, err := receive()
		if err == nil {
			err = s.answer(buf[:n])
		}
		datagramBuffers.Put(buf)
		if err != nil {
			return
		}
	}
}

func (s *dnsSession) answer(b []byte) error {
	s.mu.Lock()
	was := s.waiting.any()
	s.waiting.answer(b)
	s.sending = true // no yield before the peer has it
	s.mu.Unlock()
	s.out(int64(len(b)))
	_, err := s.peer.Write(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sending = false
	s.sl.touch()
	switch {
	case s.waiting.any():
		s.arm(s.idle)
	case was:
		s.sl.answered.Store(time.Now().UnixNano())
		if s.detached {
			s.arm(dnsGrace)
		} else {
			s.arm(s.linger)
		}
	}
	return err
}

// datagramBuffers hold any UDP datagram. A session has one only while it
// relays an answer, not while it waits for one.
var datagramBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// datagrams returns a function that waits for the next datagram of c and
// returns it in a buffer of datagramBuffers, which the caller puts back.
func datagrams(c net.Conn) func() (*[65535]byte, int, error) {
	take := func() *[65535]byte { return datagramBuffers.Get().(*[65535]byte) }
	var raw syscall.RawConn
	if sc, ok := c.(syscall.Conn); ok {
		raw, _ = sc.SyscallConn()
	}
	if raw == nil { // not a socket: it can only be read by waiting with a buffer
		return func() (*[65535]byte, int, error) {
			buf := take()
			n, err := c.Read(buf[:])
			return buf, n, err
		}
	}
	return func() (buf *[65535]byte, n int, err error) {
		// Read calls this when the socket may be readable, and waits again
		// while it returns false.
		werr := raw.Read(func(fd uintptr) bool {
			buf = take()
			for {
				if n, err = syscall.Read(int(fd), buf[:]); err != syscall.EINTR {
					break
				}
			}
			if err == syscall.EAGAIN {
				datagramBuffers.Put(buf)
				buf = nil
				return false
			}
			return true
		})
		if buf == nil {
			buf = take()
		}
		if werr != nil {
			err = werr
		}
		return buf, max(n, 0), err
	}
}
