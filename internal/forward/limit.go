package forward

import (
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
)

// Limits bound the flows the gateway holds at once (qits-3554). When a limit
// is reached the gateway sheds load: for a UDP session it first closes a DNS
// session whose queries were all answered; else it closes the flow that has
// been idle longest, or refuses the new flow. It never grows past the limit.
type Limits struct {
	// MaxTCP and MaxUDP are the most open flows of each kind; zero is
	// DefaultMaxTCP and DefaultMaxUDP.
	MaxTCP, MaxUDP int
	// ShedIdle is how long a flow must have moved no byte before it may be
	// closed to make room; zero is 15 s.
	ShedIdle time.Duration
}

// The default limits. A UDP session holds two 64 KiB read buffers, one to port
// 53 none while it waits (dns.go).
const (
	DefaultMaxTCP = 1024
	DefaultMaxUDP = 512
)

// Stats are the forwarder's load now.
type Stats struct {
	// TCP and UDP are the open flows.
	TCP, UDP int
	// Buffered estimates the bytes the network stack holds for the open
	// flows: what waits to be read, plus the whole send buffer of each
	// stalled flow.
	Buffered int64
	// Stalled is the TCP flows whose send buffer is full: the peer reads
	// slower than the service sends.
	Stalled int
	// Shed is the flows closed, Refused the flows not opened, since start.
	Shed, Refused uint64
}

// slot is one admitted flow.
type slot struct {
	proto   string
	last    atomic.Int64 // unix nanoseconds of the last byte
	blocked atomic.Int64 // unix nanoseconds a write to the peer began, or 0
	shed    atomic.Bool
	mu      sync.Mutex
	abort   func()
	queued  func() (int64, bool)
	// answered is when the last open query of a DNS session was answered, in
	// unix nanoseconds, or 0: another flow, or a query waits.
	answered atomic.Int64
	// yield ends a DNS session unless a query of it waits.
	yield func() bool
}

func (s *slot) touch() { s.last.Store(time.Now().UnixNano()) }

// stalled is true when a write to the peer has blocked for a second: its
// send buffer is full.
func (s *slot) stalled() bool {
	b := s.blocked.Load()
	return b != 0 && time.Now().UnixNano()-b > int64(time.Second)
}

// blockWatch marks the slot while a write to the peer is in progress.
type blockWatch struct {
	net.Conn
	s *slot
}

func (b *blockWatch) Write(p []byte) (int, error) {
	b.s.blocked.Store(time.Now().UnixNano())
	defer b.s.blocked.Store(0)
	return b.Conn.Write(p)
}

// CloseWrite passes a half-close on.
func (b *blockWatch) CloseWrite() error {
	if hc, ok := b.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return b.Conn.Close()
}

// attach makes the slot closable and measurable.
func (s *slot) attach(abort func(), queued func() (bytes int64, stalled bool)) {
	s.mu.Lock()
	s.abort, s.queued = abort, queued
	s.mu.Unlock()
}

// attachYield makes a DNS session closable as soon as it is answered.
func (s *slot) attachYield(yield func() bool) {
	s.mu.Lock()
	s.yield = yield
	s.mu.Unlock()
}

type table struct {
	mu            sync.Mutex
	open          map[*slot]struct{}
	tcp, udp      int
	shed, refused atomic.Uint64
	warned        atomic.Int64
}

func (f *Forwarder) limit(proto string) int {
	if proto == "tcp" {
		if f.Limits.MaxTCP > 0 {
			return f.Limits.MaxTCP
		}
		return DefaultMaxTCP
	}
	if f.Limits.MaxUDP > 0 {
		return f.Limits.MaxUDP
	}
	return DefaultMaxUDP
}

func (f *Forwarder) shedIdle() time.Duration {
	if f.Limits.ShedIdle > 0 {
		return f.Limits.ShedIdle
	}
	return 15 * time.Second
}

// admit takes a slot for a new flow, or returns nil: the flow is refused.
func (f *Forwarder) admit(proto string) *slot {
	t := &f.table
	if f.Pressure != nil && f.Pressure() {
		t.refused.Add(1)
		f.warn("refused a new flow: the heap is near the memory limit")
		return nil
	}
	for tries := 0; tries < 2; {
		t.mu.Lock()
		count := &t.udp
		if proto == "tcp" {
			count = &t.tcp
		}
		if *count < f.limit(proto) {
			*count++
			s := &slot{proto: proto}
			s.touch()
			if t.open == nil {
				t.open = map[*slot]struct{}{}
			}
			t.open[s] = struct{}{}
			t.mu.Unlock()
			return s
		}
		t.mu.Unlock()
		if proto == "udp" && f.yieldDNS() {
			continue // another flow may have taken the slot: look again
		}
		if f.shed(proto, 1) == 0 {
			break
		}
		tries++
	}
	t.refused.Add(1)
	f.warn("refused a new flow: the flow limit is reached and no flow is idle")
	return nil
}

// release frees the slot of an ended flow.
func (f *Forwarder) release(s *slot) {
	t := &f.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.open[s]; !ok {
		return
	}
	delete(t.open, s)
	if s.proto == "tcp" {
		t.tcp--
	} else {
		t.udp--
	}
}

// yieldDNS closes the DNS session that was answered longest ago, and returns
// false when there is none. The client has its answers, so this is a normal
// end of the flow: it is not logged or counted as shed.
func (f *Forwarder) yieldDNS() bool {
	t := &f.table
	type cand struct {
		s        *slot
		answered int64
	}
	var done []cand
	t.mu.Lock()
	for s := range t.open {
		if a := s.answered.Load(); a != 0 {
			done = append(done, cand{s, a})
		}
	}
	t.mu.Unlock()
	sort.Slice(done, func(i, j int) bool { return done[i].answered < done[j].answered })
	for _, c := range done {
		c.s.mu.Lock()
		yield := c.s.yield
		c.s.mu.Unlock()
		if yield() {
			f.release(c.s)
			return true
		}
	}
	return false
}

// shed closes up to n flows of proto ("" is any) that are idle for at least
// ShedIdle, the longest idle first. It returns how many it closed.
func (f *Forwarder) shed(proto string, n int) int {
	t := &f.table
	cutoff := time.Now().Add(-f.shedIdle()).UnixNano()
	type cand struct {
		s    *slot
		last int64
	}
	var idle []cand
	t.mu.Lock()
	for s := range t.open {
		if proto != "" && s.proto != proto {
			continue
		}
		if l := s.last.Load(); l <= cutoff && !s.shed.Load() {
			idle = append(idle, cand{s, l})
		}
	}
	t.mu.Unlock()
	sort.Slice(idle, func(i, j int) bool { return idle[i].last < idle[j].last })
	closed := 0
	for _, c := range idle {
		if closed == n {
			break
		}
		c.s.mu.Lock()
		abort := c.s.abort
		c.s.mu.Unlock()
		if abort == nil || c.s.shed.Swap(true) {
			continue
		}
		abort()
		f.release(c.s)
		t.shed.Add(1)
		closed++
	}
	if closed > 0 {
		f.warn("closed idle flows to make room")
	}
	return closed
}

// warn logs a shed or a refusal with the counts, at most once in 10 s.
func (f *Forwarder) warn(what string) {
	if f.Log == nil {
		return
	}
	now := time.Now().UnixNano()
	last := f.table.warned.Load()
	if now-last < int64(10*time.Second) || !f.table.warned.CompareAndSwap(last, now) {
		return
	}
	s := f.Stats()
	f.Log.Warn(what, "tcpFlows", s.TCP, "udpFlows", s.UDP, "maxTcp", f.limit("tcp"), "maxUdp", f.limit("udp"),
		"bufferedBytes", s.Buffered, "stalledFlows", s.Stalled, "shedTotal", s.Shed, "refusedTotal", s.Refused)
}

// Stats reads the load.
func (f *Forwarder) Stats() Stats {
	t := &f.table
	t.mu.Lock()
	st := Stats{TCP: t.tcp, UDP: t.udp}
	slots := make([]*slot, 0, len(t.open))
	for s := range t.open {
		slots = append(slots, s)
	}
	t.mu.Unlock()
	for _, s := range slots {
		s.mu.Lock()
		q := s.queued
		s.mu.Unlock()
		if q != nil {
			n, stalled := q()
			st.Buffered += n
			if stalled {
				st.Stalled++
			}
		}
	}
	st.Shed, st.Refused = t.shed.Load(), t.refused.Load()
	return st
}

// Run sheds idle flows every second while Pressure says the heap is near
// the memory limit, until done is closed.
func (f *Forwarder) Run(done <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if f.Pressure != nil && f.Pressure() {
				st := f.Stats()
				f.shed("", max(1, (st.TCP+st.UDP)/10))
			}
		}
	}
}

// result is a flow's result, shed when the gateway closed it.
func (s *slot) result(r string) string {
	if s.shed.Load() {
		return flowlog.Shed
	}
	return r
}
