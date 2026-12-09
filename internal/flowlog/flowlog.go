// Package flowlog writes one record per forwarded flow, with the peer that
// opened it (logger qits.gateway.flow). Services see only the gateway's own
// address, so this log is where a flow's peer is known.
//
// A record is written when the flow ends, and every Interval while it lasts;
// those interim records carry "interim": true and the counts so far.
package flowlog

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Logger is the logger name of every flow record.
const Logger = "qits.gateway.flow"

// Results of a flow.
const (
	OK          = "ok"
	Refused     = "refused"
	Timeout     = "timeout"
	Reset       = "reset"
	Unreachable = "unreachable"
	// Shed: the gateway refused or closed the flow to protect its memory.
	Shed = "shed"
)

// Peer is who opened a flow, as the gateway knows the peer.
type Peer struct {
	ID       string
	Name     string
	Kind     string
	TunnelIP netip.Addr
	Endpoint string
}

// Record is one line of the flow log. bytesIn is what the peer sent, bytesOut
// what the peer received.
type Record struct {
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	PeerID       string    `json:"peerId,omitempty"`
	PeerName     string    `json:"peerName,omitempty"`
	PeerKind     string    `json:"peerKind,omitempty"`
	PeerTunnelIP string    `json:"peerTunnelIp"`
	PeerEndpoint string    `json:"peerEndpoint,omitempty"`
	Proto        string    `json:"proto"`
	DstIP        string    `json:"dstIp"`
	DstPort      uint16    `json:"dstPort"`
	DstAlias     string    `json:"dstAlias,omitempty"`
	BytesIn      int64     `json:"bytesIn"`
	BytesOut     int64     `json:"bytesOut"`
	Result       string    `json:"result"`
	DurationMs   int64     `json:"durationMs"`
	Interim      bool      `json:"interim,omitempty"`
}

// Log keeps the open flows and emits their records.
type Log struct {
	// Emit writes one record.
	Emit func(Record)
	// Peers names the peer behind a tunnel address; nil or false leaves the
	// record with the address only.
	Peers func(netip.Addr) (Peer, bool)
	// Interval between interim records of a long flow; zero is 5 minutes.
	Interval time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu   sync.Mutex
	open map[*Flow]struct{}
}

// Flow is one forwarded TCP connection or UDP session.
type Flow struct {
	log      *Log
	start    time.Time
	peer     Peer
	proto    string
	dst      netip.AddrPort
	alias    atomic.Value
	in, out  atomic.Int64
	ended    atomic.Bool
	reported time.Time
}

func (l *Log) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Start opens a flow from src to dst. proto is "tcp" or "udp".
func (l *Log) Start(proto string, src, dst netip.AddrPort) *Flow {
	f := &Flow{log: l, start: l.now(), proto: proto, dst: dst, peer: Peer{TunnelIP: src.Addr()}}
	f.reported = f.start
	if l.Peers != nil {
		if p, ok := l.Peers(src.Addr()); ok {
			p.TunnelIP = src.Addr()
			f.peer = p
		}
	}
	l.mu.Lock()
	if l.open == nil {
		l.open = map[*Flow]struct{}{}
	}
	l.open[f] = struct{}{}
	l.mu.Unlock()
	return f
}

// Alias names the wire alias a fixed address was sent to.
func (f *Flow) Alias(alias string) { f.alias.Store(alias) }

// In counts bytes the peer sent.
func (f *Flow) In(n int64) { f.in.Add(n) }

// Out counts bytes the peer received.
func (f *Flow) Out(n int64) { f.out.Add(n) }

// End closes the flow with its result and writes its record. Only the first
// call counts.
func (f *Flow) End(result string) {
	if f.ended.Swap(true) {
		return
	}
	f.log.mu.Lock()
	delete(f.log.open, f)
	f.log.mu.Unlock()
	f.emit(result, f.log.now(), false)
}

func (f *Flow) emit(result string, end time.Time, interim bool) {
	if f.log.Emit == nil {
		return
	}
	alias, _ := f.alias.Load().(string)
	f.log.Emit(Record{
		Start: f.start, End: end,
		PeerID: f.peer.ID, PeerName: f.peer.Name, PeerKind: f.peer.Kind,
		PeerTunnelIP: f.peer.TunnelIP.String(), PeerEndpoint: f.peer.Endpoint,
		Proto: f.proto, DstIP: f.dst.Addr().String(), DstPort: f.dst.Port(), DstAlias: alias,
		BytesIn: f.in.Load(), BytesOut: f.out.Load(),
		Result: result, DurationMs: end.Sub(f.start).Milliseconds(), Interim: interim,
	})
}

// Tick writes an interim record for every open flow whose last record is an
// Interval old. Run calls it; a test may call it with its own clock.
func (l *Log) Tick() {
	interval := l.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	now := l.now()
	l.mu.Lock()
	var due []*Flow
	for f := range l.open {
		if now.Sub(f.reported) >= interval {
			f.reported = now
			due = append(due, f)
		}
	}
	l.mu.Unlock()
	for _, f := range due {
		f.emit(OK, now, true)
	}
}

// Run ticks every 10 s until done is closed.
func (l *Log) Run(done <-chan struct{}) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			l.Tick()
		}
	}
}

// Open is the number of open flows.
func (l *Log) Open() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.open)
}
