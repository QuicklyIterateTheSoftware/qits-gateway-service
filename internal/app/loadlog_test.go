package app

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/forward"
)

// recordSink keeps the attributes of every record it handles.
type recordSink struct {
	mu   sync.Mutex
	recs map[string]map[string]any
}

func (s *recordSink) Enabled(context.Context, slog.Level) bool { return true }
func (s *recordSink) WithAttrs([]slog.Attr) slog.Handler       { return s }
func (s *recordSink) WithGroup(string) slog.Handler            { return s }
func (s *recordSink) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.Any(); return true })
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[r.Message] = attrs
	return nil
}

// The load record carries the stack's TCP sender counters (qits-5360).
func TestLoadLogCarriesTCPSenderCounters(t *testing.T) {
	w := newWorld(t)
	sink := &recordSink{recs: map[string]map[string]any{}}
	log := slog.New(sink)
	g, err := Start(Options{
		Config: testConfig(t.TempDir()), Poller: &stubPoller{}, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: time.Hour,
		Limits:   forward.Limits{MaxUDP: 8, ShedIdle: time.Hour},
		Pressure: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	tcp := g.TUN.Stack.Stats().TCP
	tcp.SegmentsSent.IncrementBy(100)
	tcp.Retransmits.IncrementBy(7)
	tcp.FastRetransmit.IncrementBy(3)
	tcp.SACKRecovery.IncrementBy(2)
	tcp.Timeouts.IncrementBy(5)
	tcp.SpuriousRecovery.IncrementBy(1)
	g.LogLoad()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	rec, ok := sink.recs["load"]
	if !ok {
		t.Fatal("no load record")
	}
	for key, want := range map[string]uint64{
		"tcpSegmentsSent": 100, "tcpRetransmits": 7, "tcpFastRetransmit": 3,
		"tcpSackRecovery": 2, "tcpTimeouts": 5, "tcpSpuriousRecovery": 1,
	} {
		if got, ok := rec[key].(uint64); !ok || got != want {
			t.Errorf("%s = %v (%T), want %d", key, rec[key], rec[key], want)
		}
	}
}
