package flowlog

import (
	"net/netip"
	"testing"
	"time"
)

func TestOneRecordPerFlowAndInterimForLongFlows(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var got []Record
	l := &Log{
		Emit: func(r Record) { got = append(got, r) },
		Now:  func() time.Time { return now },
		Peers: func(a netip.Addr) (Peer, bool) {
			return Peer{ID: "p1", Name: "phone", Kind: "DEVICE", Endpoint: "1.2.3.4:5"}, a == netip.MustParseAddr("100.96.0.10")
		},
	}
	f := l.Start("tcp", netip.MustParseAddrPort("100.96.0.10:40000"), netip.MustParseAddrPort("10.231.0.5:443"))
	f.In(10)
	f.Out(20)
	now = now.Add(4 * time.Minute)
	l.Tick()
	if len(got) != 0 {
		t.Fatalf("an interim record before 5 minutes: %+v", got)
	}
	now = now.Add(time.Minute)
	l.Tick()
	if len(got) != 1 || !got[0].Interim || got[0].BytesOut != 20 {
		t.Fatalf("interim: %+v", got)
	}
	now = now.Add(time.Second)
	f.End(Reset)
	f.End(OK)
	if len(got) != 2 || l.Open() != 0 {
		t.Fatalf("records %+v, open %d", got, l.Open())
	}
	r := got[1]
	if r.Interim || r.Result != Reset || r.PeerID != "p1" || r.PeerTunnelIP != "100.96.0.10" || r.PeerEndpoint != "1.2.3.4:5" ||
		r.DstIP != "10.231.0.5" || r.DstPort != 443 || r.DurationMs != 301000 || r.BytesIn != 10 {
		t.Fatalf("final: %+v", r)
	}
}

func TestAnUnknownPeerKeepsItsAddress(t *testing.T) {
	var got Record
	l := &Log{Emit: func(r Record) { got = r }}
	l.Start("udp", netip.MustParseAddrPort("100.96.0.99:1"), netip.MustParseAddrPort("100.96.0.1:53")).End(OK)
	if got.PeerTunnelIP != "100.96.0.99" || got.PeerID != "" || got.Proto != "udp" {
		t.Fatalf("got %+v", got)
	}
}
