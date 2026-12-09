package peers

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/device"
)

type fakeDevice struct {
	peers map[string]device.Peer
	ops   []string
	state map[string]device.State
}

func newFake() *fakeDevice {
	return &fakeDevice{peers: map[string]device.Peer{}, state: map[string]device.State{}}
}

func (f *fakeDevice) SetPeer(p device.Peer) error {
	f.peers[p.PublicKey] = p
	f.ops = append(f.ops, fmt.Sprintf("set %s %s %s ka=%d", p.PublicKey, p.TunnelIP, p.Endpoint, p.Keepalive))
	return nil
}

func (f *fakeDevice) SetKeepalive(k string, s int) error {
	p := f.peers[k]
	p.Keepalive = s
	f.peers[k] = p
	f.ops = append(f.ops, fmt.Sprintf("keepalive %s %d", k, s))
	return nil
}

func (f *fakeDevice) RemovePeer(k string) error {
	delete(f.peers, k)
	f.ops = append(f.ops, "remove "+k)
	return nil
}

func (f *fakeDevice) Peers() ([]device.State, error) {
	var out []device.State
	for k := range f.peers {
		s := f.state[k]
		s.PublicKey = k
		out = append(out, s)
	}
	return out, nil
}

func manager(t *testing.T, dir string, d Device) *Manager {
	return &Manager{Device: d, StateDir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestApplyChangesOnePeerAtATime(t *testing.T) {
	d := newFake()
	m := manager(t, t.TempDir(), d)
	if err := m.Boot(nil, time.Time{}); err != nil || !m.Ready() {
		t.Fatalf("boot: %v, ready %v", err, m.Ready())
	}
	a := Answer{Revision: "r1", Peers: []Peer{
		{PeerID: "1", Kind: "DEVICE", Name: "phone", PublicKey: "A", TunnelIP: "100.96.0.10"},
		{PeerID: "2", Kind: "NODE", Name: "node-a", PublicKey: "B", TunnelIP: "100.96.0.11"},
	}}
	if err := m.Apply(a); err != nil {
		t.Fatal(err)
	}
	if len(d.peers) != 2 || m.Revision() != "r1" {
		t.Fatalf("after r1: %v %s", d.peers, m.Revision())
	}
	d.ops = nil
	// B revoked, A renamed, C added.
	a = Answer{Revision: "r2", Peers: []Peer{
		{PeerID: "1", Kind: "DEVICE", Name: "phone 2", PublicKey: "A", TunnelIP: "100.96.0.10"},
		{PeerID: "3", Kind: "DEVICE", Name: "laptop", PublicKey: "C", TunnelIP: "100.96.0.12"},
	}}
	if err := m.Apply(a); err != nil {
		t.Fatal(err)
	}
	if len(d.ops) != 2 || d.ops[0] != "remove B" || d.ops[1] != "set C 100.96.0.12  ka=0" {
		t.Fatalf("ops %v: want only the removal of B and the addition of C", d.ops)
	}
	p, ok := m.Lookup(netip.MustParseAddr("100.96.0.10"))
	if !ok || p.Name != "phone 2" || p.ID != "1" {
		t.Fatalf("lookup: %+v %v", p, ok)
	}
	if _, ok := m.Lookup(netip.MustParseAddr("100.96.0.11")); ok {
		t.Fatal("the revoked peer is still looked up")
	}
}

func TestBootRestoresTheSnapshotWithEndpointsAndAKick(t *testing.T) {
	dir := t.TempDir()
	snap := Snapshot{Revision: "r9", SavedAt: time.Now().Add(-time.Hour), Peers: []Saved{
		{Peer: Peer{PeerID: "1", PublicKey: "A", TunnelIP: "100.96.0.10"}, Endpoint: "1.2.3.4:5"},
		{Peer: Peer{PeerID: "2", PublicKey: "B", TunnelIP: "100.96.0.11"}},
		{Peer: Peer{PeerID: "3", PublicKey: "C", TunnelIP: "100.96.0.12"}, Endpoint: "9.9.9.9:9"},
	}}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(filepath.Join(dir, SnapshotFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	d := newFake()
	m := manager(t, dir, d)
	// The edge's file is newer: its endpoints win; B gets one it had none of.
	edge := map[string]string{"B": "5.6.7.8:9", "C": "7.7.7.7:7"}
	if err := m.Boot(edge, time.Now()); err != nil {
		t.Fatal(err)
	}
	if m.Revision() != "r9" || !m.Ready() {
		t.Fatalf("revision %s ready %v", m.Revision(), m.Ready())
	}
	want := map[string]device.Peer{
		"A": {PublicKey: "A", TunnelIP: netip.MustParseAddr("100.96.0.10"), Endpoint: "1.2.3.4:5", Keepalive: 25},
		"B": {PublicKey: "B", TunnelIP: netip.MustParseAddr("100.96.0.11"), Endpoint: "5.6.7.8:9", Keepalive: 25},
		"C": {PublicKey: "C", TunnelIP: netip.MustParseAddr("100.96.0.12"), Endpoint: "7.7.7.7:7", Keepalive: 25},
	}
	for k, w := range want {
		if d.peers[k] != w {
			t.Fatalf("peer %s: %+v, want %+v", k, d.peers[k], w)
		}
	}
	// A handshake ends the kick, and a new endpoint is saved.
	d.state["A"] = device.State{Endpoint: "1.2.3.4:6", LastHandshake: time.Now()}
	if err := m.Sync(); err != nil {
		t.Fatal(err)
	}
	if d.peers["A"].Keepalive != 0 || d.peers["B"].Keepalive != 25 {
		t.Fatalf("keepalives after the handshake: A %d, B %d", d.peers["A"].Keepalive, d.peers["B"].Keepalive)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, SnapshotFile))
	var saved Snapshot
	_ = json.Unmarshal(raw, &saved)
	if saved.Peers[0].Endpoint != "1.2.3.4:6" || saved.Revision != "r9" {
		t.Fatalf("saved %+v", saved)
	}
}

func TestBootKeepsTheSnapshotEndpointsOverAnOlderEdgeFile(t *testing.T) {
	dir := t.TempDir()
	snap := Snapshot{Revision: "r1", SavedAt: time.Now(), Peers: []Saved{
		{Peer: Peer{PeerID: "1", PublicKey: "A", TunnelIP: "100.96.0.10"}, Endpoint: "1.2.3.4:5"},
	}}
	raw, _ := json.Marshal(snap)
	_ = os.WriteFile(filepath.Join(dir, SnapshotFile), raw, 0o600)
	d := newFake()
	if err := manager(t, dir, d).Boot(map[string]string{"A": "7.7.7.7:7"}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if d.peers["A"].Endpoint != "1.2.3.4:5" {
		t.Fatalf("endpoint %s, want the snapshot's", d.peers["A"].Endpoint)
	}
}

// A saved peer with no handshake StrandedAfter the start is named once.
func TestStrandedPeersAreNamedOnce(t *testing.T) {
	dir := t.TempDir()
	snap := Snapshot{Revision: "r1", SavedAt: time.Now(), Peers: []Saved{
		{Peer: Peer{PeerID: "1", Name: "phone", PublicKey: "A", TunnelIP: "100.96.0.10"}, Endpoint: "203.0.113.1:5000"},
		{Peer: Peer{PeerID: "2", Name: "node", PublicKey: "B", TunnelIP: "100.96.0.11"}, Endpoint: "203.0.113.2:5000"},
	}}
	raw, _ := json.Marshal(snap)
	os.WriteFile(filepath.Join(dir, SnapshotFile), raw, 0o600)
	d := newFake()
	var out recorder
	m := &Manager{Device: d, StateDir: dir, Log: slog.New(slog.NewJSONHandler(&out, nil)), StrandedAfter: time.Millisecond}
	if err := m.Boot(nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	d.state["B"] = device.State{LastHandshake: time.Now()}
	time.Sleep(2 * time.Millisecond)
	_ = m.Sync()
	_ = m.Sync()
	lines := out.lines("saved peers made no handshake")
	if len(lines) != 1 {
		t.Fatalf("want one warning, got %d: %v", len(lines), lines)
	}
	var rec struct {
		Count int      `json:"count"`
		Names []string `json:"names"`
	}
	json.Unmarshal([]byte(lines[0]), &rec)
	if rec.Count != 1 || len(rec.Names) != 1 || rec.Names[0] != "phone" {
		t.Fatalf("the warning: %s", lines[0])
	}
}

type recorder struct{ b []byte }

func (r *recorder) Write(p []byte) (int, error) { r.b = append(r.b, p...); return len(p), nil }

func (r *recorder) lines(msg string) []string {
	var out []string
	for _, l := range strings.Split(string(r.b), "\n") {
		if strings.Contains(l, msg) {
			out = append(out, l)
		}
	}
	return out
}
