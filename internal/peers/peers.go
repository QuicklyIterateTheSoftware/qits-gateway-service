// Package peers keeps the device's peers equal to network-access' ACTIVE
// peers, and keeps a snapshot of them with their endpoints in the state volume.
//
//   - At boot the snapshot is applied before network-access is asked, with
//     each saved endpoint and a keepalive, so the gateway starts the
//     handshakes itself. A peer's keepalive is turned off again after its
//     first handshake: phones should not be woken every 25 s.
//   - Then a long-poll asks for changes; each difference is applied to one
//     peer. The device's peer set is never replaced as a whole.
//   - Every 10 s the endpoints are read from the device and saved when they
//     changed. Handshakes and endpoint changes are logged on qits.gateway.peer.
package peers

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/device"
	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/key"
)

// Logger is the logger name of peer events.
const Logger = "qits.gateway.peer"

// Device is what the manager needs of the WireGuard device.
type Device interface {
	SetPeer(device.Peer) error
	SetKeepalive(publicKey string, seconds int) error
	RemovePeer(publicKey string) error
	Peers() ([]device.State, error)
}

// Poller is the peer long-poll.
type Poller interface {
	Poll(ctx context.Context, after string, wait time.Duration) (Answer, error)
}

// Saved is a peer in the snapshot.
type Saved struct {
	Peer
	Endpoint string `json:"endpoint,omitempty"`
}

// Snapshot is peers.json.
type Snapshot struct {
	Revision string    `json:"revision"`
	SavedAt  time.Time `json:"savedAt"`
	Peers    []Saved   `json:"peers"`
}

// SnapshotFile is the snapshot's name in the state volume.
const SnapshotFile = "peers.json"

// Manager keeps the peers.
type Manager struct {
	Device   Device
	Poller   Poller
	StateDir string
	Log      *slog.Logger
	// Kick is the keepalive set at boot on peers with a saved endpoint; zero is 25 s.
	Kick int
	// Wait is the long-poll's wait.
	Wait time.Duration
	// StrandedAfter is when Sync names the saved peers that made no
	// handshake since the start; zero is 2 minutes.
	StrandedAfter time.Duration

	mu       sync.Mutex
	peers    map[string]*entry // by public key
	byIP     map[netip.Addr]*entry
	revision string
	ready    atomic.Bool
	booted   time.Time
	dirty    bool // an endpoint changed outside Sync and is not saved
	stranded bool // the stranded peers were logged
}

type entry struct {
	Saved
	ip        netip.Addr
	kicking   bool
	handshake time.Time
}

// Ready is true once the device holds a peer set: the snapshot's (an absent
// snapshot is the empty set) or network-access'.
func (m *Manager) Ready() bool { return m.ready.Load() }

// Count is the number of peers the device holds.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.peers)
}

// Boot applies the snapshot. edge are the edge's endpoints (key.EdgeEndpoints),
// used where they are newer than the snapshot.
func (m *Manager) Boot(edge map[string]string, edgeAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers, m.byIP, m.booted = map[string]*entry{}, map[netip.Addr]*entry{}, time.Now()
	var snap Snapshot
	raw, err := os.ReadFile(filepath.Join(m.StateDir, SnapshotFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(raw, &snap); err != nil {
			m.Log.Warn("the peer snapshot is unreadable; starting with no peers", "error", err)
			snap = Snapshot{}
		}
	}
	m.revision = snap.Revision
	kick := m.Kick
	if kick <= 0 {
		kick = 25
	}
	newer := edgeAt.After(snap.SavedAt)
	set := 0
	for _, s := range snap.Peers {
		if e, ok := edge[s.PublicKey]; ok && (newer || s.Endpoint == "") {
			s.Endpoint = e
		}
		en, err := m.apply(s, kick)
		if err != nil {
			m.Log.Warn("a saved peer could not be set", "peerId", s.PeerID, "error", err)
			continue
		}
		if en.Endpoint != "" {
			set++
		}
	}
	m.Log.Info("peers restored from the snapshot", "peers", len(m.peers), "withEndpoint", set, "revision", m.revision)
	m.ready.Store(true)
	return nil
}

// apply sets one peer on the device and in the maps. kick > 0 sets that
// keepalive when the peer has an endpoint.
func (m *Manager) apply(s Saved, kick int) (*entry, error) {
	ip, err := netip.ParseAddr(s.TunnelIP)
	if err != nil {
		return nil, err
	}
	p := device.Peer{PublicKey: s.PublicKey, TunnelIP: ip, Endpoint: s.Endpoint}
	en := &entry{Saved: s, ip: ip}
	if kick > 0 && s.Endpoint != "" {
		p.Keepalive, en.kicking = kick, true
	}
	if err := m.Device.SetPeer(p); err != nil {
		return nil, err
	}
	if old, ok := m.peers[s.PublicKey]; ok {
		delete(m.byIP, old.ip)
		en.handshake = old.handshake
		if s.Endpoint == "" {
			en.Endpoint = old.Endpoint
		}
	}
	m.peers[s.PublicKey] = en
	m.byIP[ip] = en
	return en, nil
}

// Apply makes the device's peers equal to the answer, one peer at a time.
func (m *Manager) Apply(a Answer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peers == nil {
		m.peers, m.byIP = map[string]*entry{}, map[netip.Addr]*entry{}
	}
	want := map[string]Peer{}
	for _, p := range a.Peers {
		want[p.PublicKey] = p
	}
	var errs []error
	for k, en := range m.peers {
		if _, ok := want[k]; ok {
			continue
		}
		if err := m.Device.RemovePeer(k); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(m.peers, k)
		delete(m.byIP, en.ip)
		m.Log.Info("peer removed", "peerId", en.PeerID, "peerName", en.Name, "peerKind", en.Kind, "peerTunnelIp", en.TunnelIP)
	}
	for k, p := range want {
		old, ok := m.peers[k]
		switch {
		case !ok:
			if _, err := m.apply(Saved{Peer: p}, 0); err != nil {
				errs = append(errs, err)
				continue
			}
			m.Log.Info("peer added", "peerId", p.PeerID, "peerName", p.Name, "peerKind", p.Kind, "peerTunnelIp", p.TunnelIP)
		case old.TunnelIP != p.TunnelIP:
			if _, err := m.apply(Saved{Peer: p, Endpoint: old.Endpoint}, 0); err != nil {
				errs = append(errs, err)
				continue
			}
			m.Log.Info("peer changed its tunnel address", "peerId", p.PeerID, "from", old.TunnelIP, "to", p.TunnelIP)
		default:
			old.Peer = p
		}
	}
	if len(errs) == 0 {
		m.revision = a.Revision
	}
	m.ready.Store(true)
	if err := m.saveLocked(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Revision is the revision the device's peers are at.
func (m *Manager) Revision() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revision
}

// RunPoll long-polls until ctx ends, backing off from 1 s to 30 s on errors.
func (m *Manager) RunPoll(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		asked := time.Now()
		a, err := m.Poller.Poll(ctx, m.Revision(), m.Wait)
		if err == nil && a.Revision == m.Revision() {
			backoff = time.Second
			if time.Since(asked) < time.Second {
				// An answer that did not wait must not make a busy loop.
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
			}
			continue
		}
		if err == nil {
			err = m.Apply(a)
			if err == nil {
				backoff = time.Second
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		m.Log.Warn("the peer list could not be read or applied; retrying", "error", err, "retryIn", backoff.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// Sync reads the endpoints and handshakes from the device once: it logs
// handshakes and endpoint changes, ends boot keepalives after a handshake,
// and saves the snapshot when an endpoint changed.
func (m *Manager) Sync() error {
	states, err := m.Device.Peers()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, s := range states {
		en, ok := m.peers[s.PublicKey]
		if !ok {
			continue
		}
		if s.Endpoint != "" && s.Endpoint != en.Endpoint {
			m.Log.Info("peer endpoint changed", "peerId", en.PeerID, "peerName", en.Name, "from", en.Endpoint, "to", s.Endpoint)
			en.Endpoint = s.Endpoint
			changed = true
		}
		if s.LastHandshake.After(en.handshake) {
			// A session is rekeyed every 2 minutes; log only a peer that
			// connects, or comes back after 3 minutes without a handshake.
			if en.handshake.IsZero() || s.LastHandshake.Sub(en.handshake) > 3*time.Minute {
				m.Log.Info("peer handshake", "peerId", en.PeerID, "peerName", en.Name, "peerKind", en.Kind, "peerEndpoint", s.Endpoint, "sinceBootMs", time.Since(m.booted).Milliseconds())
			}
			en.handshake = s.LastHandshake
			if en.kicking {
				if err := m.Device.SetKeepalive(s.PublicKey, 0); err == nil {
					en.kicking = false
				}
			}
		}
	}
	m.logStrandedLocked()
	if changed || m.dirty {
		return m.saveLocked()
	}
	return nil
}

// logStrandedLocked warns once, StrandedAfter the start, about saved peers
// that made no handshake yet. A peer may just be offline. But a stale UDP
// conntrack entry on the host, left from the task before, also looks like
// this (qits-3554).
func (m *Manager) logStrandedLocked() {
	after := m.StrandedAfter
	if after <= 0 {
		after = 2 * time.Minute
	}
	if m.stranded || time.Since(m.booted) < after {
		return
	}
	m.stranded = true
	var names []string
	for _, en := range m.peers {
		if en.kicking {
			names = append(names, en.Name)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	m.Log.Warn("saved peers made no handshake since the start; offline, or held by a stale conntrack entry on the host",
		"count", len(names), "peers", len(m.peers), "names", names, "sinceBootMs", time.Since(m.booted).Milliseconds())
}

// RunSync calls Sync every interval until ctx ends.
func (m *Manager) RunSync(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Sync(); err != nil {
				m.Log.Warn("the endpoints could not be read or saved", "error", err)
			}
		}
	}
}

func (m *Manager) saveLocked() error {
	m.dirty = false
	snap := Snapshot{Revision: m.revision, SavedAt: time.Now().UTC()}
	for _, en := range m.peers {
		snap.Peers = append(snap.Peers, en.Saved)
	}
	sort.Slice(snap.Peers, func(a, b int) bool { return snap.Peers[a].TunnelIP < snap.Peers[b].TunnelIP })
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return key.WriteFile(filepath.Join(m.StateDir, SnapshotFile), append(raw, '\n'))
}

// Lookup names the peer behind a tunnel address, for the flow log.
func (m *Manager) Lookup(ip netip.Addr) (flowlog.Peer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	en, ok := m.byIP[ip]
	if !ok {
		return flowlog.Peer{}, false
	}
	if en.Endpoint == "" && m.Device != nil {
		// A new peer: its endpoint is not saved until the next Sync.
		m.mu.Unlock()
		states, err := m.Device.Peers()
		m.mu.Lock()
		if err == nil {
			for _, s := range states {
				if s.PublicKey == en.PublicKey && s.Endpoint != "" {
					en.Endpoint, m.dirty = s.Endpoint, true
				}
			}
		}
	}
	return flowlog.Peer{ID: en.PeerID, Name: en.Name, Kind: en.Kind, TunnelIP: ip, Endpoint: en.Endpoint}, true
}
