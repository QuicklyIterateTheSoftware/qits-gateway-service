// Package device runs wireguard-go in this process on the gateway's network
// stack. It is configured through wireguard-go's own UAPI text, in memory:
// there is no UAPI socket.
package device

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Device is the WireGuard device.
type Device struct {
	dev *device.Device
}

// Peer is one peer as the device holds it.
type Peer struct {
	// PublicKey is base64, as network-access hands it out.
	PublicKey string
	// TunnelIP is the peer's one tunnel address.
	TunnelIP netip.Addr
	// Endpoint is where the device last heard the peer, ip:port, or "".
	Endpoint string
	// Keepalive in seconds; 0 is off.
	Keepalive int
}

// State is what the device reports about a peer.
type State struct {
	PublicKey     string
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
	Keepalive     int
}

// Up starts the device on t with the private key (32 raw bytes) and binds
// UDP port. bind nil is the platform's default UDP bind.
func Up(t tun.Device, bind conn.Bind, privateKey []byte, port int, log *slog.Logger) (*Device, error) {
	if len(privateKey) != 32 {
		return nil, fmt.Errorf("device: the private key has %d bytes, not 32", len(privateKey))
	}
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { log.Debug(fmt.Sprintf(format, args...)) },
		Errorf:   func(format string, args ...any) { log.Warn(fmt.Sprintf(format, args...)) },
	}
	d := &Device{dev: device.NewDevice(t, bind, logger)}
	if err := d.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(privateKey), port)); err != nil {
		d.dev.Close()
		return nil, fmt.Errorf("device: configure: %w", err)
	}
	if err := d.dev.Up(); err != nil {
		d.dev.Close()
		return nil, fmt.Errorf("device: up: %w", err)
	}
	return d, nil
}

// Close stops the device.
func (d *Device) Close() { d.dev.Close() }

// Wait is closed when the device stopped.
func (d *Device) Wait() chan struct{} { return d.dev.Wait() }

func keyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("device: %q is not a base64 WireGuard key", b64)
	}
	return hex.EncodeToString(raw), nil
}

// SetPeer adds the peer or changes it in place. Its allowed IPs are replaced
// by its tunnel address; an empty endpoint keeps the one the device has.
func (d *Device) SetPeer(p Peer) error {
	k, err := keyHex(p.PublicKey)
	if err != nil {
		return err
	}
	if !p.TunnelIP.Is4() {
		return fmt.Errorf("device: peer %s has no IPv4 tunnel address", p.PublicKey)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\n", k)
	if p.Endpoint != "" {
		if _, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	fmt.Fprintf(&b, "replace_allowed_ips=true\nallowed_ip=%s/32\n", p.TunnelIP)
	return d.dev.IpcSet(b.String())
}

// SetKeepalive changes only the peer's keepalive.
func (d *Device) SetKeepalive(publicKey string, seconds int) error {
	k, err := keyHex(publicKey)
	if err != nil {
		return err
	}
	return d.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npersistent_keepalive_interval=%d\n", k, seconds))
}

// RemovePeer removes the peer.
func (d *Device) RemovePeer(publicKey string) error {
	k, err := keyHex(publicKey)
	if err != nil {
		return err
	}
	return d.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", k))
}

// ListenPort is the UDP port the device is bound to.
func (d *Device) ListenPort() (int, error) {
	raw, err := d.dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			return strconv.Atoi(v)
		}
	}
	return 0, fmt.Errorf("device: no listen port")
}

// Peers reads every peer's endpoint, handshake and counters.
func (d *Device) Peers() ([]State, error) {
	raw, err := d.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	return parse(raw), nil
}

func parse(raw string) []State {
	var out []State
	var cur *State
	var sec, nsec int64
	flush := func() {
		if cur != nil {
			if sec != 0 || nsec != 0 {
				cur.LastHandshake = time.Unix(sec, nsec)
			}
			out = append(out, *cur)
		}
		sec, nsec = 0, 0
	}
	s := bufio.NewScanner(strings.NewReader(raw))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur = &State{}
			if b, err := hex.DecodeString(v); err == nil {
				cur.PublicKey = base64.StdEncoding.EncodeToString(b)
			}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "persistent_keepalive_interval":
			if cur != nil {
				cur.Keepalive, _ = strconv.Atoi(v)
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	flush()
	return out
}
