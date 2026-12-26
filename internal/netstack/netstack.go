// Package netstack is the gateway's network stack: a gVisor TCP/IP stack in
// this process. It takes every SYN, UDP datagram and ICMP message of the
// peers. Accepted TCP connections move to the kernel (internal/kerneltcp);
// without NET_ADMIN they stay here.
//
// The stack runs in promiscuous mode with spoofing: it accepts a packet for
// any destination and answers from that destination, so a forwarder can
// terminate a peer's TCP or UDP flow to any address and dial it on its behalf.
package netstack

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nic tcpip.NICID = 1

// TCP buffer sizes per flow (qits-3554). gVisor's defaults are 1 MiB, and the
// receive buffer grows to 4 MiB. A peer that reads slower than a service
// sends fills the send buffer, so these sizes bound what one flow holds.
// 512 KiB still carries about 140 Mbit/s at 30 ms round trip.
const (
	SendBuffer    = 512 << 10
	ReceiveBuffer = 256 << 10
	MaxBuffer     = 512 << 10
)

// TUN is the stack seen as WireGuard's tun.Device.
type TUN struct {
	Stack  *stack.Stack
	ep     *channel.Endpoint
	self   tcpip.Address
	mtu    int
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

// New makes the stack with the gateway's own address (100.96.0.1), which is
// the only address that answers ICMP echo.
func New(self netip.Addr, mtu int) (*TUN, error) {
	if !self.Is4() {
		return nil, fmt.Errorf("netstack: %s is not an IPv4 address", self)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return nil, fmt.Errorf("netstack: TCP SACK: %v", err)
	}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: SendBuffer, Max: MaxBuffer}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd); err != nil {
		return nil, fmt.Errorf("netstack: TCP send buffer: %v", err)
	}
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: ReceiveBuffer, Max: MaxBuffer}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv); err != nil {
		return nil, fmt.Errorf("netstack: TCP receive buffer: %v", err)
	}
	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(nic, ep); err != nil {
		return nil, fmt.Errorf("netstack: NIC: %v", err)
	}
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return nil, fmt.Errorf("netstack: promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return nil, fmt.Errorf("netstack: spoofing: %v", err)
	}
	addr := tcpip.AddrFrom4(self.As4())
	if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("netstack: address %s: %v", self, err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	ctx, cancel := context.WithCancel(context.Background())
	t := &TUN{Stack: s, ep: ep, self: addr, mtu: mtu, events: make(chan tun.Event, 1), ctx: ctx, cancel: cancel}
	t.events <- tun.EventUp
	return t, nil
}

// Forward installs the TCP and UDP forwarders: every TCP SYN and every UDP
// datagram that no endpoint of this stack holds goes to them.
func (t *TUN) Forward(onTCP func(*tcp.ForwarderRequest), onUDP func(*udp.ForwarderRequest)) {
	t.Stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(t.Stack, ReceiveBuffer, 1024, onTCP).HandlePacket)
	t.Stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(t.Stack, onUDP).HandlePacket)
}

// Name is the device's name in WireGuard's logs.
func (t *TUN) Name() (string, error) { return "netstack", nil }

// File is nil: there is no kernel device.
func (t *TUN) File() *os.File { return nil }

// Events says the device is up, once.
func (t *TUN) Events() <-chan tun.Event { return t.events }

// MTU of the tunnel.
func (t *TUN) MTU() (int, error) { return t.mtu, nil }

// BatchSize is one packet per Read.
func (t *TUN) BatchSize() int { return 1 }

// Read hands WireGuard the next packet the stack sends to a peer.
func (t *TUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := t.ep.ReadContext(t.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	view := pkt.ToView()
	pkt.DecRef()
	defer view.Release()
	n, err := view.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

// Write takes the packets WireGuard decrypted from peers into the stack.
// IPv6 is not routed. An ICMP echo request is answered only for the gateway's
// own address: the stack is promiscuous, and would otherwise answer a ping to
// any address as if that host were up.
func (t *TUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		if packet[0]>>4 != 4 {
			if packet[0]>>4 == 6 {
				continue
			}
			return 0, syscall.EAFNOSUPPORT
		}
		if t.dropped(packet) {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

// dropped is true for an ICMP echo request to any address but the gateway's.
func (t *TUN) dropped(packet []byte) bool {
	ip := header.IPv4(packet)
	if !ip.IsValid(len(packet)) || ip.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return false
	}
	if ip.DestinationAddress() == t.self {
		return false
	}
	payload := ip.Payload()
	return len(payload) >= header.ICMPv4MinimumSize && header.ICMPv4(payload).Type() == header.ICMPv4Echo
}

// Close stops the stack.
func (t *TUN) Close() error {
	t.once.Do(func() {
		t.cancel()
		t.Stack.RemoveNIC(nic)
		t.Stack.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}
