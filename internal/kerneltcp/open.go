package kerneltcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	// Congestion is the congestion control of the peers' connections.
	Congestion = "bbr"
	// SendBuffer and ReceiveBuffer bound what the kernel holds per connection;
	// it counts its own overhead too, so it takes up to twice as much memory.
	// Measured at 14 ms round trip and 2 % loss: 21 MB/s.
	SendBuffer    = 512 << 10
	ReceiveBuffer = 256 << 10

	device  = "qits-tcp0"
	caps    = 1<<unix.CAP_NET_ADMIN | 1<<unix.CAP_MKNOD
	tunNode = "/dev/net/tun"
)

// Open makes the TUN device and the listener for New. It needs NET_ADMIN,
// which the binary may raise by its file capability (docker/Dockerfile) when
// the deployment grants it. Open gives up every capability before it returns,
// also when it fails.
func Open(mtu int) (dev tun.Device, ln net.Listener, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if dropErr := dropCapabilities(); dropErr != nil {
			err = errors.Join(err, fmt.Errorf("kerneltcp: give up the capabilities: %w", dropErr))
		}
		if err != nil {
			if ln != nil {
				ln.Close()
			}
			if dev != nil {
				dev.Close()
			}
			dev, ln = nil, nil
		}
	}()
	raiseCapabilities()
	if dev, err = createTUN(mtu); err != nil {
		return dev, nil, err
	}
	ln, err = listen()
	return dev, ln, err
}

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct{ effective, permitted, inheritable uint32 }

// raiseCapabilities makes those of caps effective that the process may have,
// on this thread. What is missing shows in the call that needs it.
func raiseCapabilities() {
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var d [2]unix.CapUserData
	if unix.Capget(&h, &d[0]) != nil {
		return
	}
	d[0].Effective |= d[0].Permitted & caps
	_ = unix.Capset(&h, &d[0])
}

// dropCapabilities gives up every capability on every thread, for good.
func dropCapabilities() error {
	h := capHeader{version: unix.LINUX_CAPABILITY_VERSION_3}
	var d [2]capData
	_, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d)), 0)
	runtime.KeepAlive(&h)
	runtime.KeepAlive(&d)
	if e != 0 {
		return e
	}
	return nil
}

// openTUN opens the TUN driver. A container has no node for it, so one is made
// and removed again.
func openTUN() (int, error) {
	fd, err := unix.Open(tunNode, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	dir, err := os.MkdirTemp("", "qits-tun")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(dir)
	node := filepath.Join(dir, "tun")
	if err := unix.Mknod(node, unix.S_IFCHR|0o600, int(unix.Mkdev(10, 200))); err != nil {
		return -1, fmt.Errorf("make the node: %w", err)
	}
	return unix.Open(node, unix.O_RDWR|unix.O_CLOEXEC, 0)
}

func createTUN(mtu int) (tun.Device, error) {
	fd, err := openTUN()
	if err != nil {
		return nil, fmt.Errorf("kerneltcp: open the TUN driver: %w", err)
	}
	if err := configure(fd, mtu); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("kerneltcp: %s: %w", device, err)
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("kerneltcp: %s: %w", device, err)
	}
	return dev, nil
}

// configure creates the interface with Local's address and brings it up.
func configure(fd, mtu int) error {
	ifr, err := unix.NewIfreq(device)
	if err != nil {
		return err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return fmt.Errorf("create: %w", err)
	}
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	mask := net.CIDRMask(Net.Bits(), 32)
	for _, step := range []struct {
		name string
		req  uint
		set  func(*unix.Ifreq) error
	}{
		{"MTU", unix.SIOCSIFMTU, func(r *unix.Ifreq) error { r.SetUint32(uint32(mtu)); return nil }},
		{"address", unix.SIOCSIFADDR, func(r *unix.Ifreq) error { return r.SetInet4Addr(Local.AsSlice()) }},
		{"netmask", unix.SIOCSIFNETMASK, func(r *unix.Ifreq) error { return r.SetInet4Addr(mask) }},
		{"up", unix.SIOCSIFFLAGS, func(r *unix.Ifreq) error { r.SetUint16(unix.IFF_UP | unix.IFF_RUNNING); return nil }},
	} {
		r, err := unix.NewIfreq(device)
		if err != nil {
			return err
		}
		if err := step.set(r); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		if err := unix.IoctlIfreq(s, step.req, r); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

// listen opens the listener. Its connections inherit the congestion control
// and the buffer sizes; to go past the host's limit the sizes need NET_ADMIN.
func listen() (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(raw uintptr) {
			fd := int(raw)
			if err = unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, Congestion); err != nil {
				err = fmt.Errorf("congestion control %s: %w", Congestion, err)
				return
			}
			if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, SendBuffer); err != nil {
				err = fmt.Errorf("send buffer: %w", err)
				return
			}
			if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, ReceiveBuffer); err != nil {
				err = fmt.Errorf("receive buffer: %w", err)
			}
		}); e != nil {
			return e
		}
		return err
	}}
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(context.Background(), "tcp4", net.JoinHostPort(Local.String(), "0"))
	if err != nil {
		return nil, fmt.Errorf("kerneltcp: listen: %w", err)
	}
	return ln, nil
}
