package kerneltcp

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Conn is a peer's connection in the kernel.
type Conn struct {
	net.Conn
	f *flow
}

// Close closes the connection; its addresses stay mapped while the kernel
// sends the rest (linger).
func (c *Conn) Close() error {
	c.f.closed.Store(true)
	return c.Conn.Close()
}

// CloseWrite ends the sending side.
func (c *Conn) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return c.Close()
}

// Abort resets the connection and drops what it still holds.
func (c *Conn) Abort() {
	c.f.closed.Store(true)
	abort(c.Conn)
}

func abort(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// Queued is the bytes the kernel holds for the connection: received and not
// read, and sent and not acknowledged.
func (c *Conn) Queued() int64 {
	var n int64
	c.control(func(fd int) {
		for _, req := range []uint{unix.SIOCINQ, unix.SIOCOUTQ} {
			if v, err := unix.IoctlGetInt(fd, req); err == nil {
				n += int64(v)
			}
		}
	})
	return n
}

// Watch ends the connection when the peer vanished: keepalive while it is
// quiet, timeout while data waits for an acknowledgement.
func (c *Conn) Watch(idle, interval time.Duration, count int, timeout time.Duration) {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: idle, Interval: interval, Count: count})
	}
	c.control(func(fd int) {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(timeout.Milliseconds()))
	})
}

func (c *Conn) control(f func(fd int)) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return
	}
	if raw, err := sc.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { f(int(fd)) })
	}
}
