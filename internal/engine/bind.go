package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// pinnedBind is a WireGuard UDP transport whose sockets are tied to the
// physical network. It is only used for profiles without ProxyGuard.
type pinnedBind struct {
	pin func(fd int) error

	mu     sync.Mutex
	v4, v6 *net.UDPConn
}

var _ conn.Bind = (*pinnedBind)(nil)

func (b *pinnedBind) listen(network string, port uint16) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var perr error
		if err := c.Control(func(fd uintptr) { perr = b.pin(int(fd)) }); err != nil {
			return err
		}
		return perr
	}}
	addr := netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	if network == "udp6" {
		addr = netip.AddrPortFrom(netip.IPv6Unspecified(), port)
	}
	c, err := lc.ListenPacket(context.Background(), network, addr.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func (b *pinnedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	v4, err4 := b.listen("udp4", port)
	if err4 == nil {
		port = uint16(v4.LocalAddr().(*net.UDPAddr).Port)
	}
	v6, err6 := b.listen("udp6", port)
	if err4 != nil && err6 != nil {
		return nil, 0, errors.Join(err4, err6)
	}
	var fns []conn.ReceiveFunc
	if err4 == nil {
		b.v4 = v4
		fns = append(fns, receiver(v4))
	}
	if err6 == nil {
		b.v6 = v6
		fns = append(fns, receiver(v6))
		port = uint16(v6.LocalAddr().(*net.UDPAddr).Port)
	}
	return fns, port, nil
}

func receiver(c *net.UDPConn) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
		return 1, nil
	}
}

func (b *pinnedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err4, err6 error
	if b.v4 != nil {
		err4 = b.v4.Close()
		b.v4 = nil
	}
	if b.v6 != nil {
		err6 = b.v6.Close()
		b.v6 = nil
	}
	return errors.Join(err4, err6)
}

func (b *pinnedBind) SetMark(uint32) error { return nil }
func (b *pinnedBind) BatchSize() int       { return 1 }

func (b *pinnedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.v4
	if e.Addr().Is6() {
		c = b.v6
	}
	b.mu.Unlock()
	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, e.AddrPort); err != nil {
			return err
		}
	}
	return nil
}

func (b *pinnedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}
