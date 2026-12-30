package netcfg

import (
	"net"
	"syscall"
	"time"
)

func dialPinned(addr string, u Uplink) error {
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var perr error
		if err := c.Control(func(fd uintptr) { perr = PinSocket(int(fd), u) }); err != nil {
			return err
		}
		return perr
	}}
	c, err := d.Dial("tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}
