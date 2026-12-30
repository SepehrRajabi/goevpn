package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

const (
	// upgradeProto names the ProxyGuard protocol: after an HTTP upgrade, every
	// WireGuard packet is sent with a two byte big endian length in front.
	upgradeProto = "UoTLV/1"

	dialTimeout  = 10 * time.Second
	writeTimeout = 20 * time.Second
	// A WireGuard peer answers any data within 10 seconds, if only with a
	// keepalive. Much longer than that means the connection is dead.
	answerTimeout = 25 * time.Second
	// keepaliveSize is the length of a WireGuard keepalive, the one packet
	// that is not answered.
	keepaliveSize = 32
	maxBackoff    = 8 * time.Second
	queueSize     = 32
)

// proxyBind is a WireGuard transport over a ProxyGuard server.
type proxyBind struct {
	url    *url.URL
	addrs  []netip.AddrPort
	pin    func(fd int) error
	report func(error) // called with nil once connected

	mu sync.Mutex
	s  *proxySession
}

var _ conn.Bind = (*proxyBind)(nil)

// proxySession lives from Open to Close.
type proxySession struct {
	b      *proxyBind
	ctx    context.Context
	cancel context.CancelFunc
	want   chan struct{} // there is traffic, so connect

	mu    sync.Mutex
	cur   *proxyConn
	ready chan struct{} // closed when cur is set
	queue [][]byte      // packets sent before the connection was up
}

type proxyConn struct {
	net.Conn
	r    *bufio.Reader
	done chan struct{}
	once sync.Once
	err  error // valid after done

	wmu  sync.Mutex
	wbuf []byte
	// waiting is when the oldest unanswered data was sent, in Unix
	// nanoseconds, or 0.
	waiting atomic.Int64
}

func (c *proxyConn) fail(err error) {
	c.once.Do(func() {
		c.err = err
		c.Conn.Close()
		close(c.done)
	})
}

func (b *proxyBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.s != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	s := &proxySession{b: b, want: make(chan struct{}, 1), ready: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	b.s = s
	go s.run()
	return []conn.ReceiveFunc{s.receive}, 1, nil // the port has no meaning here
}

func (b *proxyBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.s != nil {
		b.s.cancel()
		b.s = nil
	}
	return nil
}

func (b *proxyBind) SetMark(uint32) error { return nil }
func (b *proxyBind) BatchSize() int       { return 1 }

func (b *proxyBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}

func (b *proxyBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	s := b.s
	b.mu.Unlock()
	if s == nil {
		return net.ErrClosed
	}
	for _, p := range bufs {
		s.send(p)
	}
	return nil
}

// send behaves like UDP: packets that can't be sent are dropped, and
// WireGuard and the protocols inside it retry.
func (s *proxySession) send(p []byte) {
	s.mu.Lock()
	c := s.cur
	if c == nil && len(s.queue) < queueSize {
		s.queue = append(s.queue, append([]byte(nil), p...))
	}
	s.mu.Unlock()
	if c != nil {
		c.write(p)
		return
	}
	s.wake()
}

func (s *proxySession) wake() {
	select {
	case s.want <- struct{}{}:
	default:
	}
}

func (c *proxyConn) write(p []byte) {
	if len(p) > 0xffff {
		return
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if len(p) != keepaliveSize {
		c.waiting.CompareAndSwap(0, time.Now().UnixNano())
	}
	c.wbuf = binary.BigEndian.AppendUint16(c.wbuf[:0], uint16(len(p)))
	c.wbuf = append(c.wbuf, p...)
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := c.Conn.Write(c.wbuf); err != nil {
		c.fail(err)
	}
}

// run connects on demand, for as long as the session is open.
func (s *proxySession) run() {
	backoff := 500 * time.Millisecond
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.want:
		}
		started := time.Now()
		c, err := s.b.dial(s.ctx)
		if err == nil {
			s.b.report(nil)
			s.serve(c)
			err = c.err
			// Anything the server still wants to send needs a connection.
			s.wake()
		}
		if s.ctx.Err() != nil {
			return
		}
		s.b.report(err)
		if time.Since(started) > 30*time.Second {
			backoff = 500 * time.Millisecond
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, maxBackoff)
	}
}

// serve publishes c and returns when it fails or the session ends.
func (s *proxySession) serve(c *proxyConn) {
	s.mu.Lock()
	queue := s.queue
	s.queue = nil
	s.cur = c
	close(s.ready)
	s.mu.Unlock()

	go func() {
		for _, p := range queue {
			c.write(p)
		}
	}()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for open := true; open; {
		select {
		case <-c.done:
			open = false
		case <-s.ctx.Done():
			c.fail(net.ErrClosed)
		case <-tick.C:
			if w := c.waiting.Load(); w != 0 && time.Since(time.Unix(0, w)) > answerTimeout {
				c.fail(errors.New("the VPN server stopped answering"))
			}
		}
	}

	s.mu.Lock()
	s.cur = nil
	s.ready = make(chan struct{})
	s.mu.Unlock()
}

func (s *proxySession) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		s.mu.Lock()
		c, ready := s.cur, s.ready
		s.mu.Unlock()
		if c == nil {
			select {
			case <-ready:
				continue
			case <-s.ctx.Done():
				return 0, net.ErrClosed
			}
		}
		n, err := c.read(bufs[0])
		if err != nil {
			c.fail(err)
			// Wait until serve has withdrawn it.
			select {
			case <-s.ctx.Done():
				return 0, net.ErrClosed
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if n == 0 {
			continue
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: s.b.addrs[0]}
		return 1, nil
	}
}

func (c *proxyConn) read(buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(buf) {
		return 0, errors.New("the VPN server sent an oversized packet")
	}
	if _, err := io.ReadFull(c.r, buf[:n]); err != nil {
		return 0, err
	}
	c.waiting.Store(0)
	return n, nil
}

func (b *proxyBind) dial(ctx context.Context) (*proxyConn, error) {
	var errs []error
	for _, a := range b.addrs {
		c, err := b.dialAddr(ctx, a)
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (b *proxyBind) dialAddr(ctx context.Context, a netip.AddrPort) (*proxyConn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	d := net.Dialer{Control: func(_, _ string, rc syscall.RawConn) error {
		var perr error
		if err := rc.Control(func(fd uintptr) { perr = b.pin(int(fd)) }); err != nil {
			return err
		}
		return perr
	}}
	raw, err := d.DialContext(ctx, "tcp", a.String())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	c, err := b.upgrade(ctx, raw)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

func (b *proxyBind) upgrade(ctx context.Context, raw net.Conn) (*proxyConn, error) {
	tc := tls.Client(raw, &tls.Config{
		ServerName: b.url.Hostname(),
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodGet, URL: b.url, Host: b.url.Host,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{
			"Connection": {"Upgrade"},
			"Upgrade":    {upgradeProto},
			"User-Agent": {userAgent},
		},
	}
	if err := req.Write(tc); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(tc, 64<<10)
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != upgradeProto {
		return nil, fmt.Errorf("the VPN server refused the connection: %s", resp.Status)
	}
	return &proxyConn{Conn: tc, r: r, done: make(chan struct{})}, nil
}
