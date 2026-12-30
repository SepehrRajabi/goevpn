// Package engine runs the tunnel: WireGuard, optionally wrapped in ProxyGuard,
// plus the network settings around it.
package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"goevpn/internal/ipc"
	"goevpn/internal/netcfg"
	"goevpn/internal/wgconf"
)

// System is everything that touches the operating system, so that tests can
// run the engine without root.
type System interface {
	CreateTUN(mtu int) (dev tun.Device, name string, index int, err error)
	Apply(ifname string, s netcfg.Settings) error
	ClearDNS() error
	Uplink(ignore int) (netcfg.Uplink, error)
	Pin(fd int, u netcfg.Uplink) error
}

const (
	// WireGuard renews its session about every two minutes. Beyond three the
	// old session is unusable, so the connection is down.
	staleAfter = 190 * time.Second
	userAgent  = "goevpn/" + ipc.Version
)

// Options for Up.
type Options struct {
	Config         *wgconf.Config
	ExpiresAt      time.Time
	DefaultGateway bool
	SearchDomains  []string
}

// Engine manages at most one tunnel.
type Engine struct {
	sys              System
	handshakeTimeout time.Duration
	pollInterval     time.Duration

	opMu sync.Mutex // serializes Up and Down

	mu       sync.Mutex // guards the fields below
	t        *tunnel
	state    string
	since    time.Time
	lastErr  string
	cancelUp context.CancelFunc
}

// New creates an engine.
func New(sys System) *Engine {
	return &Engine{
		sys:              sys,
		handshakeTimeout: 20 * time.Second,
		pollInterval:     2 * time.Second,
		state:            ipc.Disconnected,
	}
}

type tunnel struct {
	sys    System
	opt    Options
	dev    *device.Device
	bind   conn.Bind
	name   string
	index  int
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	uplink   netcfg.Uplink
	proxyErr error
}

func (e *Engine) set(state, errMsg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != state {
		e.since = time.Now()
	}
	e.state, e.lastErr = state, errMsg
}

// Up connects, replacing any existing tunnel. The system's network settings
// are only touched after the server has answered.
func (e *Engine) Up(ctx context.Context, opt Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.closeTunnel()

	e.mu.Lock()
	e.cancelUp = cancel
	e.mu.Unlock()
	e.set(ipc.Connecting, "")

	t, err := e.open(ctx, opt)

	e.mu.Lock()
	e.cancelUp = nil
	if err == nil {
		e.t = t
	}
	e.mu.Unlock()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			err = errors.New("connecting was cancelled")
			e.set(ipc.Disconnected, "")
		} else {
			e.set(ipc.Disconnected, err.Error())
		}
		return err
	}
	e.set(ipc.Connected, "")
	t.wg.Go(func() { e.monitor(t) })
	return nil
}

// Down disconnects. It also aborts an Up in progress.
func (e *Engine) Down() {
	e.mu.Lock()
	if e.cancelUp != nil {
		e.cancelUp()
	}
	e.mu.Unlock()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.closeTunnel()
	e.set(ipc.Disconnected, "")
}

// expire tears down t, if it is still the current tunnel.
func (e *Engine) expire(t *tunnel) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	current := e.t == t
	e.mu.Unlock()
	if current {
		e.closeTunnel()
		e.set(ipc.Expired, "")
	}
}

func (e *Engine) closeTunnel() {
	e.mu.Lock()
	t := e.t
	e.t = nil
	e.mu.Unlock()
	if t != nil {
		t.close()
	}
}

func (t *tunnel) close() {
	t.cancel()
	// DNS first: names should not go to a server behind a closed tunnel.
	if err := t.sys.ClearDNS(); err != nil {
		log.Printf("removing DNS settings: %v", err)
	}
	if t.dev != nil {
		// A send stuck on a dead connection holds a lock that closing the
		// device needs. Closing the transport first interrupts it.
		_ = t.bind.Close()
		t.dev.Close()
	}
	t.wg.Wait()
}

func (e *Engine) open(ctx context.Context, opt Options) (_ *tunnel, err error) {
	if !opt.ExpiresAt.IsZero() && !time.Now().Before(opt.ExpiresAt) {
		return nil, errors.New("this VPN profile has already expired")
	}
	c := opt.Config
	t := &tunnel{sys: e.sys, opt: opt, index: -1}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			t.close()
		}
	}()

	t.uplink, err = e.sys.Uplink(-1)
	if err != nil {
		return nil, err
	}
	if !t.uplink.Up() {
		return nil, errors.New("this Mac is not connected to a network")
	}

	hostport := c.Endpoint
	var proxyURL *url.URL
	if c.ProxyEndpoint != "" {
		if proxyURL, err = url.Parse(c.ProxyEndpoint); err != nil {
			return nil, err
		}
		port := proxyURL.Port()
		if port == "" {
			port = "443"
		}
		hostport = net.JoinHostPort(proxyURL.Hostname(), port)
	}
	// Resolved once, up front: later lookups would go through the tunnel.
	addrs, err := resolve(ctx, hostport, t.uplink)
	if err != nil {
		return nil, fmt.Errorf("could not find the VPN server: %w", err)
	}
	var bind conn.Bind = &pinnedBind{pin: t.pin}
	if proxyURL != nil {
		bind = &proxyBind{url: proxyURL, addrs: addrs, pin: t.pin, report: t.setProxyErr}
	}

	tdev, name, index, err := e.sys.CreateTUN(c.MTU)
	if err != nil {
		return nil, fmt.Errorf("could not create the tunnel interface: %w", err)
	}
	t.name, t.index, t.bind = name, index, bind
	t.dev = device.NewDevice(tdev, bind, &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(f string, a ...any) { log.Printf("wireguard: "+f, a...) },
	})
	if err = t.dev.IpcSet(c.UAPI(addrs[0])); err != nil {
		return nil, err
	}
	if err = t.dev.Up(); err != nil {
		return nil, err
	}
	if err = t.waitHandshake(ctx, e.handshakeTimeout); err != nil {
		return nil, err
	}

	s := netcfg.Settings{
		Addresses: c.Addresses,
		Routes:    c.Routes(),
		MTU:       c.MTU,
		DNS:       c.DNS,
		Search:    slices.Concat(opt.SearchDomains, c.SearchDomains),
	}
	if !opt.DefaultGateway {
		s.MatchDomains = s.Search
	}
	if err = e.sys.Apply(name, s); err != nil {
		return nil, err
	}
	// Better no VPN than one that has cut itself off from its server, and the
	// Mac from the internet.
	if err = t.checkPath(addrs); err != nil {
		return nil, fmt.Errorf("the VPN server is not reachable around the tunnel: %w", err)
	}
	// Cancelled in the meantime: the caller has given the profile back.
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return t, nil
}

// checkPath checks that pinned sockets still have a route to the server.
// Connecting a UDP socket looks up the route without sending anything.
func (t *tunnel) checkPath(addrs []netip.AddrPort) error {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var perr error
		if err := c.Control(func(fd uintptr) { perr = t.pin(int(fd)) }); err != nil {
			return err
		}
		return perr
	}}
	var errs []error
	for _, a := range addrs {
		c, err := d.Dial("udp", a.String())
		if err == nil {
			return c.Close()
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func resolve(ctx context.Context, hostport string, u netcfg.Uplink) ([]netip.AddrPort, error) {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	for _, a := range ips {
		out = append(out, netip.AddrPortFrom(a.Unmap(), uint16(port)))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no address", host)
	}
	// Try the address family this network supports first, preferring IPv4.
	rank := func(a netip.AddrPort) int {
		if a.Addr().Is4() == (u.V4 != 0) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(out, func(a, b netip.AddrPort) int { return rank(a) - rank(b) })
	return out, nil
}

func (t *tunnel) pin(fd int) error {
	t.mu.Lock()
	u := t.uplink
	t.mu.Unlock()
	return t.sys.Pin(fd, u)
}

func (t *tunnel) setProxyErr(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil && (t.proxyErr == nil || t.proxyErr.Error() != err.Error()) {
		log.Printf("proxy: %v", err)
	}
	t.proxyErr = err
}

type peerStats struct {
	handshake time.Time
	rx, tx    int64
}

func (t *tunnel) stats() (peerStats, error) {
	var s peerStats
	out, err := t.dev.IpcGet()
	if err != nil {
		return s, err
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			if n > 0 {
				s.handshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			s.rx = n
		case "tx_bytes":
			s.tx = n
		}
	}
	return s, nil
}

func (t *tunnel) waitHandshake(ctx context.Context, timeout time.Duration) error {
	deadline := time.After(timeout)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		s, err := t.stats()
		if err != nil {
			return err
		}
		if !s.handshake.IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			t.mu.Lock()
			perr := t.proxyErr
			t.mu.Unlock()
			if perr != nil {
				return fmt.Errorf("could not reach the VPN server: %w", perr)
			}
			return errors.New("the VPN server did not answer")
		case <-tick.C:
		}
	}
}

// monitor reacts to network changes, sleep and session expiry.
func (e *Engine) monitor(t *tunnel) {
	tick := time.NewTicker(e.pollInterval)
	defer tick.Stop()
	lost, slept := false, false
	last := time.Now().Round(0) // wall clock, which keeps running during sleep
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now().Round(0)
		slept = slept || now.Sub(last) > e.pollInterval+15*time.Second
		last = now
		if !t.opt.ExpiresAt.IsZero() && !now.Before(t.opt.ExpiresAt) {
			// In its own goroutine because closing waits for this one.
			go e.expire(t)
			return
		}
		u, err := t.sys.Uplink(t.index)
		if err != nil {
			log.Printf("reading the routing table: %v", err)
			continue
		}
		if !u.Up() {
			lost = true
			continue
		}
		t.mu.Lock()
		changed := !u.Same(t.uplink)
		t.uplink = u
		t.mu.Unlock()
		if changed || lost || slept {
			log.Printf("network changed (changed=%v lost=%v slept=%v), reconnecting", changed, lost, slept)
			if err := t.reconnect(slept); err != nil {
				log.Printf("reconnecting: %v", err)
				lost = true // try again on the next round
				continue
			}
			lost, slept = false, false
		}
	}
}

// reconnect replaces the connection to the server.
func (t *tunnel) reconnect(slept bool) error {
	_ = t.bind.Close() // see close
	if err := t.dev.BindUpdate(); err != nil {
		return err
	}
	if !slept {
		return nil
	}
	// WireGuard's clock stops during sleep, the server's does not. Without
	// this, WireGuard would keep using a session the server has forgotten.
	if p := t.dev.LookupPeer(t.opt.Config.PublicKey); p != nil {
		p.ExpireCurrentKeypairs()
		return p.SendHandshakeInitiation(false)
	}
	return nil
}

// Status reports the current state.
func (e *Engine) Status() ipc.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := ipc.Status{State: e.state, Error: e.lastErr, HelperVersion: ipc.Version}
	if !e.since.IsZero() {
		s.Since = e.since.Unix()
	}
	if e.t == nil {
		return s
	}
	s.Interface = e.t.name
	for _, a := range e.t.opt.Config.Addresses {
		s.Addresses = append(s.Addresses, a.Addr().String())
	}
	if !e.t.opt.ExpiresAt.IsZero() {
		s.ExpiresAt = e.t.opt.ExpiresAt.Unix()
	}
	st, err := e.t.stats()
	if err != nil {
		return s
	}
	s.RxBytes, s.TxBytes = st.rx, st.tx
	if !st.handshake.IsZero() {
		s.LastHandshake = st.handshake.Unix()
	}
	if s.State == ipc.Connected && time.Since(st.handshake) > staleAfter {
		s.State = ipc.Reconnecting
		e.t.mu.Lock()
		if e.t.proxyErr != nil {
			s.Error = e.t.proxyErr.Error()
		}
		e.t.mu.Unlock()
	}
	return s
}
