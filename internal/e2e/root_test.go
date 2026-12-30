package e2e

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"goevpn/internal/engine"
	"goevpn/internal/ipc"
	"goevpn/internal/netcfg"
	"goevpn/internal/wgconf"
)

// realSystem changes the real network settings, except that connections are
// pinned to loopback, where the test's server is.
type realSystem struct{ engine.MacOS }

func (realSystem) Pin(fd int, _ netcfg.Uplink) error {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		return err
	}
	return netcfg.PinSocket(fd, netcfg.Uplink{V4: lo.Index})
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out)
}

// TestRealNetworkSettings needs root and GOEVPN_ROOT=1. It only routes address
// ranges reserved for documentation and only redirects DNS for goevpn.test, so
// it does not disturb the Mac it runs on.
func TestRealNetworkSettings(t *testing.T) {
	if os.Getenv("GOEVPN_ROOT") == "" {
		t.Skip("GOEVPN_ROOT is not set")
	}
	key := func() (priv, pub []byte) {
		priv = make([]byte, 32)
		_, _ = rand.Read(priv)
		pub, _ = curve25519.X25519(priv, curve25519.Basepoint)
		return
	}
	spriv, spub := key()
	cpriv, cpub := key()
	v4, v6 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:9::1")
	td, stack, err := netstack.CreateNetTUN([]netip.Addr{v4, v6}, nil, 1320)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(td, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=198.51.100.2/32\nallowed_ip=2001:db8:9::2/128\n", hex.EncodeToString(spriv), hex.EncodeToString(cpub))); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	cfg, _ := dev.IpcGet()
	var port int
	_, _ = fmt.Sscanf(cfg[strings.Index(cfg, "listen_port="):], "listen_port=%d", &port)
	for _, a := range []netip.Addr{v4, v6} {
		l, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(a, 80))
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello") })) //nolint:errcheck
	}
	pc, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(v4, 53))
	if err != nil {
		t.Fatal(err)
	}
	go serveDNS(pc, v4)

	b64 := base64.StdEncoding.EncodeToString
	c, err := wgconf.Parse(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 198.51.100.2/24, 2001:db8:9::2/64
DNS = 198.51.100.1
MTU = 1320
[Peer]
PublicKey = %s
AllowedIPs = 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/33
Endpoint = 127.0.0.1:%d
`, b64(cpriv), b64(spub), port))
	if err != nil {
		t.Fatal(err)
	}

	before, _ := netcfg.CurrentUplink(-1)
	dnsBefore := sh(t, "/usr/sbin/scutil", "--dns")
	e := engine.New(realSystem{})
	if err := e.Up(t.Context(), engine.Options{Config: c, SearchDomains: []string{"goevpn.test"}, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	defer e.Down()
	st := e.Status()
	t.Logf("%+v", st)
	t.Log(sh(t, "/sbin/ifconfig", st.Interface))
	t.Log(sh(t, "/bin/sh", "-c", "netstat -rn | grep -w "+st.Interface))

	for _, a := range []string{"203.0.113.7", "198.51.100.1"} {
		if out := sh(t, "/sbin/route", "-n", "get", a); !strings.Contains(out, "interface: "+st.Interface) {
			t.Errorf("%s is not routed into the tunnel:\n%s", a, out)
		}
	}
	if out := sh(t, "/sbin/route", "-n", "get", "-inet6", "2001:db8:1::7"); !strings.Contains(out, "interface: "+st.Interface) {
		t.Errorf("IPv6 is not routed into the tunnel:\n%s", out)
	}
	for _, u := range []string{"http://198.51.100.1/", "http://[2001:db8:9::1]/"} {
		if out := sh(t, "/usr/bin/curl", "-sm", "5", u); out != "hello" {
			t.Errorf("%s: %q", u, out)
		}
	}
	if out := sh(t, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", "www.goevpn.test"); !strings.Contains(out, "198.51.100.1") {
		t.Errorf("DNS through the tunnel: %q\n%s", out, sh(t, "/usr/sbin/scutil", "--dns"))
	}
	if after, _ := netcfg.CurrentUplink(-1); !after.Same(before) {
		t.Errorf("default route changed: %+v, before %+v", after, before)
	}

	e.Down()
	if e.Status().State != ipc.Disconnected {
		t.Error("still up")
	}
	time.Sleep(time.Second)
	if rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0); err == nil && strings.Contains(sh(t, "/usr/sbin/netstat", "-rn"), st.Interface+" ") {
		t.Errorf("routes left behind (%d bytes of routes)", len(rib))
	}
	if after := sh(t, "/usr/sbin/scutil", "--dns"); after != dnsBefore {
		t.Errorf("DNS settings differ.\nbefore:\n%s\nafter:\n%s", dnsBefore, after)
	}
}

// serveDNS answers every A question with addr.
func serveDNS(pc net.PacketConn, addr netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
			continue
		}
		m.Response, m.Authoritative, m.Additionals = true, true, nil
		if q := m.Questions[0]; q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1},
				Body:   &dnsmessage.AResource{A: addr.As4()},
			}}
		}
		if out, err := m.Pack(); err == nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}

// TestServerReachableAroundFullTunnel applies the routes of a real profile. For
// the fraction of a second this takes, the Mac has no internet.
func TestServerReachableAroundFullTunnel(t *testing.T) {
	if os.Getenv("GOEVPN_ROOT") == "" {
		t.Skip("GOEVPN_ROOT is not set")
	}
	uplink, err := netcfg.CurrentUplink(-1)
	if err != nil || uplink.V4 == 0 {
		t.Skip("no network")
	}
	pinned := func(network, addr string) error {
		d := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, c syscall.RawConn) (err error) {
			_ = c.Control(func(fd uintptr) { err = netcfg.PinSocket(int(fd), uplink) })
			return err
		}}
		c, err := d.Dial(network, addr)
		if err == nil {
			c.Close()
		}
		return err
	}
	c := &wgconf.Config{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
	dev, name, index, err := engine.MacOS{}.CreateTUN(1320)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	err = netcfg.Apply(name, netcfg.Settings{
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/24"), netip.MustParsePrefix("2001:db8:9::2/64")},
		Routes:    c.Routes(), MTU: 1320,
	})
	routed := sh(t, "/sbin/route", "-n", "get", "9.9.9.9")
	routed6 := sh(t, "/sbin/route", "-n", "get", "-inet6", "2620:fe::fe")
	err4 := pinned("udp4", "9.9.9.9:53")
	var err6 error
	if uplink.V6 != 0 {
		err6 = pinned("udp6", "[2620:fe::fe]:53")
	}
	after, _ := netcfg.CurrentUplink(index)
	dev.Close()

	if err != nil || err4 != nil || err6 != nil {
		t.Errorf("apply: %v, IPv4: %v, IPv6: %v", err, err4, err6)
	}
	if !strings.Contains(routed, "interface: "+name) || !strings.Contains(routed6, "interface: "+name) {
		t.Errorf("not everything goes into the tunnel:\n%s\n%s", routed, routed6)
	}
	if !after.Same(uplink) {
		t.Errorf("uplink detected as %+v, was %+v", after, uplink)
	}
}
