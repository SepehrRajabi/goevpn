//go:debug x509usefallbackroots=1

// Package e2e runs the real login and tunnel code against a fake eduVPN portal,
// a real ProxyGuard server and a real WireGuard peer, all in this process.
// Only the utun interface, routes and DNS are replaced.
package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/eduVPN/proxyguard"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"goevpn/internal/account"
	"goevpn/internal/engine"
	"goevpn/internal/ipc"
	"goevpn/internal/netcfg"
	"goevpn/internal/wgconf"
)

var (
	certDir string
	cert    tls.Certificate
)

func TestMain(m *testing.M) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kp := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	cert, _ = tls.X509KeyPair(cp, kp)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cp)
	x509.SetFallbackRoots(pool)
	certDir, _ = os.MkdirTemp("", "goevpn-cert")
	_ = os.WriteFile(filepath.Join(certDir, "fullchain.pem"), cp, 0o600)
	_ = os.WriteFile(filepath.Join(certDir, "privkey.pem"), kp, 0o600)
	code := m.Run()
	os.RemoveAll(certDir)
	os.Exit(code)
}

// server is a miniature eduVPN installation.
type server struct {
	t         *testing.T
	portal    *httptest.Server
	proxyAddr string
	udpPort   int
	wg        *device.Device
	pub       [32]byte
	direct    bool // hand out plain UDP profiles

	mu           sync.Mutex
	valid        map[string]bool // access and refresh tokens
	logins       int
	connects     int
	disconnects  int
	expires      time.Time
	profileCount int
	gotProfile   string
	proxyConns   atomic.Int32
	stalled      atomic.Bool // proxy connections open now stop moving data
}

func newServer(t *testing.T) *server {
	s := &server{t: t, valid: map[string]bool{}, expires: time.Now().Add(time.Hour), profileCount: 1}

	var priv [32]byte
	_, _ = rand.Read(priv[:])
	pub, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(s.pub[:], pub)
	td, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("fd09::1")}, nil, 1320)
	if err != nil {
		t.Fatal(err)
	}
	s.wg = device.NewDevice(td, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := s.wg.IpcSet("private_key=" + hex.EncodeToString(priv[:]) + "\nlisten_port=0\n"); err != nil {
		t.Fatal(err)
	}
	if err := s.wg.Up(); err != nil {
		t.Fatal(err)
	}
	cfg, _ := s.wg.IpcGet()
	fmt.Sscanf(cfg[strings.Index(cfg, "listen_port="):], "listen_port=%d", &s.udpPort)
	for _, a := range []string{"10.9.0.1:80", "[fd09::1]:80"} {
		l, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort(a))
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { //nolint:errcheck
			fmt.Fprintf(w, "hello %s", r.RemoteAddr)
		}))
	}

	// ProxyGuard, behind a listener that counts connections.
	inner := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	go proxyguard.Server(ctx, inner, fmt.Sprintf("127.0.0.1:%d", s.udpPort), false, certDir) //nolint:errcheck
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.proxyAddr = front.Addr().String()
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			s.proxyConns.Add(1)
			go func() {
				defer c.Close()
				b, err := net.Dial("tcp", inner)
				if err != nil {
					return
				}
				defer b.Close()
				go func() {
					buf := make([]byte, 4096)
					for {
						n, err := c.Read(buf)
						for s.stalled.Load() {
							time.Sleep(10 * time.Millisecond)
						}
						if err != nil {
							break
						}
						_, _ = b.Write(buf[:n])
					}
					b.Close()
				}()
				_, _ = io.Copy(c, b)
			}()
		}
	}()

	s.portal = httptest.NewUnstartedServer(s)
	s.portal.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.portal.StartTLS()
	t.Cleanup(func() { s.portal.Close(); front.Close(); cancel(); s.wg.Close() })
	return s
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	base := s.portal.URL
	switch r.URL.Path {
	case "/.well-known/vpn-user-portal":
		writeJSON(w, map[string]any{"api": map[string]any{"http://eduvpn.org/api#3": map[string]string{
			"api_endpoint": base + "/api", "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
		}}, "v": "3.16.0"})
		return
	case "/token":
		_ = r.ParseForm()
		if r.Form.Get("grant_type") == "refresh_token" && !s.valid[r.Form.Get("refresh_token")] {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		a, f := rand.Text(), rand.Text()
		s.valid[a], s.valid[f] = true, true
		writeJSON(w, map[string]any{"access_token": a, "refresh_token": f, "token_type": "bearer", "expires_in": 3600})
		return
	}
	if !s.valid[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		w.WriteHeader(401)
		return
	}
	switch r.URL.Path {
	case "/api/info":
		var l []map[string]any
		for i := range s.profileCount {
			l = append(l, map[string]any{"profile_id": fmt.Sprintf("p%d", i), "display_name": "P", "default_gateway": true,
				"vpn_proto_list": []string{"wireguard"}, "profile_priority": i})
		}
		writeJSON(w, map[string]any{"info": map[string]any{"profile_list": l}})
	case "/api/connect":
		_ = r.ParseForm()
		s.connects++
		s.gotProfile = r.Form.Get("profile_id")
		k, err := base64.StdEncoding.DecodeString(r.Form.Get("public_key"))
		if err != nil || r.Form.Get("prefer_tcp") != "yes" {
			w.WriteHeader(400)
			return
		}
		if err := s.wg.IpcSet("replace_peers=true\npublic_key=" + hex.EncodeToString(k) + "\nallowed_ip=10.9.0.2/32\nallowed_ip=fd09::2/128\n"); err != nil {
			s.t.Error(err)
		}
		w.Header().Set("Expires", s.expires.UTC().Format(http.TimeFormat))
		ct, ep := "application/x-wireguard+tcp-profile", "ProxyEndpoint = https://"+s.proxyAddr+"/gw"
		if s.direct {
			ct, ep = "application/x-wireguard-profile", fmt.Sprintf("Endpoint = 127.0.0.1:%d", s.udpPort)
		}
		w.Header().Set("Content-Type", ct)
		fmt.Fprintf(w, "[Interface]\nMTU = 1320\nAddress = 10.9.0.2/24,fd09::2/64\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0,::/0\n%s\n",
			base64.StdEncoding.EncodeToString(s.pub[:]), ep)
	case "/api/disconnect":
		s.disconnects++
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// login plays the user and the browser.
func (s *server) login(u string) error {
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	p, err := url.Parse(u)
	if err != nil {
		return err
	}
	q := p.Query()
	go func() {
		resp, err := http.PostForm(q.Get("redirect_uri"), url.Values{"state": {q.Get("state")}, "code": {"c"}})
		if err == nil {
			resp.Body.Close()
		}
	}()
	return nil
}

// system stands in for macOS.
type system struct {
	mu      sync.Mutex
	net     *netstack.Net
	applied *netcfg.Settings
	cleared int
	uplink  netcfg.Uplink
	pins    int
	onApply func()
}

func (s *system) CreateTUN(mtu int) (tun.Device, string, int, error) {
	d, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd09::2")}, nil, mtu)
	s.mu.Lock()
	s.net = n
	s.mu.Unlock()
	return d, "utun99", 99, err
}
func (s *system) Apply(_ string, c netcfg.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onApply != nil {
		s.onApply()
	}
	s.applied = &c
	return nil
}
func (s *system) ClearDNS() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared++
	s.applied = nil
	return nil
}
func (s *system) Uplink(int) (netcfg.Uplink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.uplink, nil
}
func (s *system) Pin(int, netcfg.Uplink) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pins++
	return nil
}
func (s *system) setUplink(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uplink = netcfg.Uplink{ID: id}
	if id != "" {
		s.uplink.V4 = 1
	}
}
func (s *system) get(t *testing.T, addr string) {
	t.Helper()
	s.mu.Lock()
	n := s.net
	s.mu.Unlock()
	c := &http.Client{Transport: &http.Transport{DialContext: n.DialContext, DisableKeepAlives: true}, Timeout: 15 * time.Second}
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "hello ") {
		t.Fatalf("got %q", b)
	}
}

func open(t *testing.T, s *server, dir, profile string) *account.Session {
	t.Helper()
	a, err := account.Open(dir, s.portal.URL+"/", profile, s.login)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func fetch(t *testing.T, s *server, dir string, relogin bool) *account.Profile {
	t.Helper()
	a := open(t, s, dir, "")
	defer a.Close()
	p, err := a.Fetch(t.Context(), relogin)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func options(t *testing.T, p *account.Profile) engine.Options {
	t.Helper()
	c, err := wgconf.Parse(p.Config)
	if err != nil {
		t.Fatal(err)
	}
	return engine.Options{Config: c, ExpiresAt: p.ExpiresAt, DefaultGateway: p.DefaultGateway}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 100 {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for: " + what)
}

func TestProxiedConnection(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	dir := t.TempDir()
	p := fetch(t, s, dir, false)
	if !p.DefaultGateway || p.Name != "p0" || p.ExpiresAt.Unix() != s.expires.Unix() {
		t.Fatalf("%+v", p)
	}
	sys := &system{}
	sys.setUplink("wifi")
	e := engine.New(sys)
	if err := e.Up(t.Context(), options(t, p)); err != nil {
		t.Fatal(err)
	}
	if a := sys.applied; a == nil || len(a.Routes) != 16 || len(a.DNS) != 1 || len(a.MatchDomains) != 0 || a.MTU != 1320 {
		t.Fatalf("applied %+v", a)
	}
	sys.get(t, "10.9.0.1")
	sys.get(t, "[fd09::1]")
	st := e.Status()
	if st.State != ipc.Connected || st.RxBytes == 0 || st.LastHandshake == 0 || st.ExpiresAt != s.expires.Unix() {
		t.Fatalf("%+v", st)
	}

	// Moving to another network opens a new proxy connection.
	before := s.proxyConns.Load()
	sys.setUplink("hotspot")
	eventually(t, "a new proxy connection", func() bool { knock(sys); return s.proxyConns.Load() > before })
	sys.get(t, "10.9.0.1")

	// Losing the network and getting the same one back does too.
	before = s.proxyConns.Load()
	sys.setUplink("")
	time.Sleep(2500 * time.Millisecond)
	sys.setUplink("hotspot")
	eventually(t, "a proxy connection after an outage", func() bool { knock(sys); return s.proxyConns.Load() > before })
	sys.get(t, "10.9.0.1")
	if sys.pins == 0 {
		t.Fatal("proxy sockets were not pinned")
	}

	e.Down()
	if st := e.Status(); st.State != ipc.Disconnected || sys.applied != nil {
		t.Fatalf("%+v", st)
	}
	a := open(t, s, dir, "")
	defer a.Close()
	if err := a.Release(t.Context()); err != nil || s.disconnects != 1 {
		t.Fatal(err, s.disconnects)
	}
}

// knock causes some traffic without caring whether it arrives.
func knock(sys *system) {
	sys.mu.Lock()
	n := sys.net
	sys.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := n.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.9.0.1:80"))
	if err == nil {
		c.Close()
	}
}

func TestDirectConnection(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.direct = true
	sys := &system{}
	sys.setUplink("wifi")
	e := engine.New(sys)
	if err := e.Up(t.Context(), options(t, fetch(t, s, t.TempDir(), false))); err != nil {
		t.Fatal(err)
	}
	defer e.Down()
	sys.get(t, "10.9.0.1")
	pins := sys.pins
	sys.setUplink("hotspot")
	eventually(t, "new sockets", func() bool { sys.mu.Lock(); defer sys.mu.Unlock(); return sys.pins > pins })
	sys.get(t, "10.9.0.1")
	if s.proxyConns.Load() != 0 {
		t.Fatal("used the proxy")
	}
}

func TestLoginOnlyWhenNeeded(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	dir := t.TempDir()
	want := func(n int, what string) {
		t.Helper()
		if s.logins != n {
			t.Fatalf("%s: %d logins, want %d", what, s.logins, n)
		}
	}
	fetch(t, s, dir, false)
	want(1, "first use")
	fetch(t, s, dir, false)
	want(1, "still logged in")
	fetch(t, s, dir, true)
	want(2, "renew")
	s.mu.Lock()
	clear(s.valid)
	s.mu.Unlock()
	fetch(t, s, dir, false)
	want(3, "session ended on the server")
	if fi, err := os.Stat(filepath.Join(dir, "token.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	if err := account.Forget(dir); err != nil {
		t.Fatal(err)
	}
	fetch(t, s, dir, false)
	want(4, "after logout")
}

func TestProfileChoice(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.profileCount = 3
	dir := t.TempDir()
	if p := fetch(t, s, dir, false); p.Name != "p2" || s.gotProfile != "p2" {
		t.Fatal("highest priority not chosen: ", p.Name)
	}
	a := open(t, s, dir, "p1")
	if p, err := a.Fetch(t.Context(), false); err != nil || p.Name != "p1" || s.gotProfile != "p1" {
		t.Fatal(p, err)
	}
	a.Close()
	a = open(t, s, dir, "bogus")
	defer a.Close()
	if _, err := a.Fetch(t.Context(), false); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestLoginCanBeAbandoned(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	a, err := account.Open(dir, s.portal.URL+"/", "", func(string) error { cancel(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := account.Open(dir, s.portal.URL+"/", "", nil); err != account.ErrBusy {
		t.Fatal("no lock:", err)
	}
	start := time.Now()
	if _, err := a.Fetch(ctx, false); err == nil || time.Since(start) > 3*time.Second {
		t.Fatal(err, time.Since(start))
	}
	a.Close()
	a, err = account.Open(dir, s.portal.URL+"/", "", func(string) error { return fmt.Errorf("no browser") })
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Fetch(t.Context(), false); err == nil || !strings.Contains(err.Error(), "no browser") {
		t.Fatal(err)
	}
}

func TestSessionExpiry(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.expires = time.Now().Add(5 * time.Second)
	sys := &system{}
	sys.setUplink("wifi")
	e := engine.New(sys)
	p := fetch(t, s, t.TempDir(), false)
	if err := e.Up(t.Context(), options(t, p)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "expiry", func() bool { return e.Status().State == ipc.Expired })
	sys.mu.Lock()
	if sys.applied != nil {
		t.Error("network settings left behind")
	}
	sys.mu.Unlock()
	if err := e.Up(t.Context(), options(t, p)); err == nil {
		t.Fatal("connected with an expired profile")
	}
}

func TestFailuresLeaveTheNetworkAlone(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	p := fetch(t, s, t.TempDir(), false)
	opt := options(t, p)
	// Nobody listens there any more.
	opt.Config.ProxyEndpoint = "https://" + freePort(t) + "/gw"
	sys := &system{}
	e := engine.New(sys)
	if err := e.Up(t.Context(), opt); err == nil || !strings.Contains(err.Error(), "not connected to a network") {
		t.Fatal(err)
	}
	sys.setUplink("wifi")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	start := time.Now()
	if err := e.Up(ctx, opt); err == nil || time.Since(start) > 5*time.Second {
		t.Fatal(err, time.Since(start))
	}
	down := make(chan struct{})
	go func() { time.Sleep(time.Second); e.Down(); close(down) }()
	if err := e.Up(t.Context(), opt); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatal(err)
	}
	<-down
	err := e.Up(t.Context(), opt)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("unhelpful error: %v", err)
	}
	if st := e.Status(); st.State != ipc.Disconnected || !strings.Contains(st.Error, "connection refused") {
		t.Fatalf("%+v", st)
	}
	if sys.applied != nil {
		t.Fatal("network settings changed")
	}
}

func TestCancelWhileApplyingSettings(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sys := &system{onApply: cancel}
	sys.setUplink("wifi")
	e := engine.New(sys)
	if err := e.Up(ctx, options(t, fetch(t, s, t.TempDir(), false))); err == nil {
		t.Fatal("connected although cancelled")
	}
	if st := e.Status(); st.State != ipc.Disconnected || sys.applied != nil {
		t.Fatalf("%+v", st)
	}
}

// An upload over a connection that stopped moving must not block anything.
func TestStalledConnection(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	sys := &system{}
	sys.setUplink("wifi")
	e := engine.New(sys)
	if err := e.Up(t.Context(), options(t, fetch(t, s, t.TempDir(), false))); err != nil {
		t.Fatal(err)
	}
	quick := func(what string, f func()) {
		t.Helper()
		start := time.Now()
		f()
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s took %v", what, d)
		}
	}
	flood := func() {
		c, err := sys.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.9.0.1:9"))
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		buf := make([]byte, 1200)
		for start := time.Now(); time.Since(start) < 4*time.Second; {
			_, _ = c.Write(buf)
			time.Sleep(20 * time.Microsecond)
		}
	}
	s.stalled.Store(true)
	go flood()
	time.Sleep(2 * time.Second)
	before := s.proxyConns.Load()
	sys.setUplink("hotspot")
	eventually(t, "a new proxy connection", func() bool {
		quick("Status", func() { e.Status() })
		return s.proxyConns.Load() > before
	})
	time.Sleep(3 * time.Second)
	go flood()
	time.Sleep(2 * time.Second)
	quick("Down", e.Down)
	s.stalled.Store(false)
}
