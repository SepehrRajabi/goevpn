package netcfg

import (
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

func TestDNSScript(t *testing.T) {
	s, err := dnsScript(Settings{DNS: []netip.Addr{netip.MustParseAddr("134.76.10.46")}})
	if err != nil || s != "d.init\nd.add ServerAddresses * 134.76.10.46\nd.add SupplementalMatchDomains * \"\"\nset "+dnsKey+"\nquit\n" {
		t.Fatalf("%q %v", s, err)
	}
	if _, err := dnsScript(Settings{Search: []string{"a\nremove State:/Network/Global/DNS"}}); err == nil {
		t.Fatal("injection accepted")
	}
}

// scutil only needs root for writing to the store, so the parsing of our
// dictionary can be checked for real.
func TestDNSScriptUnderstoodByScutil(t *testing.T) {
	s, err := dnsScript(Settings{
		DNS:          []netip.Addr{netip.MustParseAddr("134.76.10.46"), netip.MustParseAddr("2a06:93c7:d1::1")},
		Search:       []string{"uni-goettingen.de"},
		MatchDomains: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := run(strings.Replace(s, "set "+dnsKey, "d.show", 1), "/usr/sbin/scutil")
	if err != nil {
		t.Fatal(err)
	}
	want := regexp.MustCompile(`(?s)SearchDomains : <array> \{\s+0 : uni-goettingen\.de\s+\}.*ServerAddresses : <array> \{\s+0 : 134\.76\.10\.46\s+1 : 2a06:93c7:d1::1\s+\}.*SupplementalMatchDomains : <array> \{\s+0 :\s+\}`)
	if !want.MatchString(out) {
		t.Fatalf("scutil understood:\n%s", out)
	}
}

func TestCurrentUplinkMatchesRoute(t *testing.T) {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		t.Skip("no default route")
	}
	m := regexp.MustCompile(`interface: (\S+)`).FindSubmatch(out)
	if m == nil {
		t.Skip("no default route")
	}
	u, err := CurrentUplink(-1)
	if err != nil {
		t.Fatal(err)
	}
	ifc, err := net.InterfaceByIndex(u.V4)
	if err != nil {
		t.Fatalf("%+v: %v", u, err)
	}
	if ifc.Name != string(m[1]) {
		t.Fatalf("got %s, route says %s", ifc.Name, m[1])
	}
	// Hiding that interface must change the answer.
	if o, _ := CurrentUplink(u.V4); o.V4 == u.V4 || o.Same(u) {
		t.Fatal("ignore has no effect")
	}
}

// A socket pinned to an interface that can't reach the destination must fail,
// otherwise pinning doesn't pin.
func TestPinSocket(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := CurrentUplink(-1)
	if err != nil || u.V4 == 0 {
		t.Skip("no network")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := dialPinned(l.Addr().String(), Uplink{V4: lo.Index}); err != nil {
		t.Fatalf("pinned to lo0: %v", err)
	}
	if err := dialPinned(l.Addr().String(), u); err == nil {
		t.Fatal("reached loopback although pinned to the uplink")
	}
	// ::1 is reachable whatever the socket is pinned to, so for IPv6 check the
	// opposite: pinned to loopback, nothing outside may be reachable.
	if err := dialPinned("[::1]:9", Uplink{V6: lo.Index}); err == nil || !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("IPv6 pinned to lo0: %v", err)
	}
	for _, u := range []Uplink{{V6: lo.Index}, {V4: lo.Index}} {
		if err := dialPinned("[2001:db8::1]:9", u); !errors.Is(err, syscall.EHOSTUNREACH) && !errors.Is(err, syscall.ENETUNREACH) {
			t.Fatalf("%+v: left the pinned interface: %v", u, err)
		}
	}
	if PinSocket(-1, Uplink{}) == nil {
		t.Fatal("pinned without a network")
	}
}
