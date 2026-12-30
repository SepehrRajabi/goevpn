// Package netcfg makes the macOS network changes a tunnel needs.
//
// Nothing here outlives the tunnel by accident: addresses and routes belong to
// the utun interface and vanish with it, even if the process is killed. Only
// the DNS entry is separate, and it lives in the in-memory dynamic store under
// a fixed key that is removed on disconnect and whenever the helper starts.
package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"goevpn/internal/wgconf"
)

const dnsKey = "State:/Network/Service/goevpn/DNS"

func run(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, s)
	}
	return s, nil
}

// Settings is what to apply to the tunnel interface.
type Settings struct {
	Addresses []netip.Prefix
	Routes    []netip.Prefix
	MTU       int
	DNS       []netip.Addr
	// Search is appended to short names.
	Search []string
	// MatchDomains limits the DNS servers to these domains; empty means all.
	MatchDomains []string
}

// Apply configures the interface. On error the caller closes the tunnel, which
// undoes everything except DNS, and calls ClearDNS.
func Apply(ifname string, s Settings) error {
	for _, a := range s.Addresses {
		var err error
		if a.Addr().Is4() {
			_, err = run("", "/sbin/ifconfig", ifname, "inet", a.String(), a.Addr().String(), "alias")
		} else {
			_, err = run("", "/sbin/ifconfig", ifname, "inet6", a.String(), "alias")
		}
		if err != nil {
			return err
		}
	}
	if _, err := run("", "/sbin/ifconfig", ifname, "mtu", strconv.Itoa(s.MTU), "up"); err != nil {
		return err
	}
	for _, r := range s.Routes {
		fam := "-inet"
		if r.Addr().Is6() {
			fam = "-inet6"
		}
		// route(8) can report a failure and still exit with 0.
		out, err := run("", "/sbin/route", "-n", "add", fam, "-net", r.String(), "-interface", ifname)
		if strings.Contains(out, "File exists") && ownSubnet(s.Addresses, r) {
			continue // macOS already added it along with the address
		}
		if err != nil {
			return err
		}
		if strings.Contains(out, "File exists") || strings.Contains(out, "not in table") || strings.Contains(out, "bad address") {
			return fmt.Errorf("could not route %s into the tunnel: %s", r, out)
		}
	}
	if len(s.DNS) == 0 {
		return nil
	}
	script, err := dnsScript(s)
	if err != nil {
		return err
	}
	if _, err = run(script, "/usr/sbin/scutil"); err != nil {
		return err
	}
	// scutil reports errors in its output only, so read the entry back.
	out, err := run("show "+dnsKey+"\nquit\n", "/usr/sbin/scutil")
	if err != nil {
		return err
	}
	if !strings.Contains(out, s.DNS[0].String()) {
		return errors.New("macOS did not accept the DNS settings")
	}
	return nil
}

func ownSubnet(addrs []netip.Prefix, r netip.Prefix) bool {
	return slices.ContainsFunc(addrs, func(a netip.Prefix) bool { return a.Masked() == r })
}

func dnsScript(s Settings) (string, error) {
	var b strings.Builder
	b.WriteString("d.init\nd.add ServerAddresses *")
	for _, d := range s.DNS {
		b.WriteString(" " + d.String())
	}
	b.WriteString("\nd.add SupplementalMatchDomains *")
	if len(s.MatchDomains) == 0 {
		// The empty domain matches every name.
		b.WriteString(` ""`)
	}
	for _, d := range s.MatchDomains {
		if !wgconf.ValidDomain(d) {
			return "", fmt.Errorf("invalid domain %q", d)
		}
		b.WriteString(" " + d)
	}
	if len(s.Search) > 0 {
		b.WriteString("\nd.add SearchDomains *")
		for _, d := range s.Search {
			if !wgconf.ValidDomain(d) {
				return "", fmt.Errorf("invalid domain %q", d)
			}
			b.WriteString(" " + d)
		}
	}
	b.WriteString("\nset " + dnsKey + "\nquit\n")
	return b.String(), nil
}

// ClearDNS removes our DNS entry if there is one.
func ClearDNS() error {
	_, err := run("remove "+dnsKey+"\nquit\n", "/usr/sbin/scutil")
	return err
}

// Uplink is the physical path to the internet.
type Uplink struct {
	V4, V6 int // interface indexes, 0 if there is no default route
	// ID identifies the attachment: interface and gateway.
	ID string
}

// Up reports whether there is any default route.
func (u Uplink) Up() bool { return u.V4 != 0 || u.V6 != 0 }

// Same reports whether both describe the same network attachment.
func (u Uplink) Same(o Uplink) bool { return u.ID == o.ID }

// CurrentUplink inspects the routing table. ignore is the tunnel's own
// interface index.
func CurrentUplink(ignore int) (Uplink, error) {
	var u Uplink
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return u, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return u, err
	}
	var id4, id6 string
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index == ignore || rm.Flags&unix.RTF_UP == 0 ||
			rm.Flags&unix.RTF_GATEWAY == 0 || rm.Flags&unix.RTF_IFSCOPE != 0 ||
			len(rm.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		switch d := rm.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if u.V4 == 0 && d.IP == [4]byte{} && (rm.Addrs[unix.RTAX_NETMASK] == nil || ok && mask.IP == [4]byte{}) && rm.Flags&unix.RTF_HOST == 0 {
				u.V4 = rm.Index
				id4 = fmt.Sprintf("4:%d:%v", rm.Index, gateway(rm))
			}
		case *route.Inet6Addr:
			mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
			if u.V6 == 0 && d.IP == [16]byte{} && (rm.Addrs[unix.RTAX_NETMASK] == nil || ok && mask.IP == [16]byte{}) && rm.Flags&unix.RTF_HOST == 0 && !linkLocalOnly(rm) {
				u.V6 = rm.Index
				id6 = fmt.Sprintf("6:%d:%v", rm.Index, gateway(rm))
			}
		}
	}
	// IPv6 details only matter without IPv4, which the proxy prefers. Leaving
	// them out avoids needless reconnects while a network is still settling.
	u.ID = id4
	if id4 == "" {
		u.ID = id6
	}
	return u, nil
}

func gateway(rm *route.RouteMessage) string {
	switch g := rm.Addrs[unix.RTAX_GATEWAY].(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(g.IP).String()
	case *route.Inet6Addr:
		return netip.AddrFrom16(g.IP).String()
	}
	return ""
}

// linkLocalOnly spots the "default via fe80::%utunN" routes macOS adds for its
// own utun interfaces, whose gateway has no host part.
func linkLocalOnly(rm *route.RouteMessage) bool {
	g, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.Inet6Addr)
	if !ok {
		return false
	}
	for _, b := range g.IP[4:] {
		if b != 0 {
			return false
		}
	}
	return g.IP[0] == 0xfe && g.IP[1] == 0x80
}

// PinSocket ties a socket to the uplink so its packets never enter the tunnel.
func PinSocket(fd int, u Uplink) error {
	idx4, idx6 := u.V4, u.V6
	if idx4 == 0 {
		idx4 = idx6
	}
	if idx6 == 0 {
		idx6 = idx4
	}
	if idx4 == 0 {
		return errors.New("no network connection")
	}
	// macOS also accepts the IPv4 option on an IPv6 socket, but ignores it.
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	switch sa.(type) {
	case *unix.SockaddrInet4:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, idx4)
	case *unix.SockaddrInet6:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx6)
	}
	return errors.New("unexpected socket type")
}
