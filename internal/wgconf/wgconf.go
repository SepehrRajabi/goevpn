// Package wgconf parses the WireGuard profile handed out by an eduVPN server.
//
// The result is consumed by a root process, so parsing is strict: every value
// is converted to a typed one, and wg-quick hooks (PostUp and friends) are
// never represented, let alone executed.
package wgconf

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Config is a validated single-peer WireGuard configuration.
type Config struct {
	PrivateKey    [32]byte
	Addresses     []netip.Prefix
	DNS           []netip.Addr
	SearchDomains []string
	MTU           int

	PublicKey    [32]byte
	PresharedKey *[32]byte
	AllowedIPs   []netip.Prefix
	// Endpoint is host:port for plain UDP. Empty if ProxyEndpoint is set.
	Endpoint string
	// ProxyEndpoint is the https URL of a ProxyGuard server.
	ProxyEndpoint string
	Keepalive     int
}

const (
	maxSize    = 64 << 10
	defaultMTU = 1280
	// A keepalive makes the handshake start right away and keeps ProxyGuard's
	// 60 second idle timeout from closing the connection.
	defaultKeepalive = 25
)

func parseKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		// Never include the value: it may be a private key.
		return k, errors.New("not a valid WireGuard key")
	}
	copy(k[:], b)
	return k, nil
}

func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" || a.Is4In6() {
			return netip.Prefix{}, errors.New("unsupported address form")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err == nil && p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("unsupported address form")
	}
	return p, err
}

// ValidDomain reports whether s is a plain DNS name, safe to hand to scutil.
func ValidDomain(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

func validEndpoint(s string) error {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
		return errors.New("invalid port")
	}
	if _, err := netip.ParseAddr(h); err != nil && !ValidDomain(h) {
		return errors.New("invalid host")
	}
	return nil
}

func validProxy(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("must be an https URL")
	}
	return nil
}

// Parse parses and validates a profile.
func Parse(s string) (*Config, error) {
	if len(s) > maxSize {
		return nil, errors.New("profile is too large")
	}
	c := &Config{MTU: defaultMTU, Keepalive: defaultKeepalive}
	var section string
	var havePriv, havePub bool
	peers := 0
	for i, line := range strings.Split(s, "\n") {
		if j := strings.IndexAny(line, "#;"); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", i+1)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		var err error
		switch section + "." + k {
		case "interface.privatekey":
			c.PrivateKey, err = parseKey(v)
			havePriv = err == nil
		case "interface.address":
			for _, a := range splitList(v) {
				var p netip.Prefix
				if p, err = parsePrefix(a); err != nil {
					break
				}
				c.Addresses = append(c.Addresses, p)
			}
		case "interface.dns":
			for _, d := range splitList(v) {
				if a, aerr := netip.ParseAddr(d); aerr == nil && a.Zone() == "" {
					c.DNS = append(c.DNS, a)
				} else if ValidDomain(d) {
					c.SearchDomains = append(c.SearchDomains, d)
				} else {
					err = errors.New("invalid DNS entry")
				}
			}
		case "interface.mtu":
			c.MTU, err = strconv.Atoi(v)
			if err == nil && (c.MTU < 576 || c.MTU > 9000) {
				err = errors.New("out of range")
			}
		case "peer.publickey":
			c.PublicKey, err = parseKey(v)
			havePub = err == nil
		case "peer.presharedkey":
			var psk [32]byte
			psk, err = parseKey(v)
			c.PresharedKey = &psk
		case "peer.allowedips":
			for _, a := range splitList(v) {
				var p netip.Prefix
				if p, err = parsePrefix(a); err != nil {
					break
				}
				c.AllowedIPs = append(c.AllowedIPs, p.Masked())
			}
		case "peer.endpoint":
			c.Endpoint, err = v, validEndpoint(v)
		case "peer.proxyendpoint":
			c.ProxyEndpoint, err = v, validProxy(v)
		case "peer.persistentkeepalive":
			if v != "off" && v != "0" {
				c.Keepalive, err = strconv.Atoi(v)
				if err == nil && (c.Keepalive < 1 || c.Keepalive > 65535) {
					err = errors.New("out of range")
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", i+1, k, err)
		}
	}
	switch {
	case peers != 1:
		return nil, fmt.Errorf("expected exactly one [Peer], found %d", peers)
	case !havePriv:
		return nil, errors.New("PrivateKey is missing")
	case !havePub:
		return nil, errors.New("PublicKey is missing")
	case len(c.Addresses) == 0:
		return nil, errors.New("Address is missing")
	case len(c.AllowedIPs) == 0:
		return nil, errors.New("AllowedIPs is missing")
	case c.Endpoint == "" && c.ProxyEndpoint == "":
		return nil, errors.New("neither Endpoint nor ProxyEndpoint is set")
	}
	if c.ProxyEndpoint != "" {
		c.Endpoint = ""
	}
	return c, nil
}

// UAPI renders the configuration for wireguard-go, with the server's resolved
// address.
func (c *Config) UAPI(endpoint netip.AddrPort) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=0\nreplace_peers=true\n", hex.EncodeToString(c.PrivateKey[:]))
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(c.PublicKey[:]))
	if c.PresharedKey != nil {
		fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(c.PresharedKey[:]))
	}
	fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", endpoint, c.Keepalive)
	for _, p := range c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	return b.String()
}

// Routes returns the prefixes to route into the tunnel. The real default route
// stays in place: the connection to the server needs it, and nothing has to be
// restored afterwards.
//
// Large routes starting at address zero are special. macOS confuses 0.0.0.0/1
// and ::/1 with the default route when it looks up the path for a socket that
// is pinned to an interface, which cuts off the connection to the server. So
// they are split up, leaving out the first /8, which contains no addresses in
// use on the internet: 0.0.0.0/1 becomes 64.0.0.0/2, 32.0.0.0/3, ... 1.0.0.0/8.
func (c *Config) Routes() []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range c.AllowedIPs {
		if !p.Addr().IsUnspecified() || p.Bits() >= 8 {
			add(p)
			continue
		}
		for bits := p.Bits() + 1; bits <= 8; bits++ {
			b := p.Addr().AsSlice()
			b[0] = 1 << (8 - bits)
			a, _ := netip.AddrFromSlice(b)
			add(netip.PrefixFrom(a, bits))
		}
	}
	return out
}
