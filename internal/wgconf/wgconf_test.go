package wgconf

import (
	"net/netip"
	"strings"
	"testing"
)

const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// Shaped like a real GWDG profile, with a dummy key.
const gwdg = `# comment
[Interface]
MTU = 1320
PrivateKey = ` + key + `
Address = 10.54.171.100/21,2a06:93c1:146::364/64
DNS = 134.76.10.46,2a06:93c7:d1::1,uni-goettingen.de

[Peer]
PublicKey = ` + key + `
PresharedKey = ` + key + `
AllowedIPs = ::/0,0.0.0.0/1,128.0.0.0/3
ProxyEndpoint = https://eduvpn-proxyguard.gwdg.de/eduvpn-gateway.gwdg.de
`

func TestParseGWDG(t *testing.T) {
	c, err := Parse(strings.ReplaceAll(gwdg, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != 1320 || len(c.Addresses) != 2 || len(c.DNS) != 2 || c.PresharedKey == nil ||
		len(c.SearchDomains) != 1 || c.Endpoint != "" || c.Keepalive != 25 {
		t.Fatalf("unexpected: %+v", c)
	}
	var got []string
	for _, r := range c.Routes() {
		got = append(got, r.String())
	}
	if s := strings.Join(got, " "); s != "8000::/1 4000::/2 2000::/3 1000::/4 800::/5 400::/6 200::/7 100::/8 "+
		"64.0.0.0/2 32.0.0.0/3 16.0.0.0/4 8.0.0.0/5 4.0.0.0/6 2.0.0.0/7 1.0.0.0/8 128.0.0.0/3" {
		t.Fatal(s)
	}
	u := c.UAPI(netip.MustParseAddrPort("127.0.0.1:51821"))
	for _, want := range []string{"private_key=000102", "endpoint=127.0.0.1:51821\n", "allowed_ip=::/0\n", "allowed_ip=128.0.0.0/3\n", "persistent_keepalive_interval=25\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for name, r := range map[string][2]string{
		"http proxy":       {"https://", "http://"},
		"file proxy":       {"https://", "file://"},
		"bad key":          {"PrivateKey = " + key, "PrivateKey = c2hvcnQ="},
		"no key":           {"PrivateKey = " + key, ""},
		"uapi injection":   {"AllowedIPs = ::/0", "AllowedIPs = ::/0\\nprivate_key=0"},
		"shell in dns":     {"uni-goettingen.de", "a;b $(id)"},
		"option in dns":    {"uni-goettingen.de", "-x"},
		"zone":             {"2a06:93c7:d1::1", "fe80::1%en0"},
		"huge mtu":         {"1320", "99999"},
		"second peer":      {"[Peer]", "[Peer]\n[Peer]"},
		"no peer":          {"[Peer]", "[Other]"},
		"no endpoint":      {"ProxyEndpoint", "Something"},
		"endpoint no port": {"ProxyEndpoint = https://eduvpn-proxyguard.gwdg.de/eduvpn-gateway.gwdg.de", "Endpoint = example.org"},
	} {
		if !strings.Contains(gwdg, r[0]) {
			t.Fatalf("%s: broken test", name)
		}
		_, err := Parse(strings.Replace(gwdg, r[0], r[1], 1))
		if name == "shell in dns" && err == nil {
			// ";" starts a comment, which leaves the harmless "a".
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "c2hvcnQ") {
			t.Errorf("%s: error leaks the key", name)
		}
	}
}

func TestHooksAreIgnored(t *testing.T) {
	c, err := Parse(strings.Replace(gwdg, "MTU = 1320", "MTU = 1320\nPostUp = rm -rf /", 1))
	if err != nil || strings.Contains(c.UAPI(netip.AddrPort{}), "rm") {
		t.Fatal("hook not ignored", err)
	}
}
