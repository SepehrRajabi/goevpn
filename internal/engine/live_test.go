package engine

import (
	"net/url"
	"os"
	"testing"

	"goevpn/internal/netcfg"
)

// TestLiveProxy checks that a real ProxyGuard server accepts our upgrade, on
// every address it has. It needs no login: GOEVPN_LIVE=<proxy URL>.
func TestLiveProxy(t *testing.T) {
	raw := os.Getenv("GOEVPN_LIVE")
	if raw == "" {
		t.Skip("GOEVPN_LIVE is not set")
	}
	pu, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u, err := netcfg.CurrentUplink(-1)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uplink %+v", u)
	addrs, err := resolve(t.Context(), pu.Host+":443", u)
	if err != nil {
		t.Fatal(err)
	}
	b := &proxyBind{url: pu, pin: func(fd int) error { return netcfg.PinSocket(fd, u) }}
	for _, a := range addrs {
		c, err := b.dialAddr(t.Context(), a)
		if err != nil {
			t.Errorf("%s: %v", a, err)
			continue
		}
		t.Logf("%s: upgraded, from %s", a, c.LocalAddr())
		c.Close()
	}
}
