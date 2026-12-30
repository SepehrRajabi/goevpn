package engine

import (
	"net"

	"golang.zx2c4.com/wireguard/tun"

	"goevpn/internal/netcfg"
)

// MacOS is the real System. It needs root.
type MacOS struct{}

// CreateTUN opens a new utun interface.
func (MacOS) CreateTUN(mtu int) (tun.Device, string, int, error) {
	d, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, "", 0, err
	}
	name, err := d.Name()
	if err == nil {
		var ifc *net.Interface
		if ifc, err = net.InterfaceByName(name); err == nil {
			return d, name, ifc.Index, nil
		}
	}
	d.Close()
	return nil, "", 0, err
}

// Apply configures the interface, routes and DNS.
func (MacOS) Apply(ifname string, s netcfg.Settings) error { return netcfg.Apply(ifname, s) }

// ClearDNS removes the DNS settings.
func (MacOS) ClearDNS() error { return netcfg.ClearDNS() }

// Uplink finds the physical network.
func (MacOS) Uplink(ignore int) (netcfg.Uplink, error) { return netcfg.CurrentUplink(ignore) }

// Pin ties a socket to the physical network.
func (MacOS) Pin(fd int, u netcfg.Uplink) error { return netcfg.PinSocket(fd, u) }
