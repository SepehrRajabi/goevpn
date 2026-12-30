# GoeVPN

[![CI](https://github.com/SepehrRajabi/goevpn/actions/workflows/ci.yml/badge.svg)](https://github.com/SepehrRajabi/goevpn/actions/workflows/ci.yml)

> [!CAUTION]
> This is a personal project. It is **not endorsed, supported or reviewed by the
> University of Göttingen, GWDG or eduVPN**. Don't contact their support about
> it. Use it at your own risk, and use the
> [official eduVPN app](https://app.eduvpn.org/) if your Mac can run it.

A menu bar app that connects to the University of Göttingen's eduVPN (GWDG) on
Macs the official app no longer supports: macOS 12 and later, Intel and Apple
Silicon.

## For the person using it

1. Download `GoeVPN.dmg` from the
   [latest release](https://github.com/SepehrRajabi/goevpn/releases/latest), open
   it and drag GoeVPN to Applications.
2. The first time, right-click GoeVPN, choose **Open**, then **Open** again.
   (On macOS 15 and later: open it once, then allow it under System Settings →
   Privacy & Security.)
3. Choose **Set Up** and enter your Mac password. This installs a small
   background service and is only needed once.
4. Log in with your university account in the browser.

GoeVPN then lives behind the shield icon in the menu bar. The university ends
each login after some hours; GoeVPN then offers to connect again. If something
goes wrong, choose **Copy Diagnostics** and send the result to whoever gave you
the app. It contains no passwords or keys, but does contain the names and
addresses of the VPN server.

To remove it: **Remove Background Service…** in the menu, then drag the app to
the Trash.

## For the person building it

    scripts/build.sh                   # dist/GoeVPN.app, .dmg and .zip
    scripts/test.sh                    # all tests that need no root
    GOEVPN_LIVE=https://eduvpn-proxyguard.gwdg.de/eduvpn-gateway.gwdg.de \
        go test -run Live -v ./internal/engine    # is GWDG's proxy reachable?

Tunnel interface, routes, DNS and the background service need root to test.
This interrupts the internet connection for up to a second:

    go test -c -o /tmp/goevpn-root.test ./internal/e2e
    sudo scripts/root-test.sh /tmp/goevpn-root.test dist/GoeVPN.app/Contents/Helpers/goevpn-helper

Needs Go and the Xcode command line tools. The build uses Go 1.26 on purpose:
programs built with 1.27 do not run on macOS 12. For a release, raise `Version`
in `internal/ipc/ipc.go` and push a matching tag such as `v0.1.2`; GitHub then
tests, builds and publishes it. The app updates its background service by itself
after an update.

### How it works

| Part | Runs as | Does |
| --- | --- | --- |
| `app/main.swift` | user | menu bar app, starts `goevpn` |
| `cmd/goevpn` | user | login and profile, via `eduvpn-common`; also usable in a terminal |
| `cmd/goevpn-helper` | root | WireGuard tunnel, routes, DNS |

- A fresh profile is fetched for every connection and given back afterwards.
  Profiles are never written to disk. The login is kept, readable only by the
  user, in `~/Library/Application Support/GoeVPN/token.json`.
- The helper accepts commands only from the user who installed it, and only
  understands connect, disconnect and status.
- WireGuard packets travel inside HTTPS (ProxyGuard). That connection is pinned
  to the physical network, so it never loops into the tunnel and needs no route.
- Network settings change only after the server has answered. Routes disappear
  with the tunnel interface, even if the helper crashes.
- To the server it identifies as eduVPN's Linux client, whose login works
  without the official app.

## License

[MIT](LICENSE). The app contains other open source software, such as WireGuard
and eduVPN's own library; their licenses are in the app under
`Contents/Resources/Licenses.txt`. WireGuard is a registered trademark of
Jason A. Donenfeld.
