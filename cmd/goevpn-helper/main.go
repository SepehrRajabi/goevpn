// goevpn-helper is the root background service that owns the tunnel. It is
// deliberately separate from the login code, which runs as the normal user.
package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"goevpn/internal/engine"
	"goevpn/internal/ipc"
	"goevpn/internal/netcfg"
	"goevpn/internal/wgconf"
)

const (
	label      = "goevpn.helper"
	binaryPath = "/Library/PrivilegedHelperTools/goevpn-helper"
	plistPath  = "/Library/LaunchDaemons/goevpn.helper.plist"
	logPath    = "/var/log/goevpn-helper.log"
	maxLog     = 1 << 20
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: goevpn-helper install --uid UID | uninstall | run --uid UID | version")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	uid := fs.Int("uid", -1, "user allowed to control the VPN")
	_ = fs.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println(ipc.Version)
		return
	case "install":
		err = install(*uid)
	case "uninstall":
		err = uninstall()
	case "run":
		err = run(*uid)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "goevpn-helper:", err)
		os.Exit(1)
	}
}

func needRoot(uid int, checkUID bool) error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root")
	}
	if !checkUID {
		return nil
	}
	if uid < 0 {
		return errors.New("--uid is required")
	}
	_, err := user.LookupId(strconv.Itoa(uid))
	return err
}

func launchctl(args ...string) error {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %w: %s", args[0], err, bytes.TrimSpace(out))
	}
	return nil
}

// writeRootFile replaces path atomically, so a running helper keeps its old
// binary and a planted symlink is never followed.
func writeRootFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".goevpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chown(0, 0)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func plist(uid int) []byte {
	var b bytes.Buffer
	str := func(s string) {
		b.WriteString("<string>")
		_ = xml.EscapeText(&b, []byte(s))
		b.WriteString("</string>\n")
	}
	b.WriteString(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key>`)
	str(label)
	b.WriteString("<key>ProgramArguments</key><array>\n")
	for _, a := range []string{binaryPath, "run", "--uid", strconv.Itoa(uid)} {
		str(a)
	}
	b.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>StandardErrorPath</key>")
	str(logPath)
	b.WriteString("</dict></plist>\n")
	return b.Bytes()
}

func install(uid int) error {
	if err := needRoot(uid, true); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	// Doesn't exist on a fresh system.
	if err := os.MkdirAll(filepath.Dir(binaryPath), 0o755); err != nil {
		return err
	}
	stop()
	if err := writeRootFile(binaryPath, data, 0o755); err != nil {
		return err
	}
	if err := writeRootFile(plistPath, plist(uid), 0o644); err != nil {
		return err
	}
	_ = launchctl("enable", "system/"+label)
	// launchd needs a moment to forget the previous instance.
	for i := range 20 {
		if err = launchctl("bootstrap", "system", plistPath); err == nil {
			break
		}
		if i < 19 {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if err != nil {
		return err
	}
	for range 40 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err = ipc.Call(ctx, ipc.SocketPath, ipc.Request{Op: ipc.OpStatus})
		cancel()
		if err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("installed, but the service does not start, see %s: %w", logPath, err)
}

// stop ends a running helper, which disconnects on its way out. launchctl may
// return before launchd is done, so wait until the service is gone.
func stop() {
	_ = launchctl("bootout", "system/"+label)
	for range 40 {
		if launchctl("print", "system/"+label) != nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func uninstall() error {
	if err := needRoot(0, false); err != nil {
		return err
	}
	stop()
	var errs []error
	for _, p := range []string{plistPath, binaryPath, ipc.SocketPath, logPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, netcfg.ClearDNS())...)
}

func run(uid int) error {
	if err := needRoot(uid, true); err != nil {
		return err
	}
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > maxLog {
		_ = os.Truncate(logPath, 0)
	}
	// Left behind if a previous helper was killed while connected.
	if err := netcfg.ClearDNS(); err != nil {
		log.Printf("removing old DNS settings: %v", err)
	}
	if err := os.Remove(ipc.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// No window in which another user could connect.
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: ipc.SocketPath, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return err
	}
	if err := os.Chown(ipc.SocketPath, uid, 0); err != nil {
		return err
	}

	e := engine.New(engine.MacOS{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	served := make(chan error, 1)
	go func() { served <- ipc.Serve(l, uint32(uid), handler(e)) }()
	log.Printf("goevpn-helper %s ready", ipc.Version)
	select {
	case <-sig:
	case err = <-served:
	}
	_ = l.Close()
	e.Down()
	return err
}

func handler(e *engine.Engine) func(context.Context, ipc.Request) ipc.Response {
	return func(ctx context.Context, r ipc.Request) ipc.Response {
		var err error
		switch r.Op {
		case ipc.OpStatus:
		case ipc.OpDown:
			e.Down()
		case ipc.OpUp:
			err = up(ctx, e, r)
			if err != nil {
				log.Printf("connecting failed: %v", err)
			}
		default:
			err = errors.New("unknown request")
		}
		resp := ipc.Response{Status: e.Status()}
		if err != nil {
			resp.Error = err.Error()
		}
		return resp
	}
}

func up(ctx context.Context, e *engine.Engine, r ipc.Request) error {
	c, err := wgconf.Parse(r.Config)
	if err != nil {
		return fmt.Errorf("the server sent an unusable profile: %w", err)
	}
	for _, d := range r.SearchDomains {
		if !wgconf.ValidDomain(d) {
			return errors.New("the server sent an invalid search domain")
		}
	}
	opt := engine.Options{Config: c, DefaultGateway: r.DefaultGateway, SearchDomains: r.SearchDomains}
	if r.ExpiresAt > 0 {
		opt.ExpiresAt = time.Unix(r.ExpiresAt, 0)
	}
	return e.Up(ctx, opt)
}
