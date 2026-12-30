// goevpn connects to an eduVPN server on Macs the official app doesn't support.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"strings"
	"syscall"
	"time"

	"goevpn/internal/account"
	"goevpn/internal/ipc"
)

const usage = `usage: goevpn <command> [options]

commands:
  connect      log in if needed and connect
  disconnect   disconnect
  status       show the connection
  logout       disconnect and forget the login
  version      print the version

options:
  --renew          log in again even if the current login is valid (connect)
  --profile ID     use this profile (connect)
  --server URL     eduVPN server, default ` + account.DefaultServer + `
  --json           machine-readable output
`

// Exit codes; the app uses them to decide what to offer.
const (
	exitError    = 1
	exitUsage    = 2
	exitNoHelper = 3
)

// event is one line of --json output.
type event struct {
	Event   string      `json:"event"` // login, progress, status, error
	Message string      `json:"message,omitempty"`
	URL     string      `json:"url,omitempty"`
	Code    string      `json:"code,omitempty"`
	Status  *ipc.Status `json:"status,omitempty"`
}

type app struct {
	json    bool
	server  string
	profile string
	renew   bool
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	var a app
	fs := flag.NewFlagSet("goevpn", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fs.BoolVar(&a.json, "json", false, "")
	fs.BoolVar(&a.renew, "renew", false, "")
	fs.StringVar(&a.server, "server", account.DefaultServer, "")
	fs.StringVar(&a.profile, "profile", "", "")
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(exitUsage)
	}
	if !strings.HasSuffix(a.server, "/") {
		a.server += "/"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "connect":
		err = a.connect(ctx)
	case "disconnect":
		err = a.disconnect(ctx)
	case "status":
		err = a.status(ctx)
	case "watch":
		err = a.watch(ctx)
	case "logout":
		if err = a.disconnect(ctx); err == nil || errors.Is(err, ipc.ErrNoHelper) {
			var dir string
			if dir, err = account.Dir(); err == nil {
				err = account.Forget(dir)
			}
		}
	case "version":
		fmt.Println(ipc.Version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	if err != nil {
		os.Exit(a.fail(ctx, err))
	}
}

func (a *app) emit(e event) {
	if a.json {
		_ = json.NewEncoder(os.Stdout).Encode(e)
		return
	}
	switch e.Event {
	case "login":
		fmt.Printf("Log in with your university account in the browser. If it did not open, go to:\n%s\n", e.URL)
	case "progress":
		fmt.Println(e.Message)
	case "status":
		printStatus(*e.Status)
	}
}

func (a *app) fail(ctx context.Context, err error) int {
	code, exit := "failed", exitError
	switch {
	case ctx.Err() != nil:
		code, err = "cancelled", errors.New("cancelled")
	case errors.Is(err, ipc.ErrNoHelper):
		code, exit = "no_helper", exitNoHelper
	case errors.Is(err, account.ErrBusy):
		code = "busy"
	}
	if a.json {
		a.emit(event{Event: "error", Message: err.Error(), Code: code})
	} else {
		fmt.Fprintln(os.Stderr, "goevpn:", err)
	}
	return exit
}

func openBrowser(u string) error {
	return exec.Command("/usr/bin/open", u).Run()
}

func (a *app) session() (*account.Session, error) {
	dir, err := account.Dir()
	if err != nil {
		return nil, err
	}
	return account.Open(dir, a.server, a.profile, func(u string) error {
		a.emit(event{Event: "login", URL: u})
		// The address was printed, so a failure here is not the end.
		if err := openBrowser(u); err != nil && a.json {
			return err
		}
		return nil
	})
}

func (a *app) connect(ctx context.Context) error {
	// Checked first so nobody logs in for nothing.
	resp, err := ipc.Call(ctx, ipc.SocketPath, ipc.Request{Op: ipc.OpStatus})
	if err != nil {
		return err
	}
	switch resp.Status.State {
	case ipc.Disconnected, ipc.Expired:
	default:
		if !a.renew && resp.Status.State == ipc.Connected {
			a.emit(event{Event: "status", Status: &resp.Status})
			return nil
		}
		// A new login must not depend on the old tunnel.
		if _, err := ipc.Call(ctx, ipc.SocketPath, ipc.Request{Op: ipc.OpDown}); err != nil {
			return err
		}
	}

	s, err := a.session()
	if err != nil {
		return err
	}
	defer s.Close()
	a.emit(event{Event: "progress", Message: "Getting a VPN profile…"})
	lctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	p, err := s.Fetch(lctx, a.renew)
	if err != nil {
		if errors.Is(lctx.Err(), context.DeadlineExceeded) {
			return errors.New("the login was not completed within 10 minutes")
		}
		return err
	}
	a.emit(event{Event: "progress", Message: "Connecting…"})
	req := ipc.Request{
		Op:             ipc.OpUp,
		Config:         p.Config,
		DefaultGateway: p.DefaultGateway,
		SearchDomains:  p.SearchDomains,
	}
	if !p.ExpiresAt.IsZero() {
		req.ExpiresAt = p.ExpiresAt.Unix()
	}
	resp, err = ipc.Call(ctx, ipc.SocketPath, req)
	if err != nil {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
		defer cancel()
		// If this was cancelled just as the tunnel came up, it must not stay
		// up with a profile the server no longer knows.
		_, _ = ipc.Call(rctx, ipc.SocketPath, ipc.Request{Op: ipc.OpDown})
		_ = s.Release(rctx)
		return err
	}
	a.emit(event{Event: "status", Status: &resp.Status})
	return nil
}

func (a *app) disconnect(ctx context.Context) error {
	resp, err := ipc.Call(ctx, ipc.SocketPath, ipc.Request{Op: ipc.OpDown})
	if err != nil {
		return err
	}
	// Best effort: the tunnel is down either way, and the server cleans up
	// by itself when the session ends.
	if s, serr := a.session(); serr == nil {
		rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		_ = s.Release(rctx)
		cancel()
		s.Close()
	}
	a.emit(event{Event: "status", Status: &resp.Status})
	return nil
}

func (a *app) status(ctx context.Context) error {
	resp, err := ipc.Call(ctx, ipc.SocketPath, ipc.Request{Op: ipc.OpStatus})
	if err != nil {
		return err
	}
	a.emit(event{Event: "status", Status: &resp.Status})
	return nil
}

// watch streams status changes to the menu bar app until its stdin closes,
// which happens when the app exits for whatever reason.
func (a *app) watch(ctx context.Context) error {
	a.json = true
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	var last event
	for first := true; ctx.Err() == nil; first = false {
		cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := ipc.Call(cctx, ipc.SocketPath, ipc.Request{Op: ipc.OpStatus})
		ccancel()
		var e event
		if err != nil {
			e = event{Event: "error", Message: err.Error(), Code: "failed"}
			if errors.Is(err, ipc.ErrNoHelper) {
				e.Code = "no_helper"
			}
		} else {
			e = event{Event: "status", Status: &resp.Status}
		}
		if ctx.Err() == nil && (first || !reflect.DeepEqual(e, last)) {
			a.emit(e)
			last = e
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

func printStatus(s ipc.Status) {
	fmt.Println("State:   ", s.State)
	if s.Error != "" {
		fmt.Println("Problem: ", s.Error)
	}
	if s.State == ipc.Disconnected || s.State == ipc.Expired {
		return
	}
	if s.ExpiresAt > 0 {
		t := time.Unix(s.ExpiresAt, 0)
		fmt.Printf("Login valid until %s (%s left)\n", t.Format("Mon 15:04"), time.Until(t).Round(time.Minute))
	}
	if len(s.Addresses) > 0 {
		fmt.Println("Address: ", strings.Join(s.Addresses, ", "))
	}
	fmt.Printf("Traffic:  %.1f MB in, %.1f MB out\n", float64(s.RxBytes)/1e6, float64(s.TxBytes)/1e6)
}
