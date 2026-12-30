// Package account talks to the eduVPN server: login in the browser, fetching a
// fresh profile, and handing it back on disconnect. It runs as the normal user.
package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"codeberg.org/eduVPN/eduvpn-common/client"
	"codeberg.org/eduVPN/eduvpn-common/types/cookie"
	"codeberg.org/eduVPN/eduvpn-common/types/protocol"
	srvtypes "codeberg.org/eduVPN/eduvpn-common/types/server"
	"golang.org/x/sys/unix"

	"goevpn/internal/ipc"
)

const (
	// DefaultServer is GWDG's eduVPN server.
	DefaultServer = "https://eduvpn.gwdg.de/"
	// The Linux client ID is the one whose login returns to a local web
	// server; the macOS one needs the official app's URL scheme.
	clientID = "org.eduvpn.app.linux"
)

// Profile is a fetched VPN configuration.
type Profile struct {
	Name           string
	Config         string
	ExpiresAt      time.Time
	DefaultGateway bool
	SearchDomains  []string
}

// Session is one use of the stored login.
type Session struct {
	c      *client.Client
	server string
	dir    string
	lock   *os.File

	// wantProfile is the profile ID the user asked for, or empty.
	wantProfile string
	openURL     func(string) error
	openErr     error
	cancel      context.CancelFunc
}

// Dir is where the login state lives.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "GoeVPN"), nil
}

// ErrBusy means another connect or disconnect is still running.
var ErrBusy = errors.New("another GoeVPN command is still running")

// Open loads the stored login from dir. openURL shows the login page.
func Open(dir, server, profile string, openURL func(string) error) (*Session, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	s := &Session{server: server, dir: dir, lock: lock, wantProfile: profile, openURL: openURL}
	s.c, err = client.New(clientID, "goevpn-"+ipc.Version, dir, s.onState, fileLogger{})
	if err != nil {
		lock.Close()
		return nil, err
	}
	s.c.TokenGetter = s.loadToken
	s.c.TokenSetter = s.saveToken
	if err := s.c.Register(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close saves the state and releases the lock.
func (s *Session) Close() {
	s.c.Deregister()
	s.lock.Close()
}

func (s *Session) onState(_, state client.FSMStateID, data any) bool {
	switch state {
	case client.StateOAuthStarted:
		u, _ := data.(string)
		p, err := url.Parse(u)
		if err == nil && p.Scheme != "https" {
			err = errors.New("the server sent an invalid login address")
		}
		if err == nil {
			err = s.openURL(u)
		}
		if err != nil {
			s.openErr = err
			s.cancel()
		}
		return true
	case client.StateAskProfile:
		d, ok := data.(*srvtypes.RequiredAskTransition)
		if !ok {
			return false
		}
		profiles, ok := d.Data.(*srvtypes.Profiles)
		if !ok {
			return false
		}
		id := choose(profiles, s.wantProfile)
		return d.C.Send(id) == nil
	}
	return false
}

// choose picks a profile when the server offers several.
func choose(p *srvtypes.Profiles, want string) string {
	ids := slices.Sorted(maps.Keys(p.Map))
	if want != "" {
		// Passed on even if unknown, so the user gets an error, not a
		// silently different profile.
		return want
	}
	best := ids[0]
	for _, id := range ids[1:] {
		if p.Map[id].Priority > p.Map[best].Priority {
			best = id
		}
	}
	return best
}

// Fetch returns a fresh profile, asking the user to log in if necessary or if
// relogin is set.
func (s *Session) Fetch(ctx context.Context, relogin bool) (*Profile, error) {
	ctx, s.cancel = context.WithCancel(ctx)
	defer s.cancel()
	s.openErr = nil
	p, err := s.fetch(ctx, relogin)
	if s.openErr != nil {
		return nil, fmt.Errorf("could not open the login page: %w", s.openErr)
	}
	return p, err
}

func (s *Session) fetch(ctx context.Context, relogin bool) (*Profile, error) {
	ck := cookie.NewWithContext(ctx)
	defer ck.Cancel() //nolint:errcheck
	known, err := s.known()
	if err != nil {
		return nil, err
	}
	if relogin {
		if err := os.Remove(s.tokenPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if !known {
		// Registers the server; logging in is left to GetConfig below.
		var never int64
		if err := s.c.AddServer(ck, s.server, srvtypes.TypeCustom, &never); err != nil {
			return nil, err
		}
	}
	if s.wantProfile != "" && known {
		// Fails before the first connection, when onState takes care of it.
		_ = s.c.SetProfileID(s.wantProfile)
	}
	// TCP because GWDG's ProxyGuard setup is what is known to work, and it
	// gets through networks that block UDP.
	cfg, err := s.c.GetConfig(ck, s.server, srvtypes.TypeCustom, true, false)
	if err != nil {
		return nil, err
	}
	if cfg.Protocol != protocol.WireGuard && cfg.Protocol != protocol.WireGuardProxy {
		return nil, errors.New("the server only offers OpenVPN for this profile, which GoeVPN does not support")
	}
	p := &Profile{Config: cfg.VPNConfig, DefaultGateway: cfg.DefaultGateway, SearchDomains: cfg.DNSSearchDomains}
	if exp, err := s.c.ExpiryTimes(); err == nil {
		p.ExpiresAt = time.Unix(exp.EndTime, 0)
	}
	if cur, err := s.c.CurrentServer(); err == nil && cur.Custom != nil {
		p.Name = cur.Custom.Profiles.Current
	}
	return p, nil
}

func (s *Session) known() (bool, error) {
	l, err := s.c.ServerList()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(l.Custom, func(c srvtypes.Server) bool {
		return strings.TrimSuffix(c.Identifier, "/") == strings.TrimSuffix(s.server, "/")
	}), nil
}

// Release tells the server that the profile is no longer in use.
func (s *Session) Release(ctx context.Context) error {
	known, err := s.known()
	if err != nil || !known {
		return err
	}
	ck := cookie.NewWithContext(ctx)
	defer ck.Cancel() //nolint:errcheck
	return s.c.Cleanup(ck)
}

// Forget deletes the stored login.
func Forget(dir string) error {
	var errs []error
	for _, f := range []string{"token.json", "state.json"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type storedToken struct {
	Server string          `json:"server"`
	Token  srvtypes.Tokens `json:"token"`
}

func (s *Session) tokenPath() string { return filepath.Join(s.dir, "token.json") }

// saveToken keeps the login in a file only the user can read. The keychain
// would ask for the password again after every update of an unsigned app.
func (s *Session) saveToken(id string, _ srvtypes.Type, t srvtypes.Tokens) {
	b, err := json.Marshal(storedToken{Server: id, Token: t})
	if err == nil {
		tmp := s.tokenPath() + ".tmp"
		_ = os.Remove(tmp)
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, s.tokenPath())
		}
	}
	if err != nil {
		slog.Warn("could not store the login", "error", err)
	}
}

func (s *Session) loadToken(id string, _ srvtypes.Type) *srvtypes.Tokens {
	b, err := os.ReadFile(s.tokenPath())
	if err != nil {
		return nil
	}
	var t storedToken
	if json.Unmarshal(b, &t) != nil || t.Server != id {
		return nil
	}
	return &t.Token
}

// fileLogger replaces the library's logger, which prints to stdout.
type fileLogger struct{}

func (fileLogger) Init(dir string) (*slog.Logger, error) {
	f, err := os.OpenFile(filepath.Join(dir, "log.txt"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo})), nil
}

func (fileLogger) Close() error { return nil }
