// Package ipc is the small protocol between the user's programs and the root
// helper: one JSON request and one JSON response per unix socket connection.
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// SocketPath is where the helper listens.
const SocketPath = "/var/run/goevpn.sock"

// Version is compared between app and helper; bump it on every release so the
// app knows when to offer a helper update.
const Version = "0.1.2"

const maxMessage = 256 << 10

// Operations understood by the helper.
const (
	OpStatus = "status"
	OpUp     = "up"
	OpDown   = "down"
)

// Tunnel states.
const (
	Disconnected = "disconnected"
	Connecting   = "connecting"
	Connected    = "connected"
	Reconnecting = "reconnecting"
	Expired      = "expired"
)

// Request is sent by the client.
type Request struct {
	Op             string   `json:"op"`
	Config         string   `json:"config,omitempty"`
	ExpiresAt      int64    `json:"expires_at,omitempty"`
	DefaultGateway bool     `json:"default_gateway,omitempty"`
	SearchDomains  []string `json:"search_domains,omitempty"`
}

// Status describes the tunnel.
type Status struct {
	State         string   `json:"state"`
	Since         int64    `json:"since,omitempty"`
	ExpiresAt     int64    `json:"expires_at,omitempty"`
	LastHandshake int64    `json:"last_handshake,omitempty"`
	RxBytes       int64    `json:"rx_bytes"`
	TxBytes       int64    `json:"tx_bytes"`
	Addresses     []string `json:"addresses,omitempty"`
	Interface     string   `json:"interface,omitempty"`
	Error         string   `json:"error,omitempty"`
	HelperVersion string   `json:"helper_version,omitempty"`
}

// Response is returned by the helper.
type Response struct {
	Error  string `json:"error,omitempty"`
	Status Status `json:"status"`
}

// ErrNoHelper means the background service isn't installed or isn't running.
var ErrNoHelper = errors.New("the background service is not running; open GoeVPN to set it up")

// Call sends one request. Cancelling ctx closes the connection, which makes
// the helper abandon an OpUp in progress.
func Call(ctx context.Context, path string, req Request) (*Response, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, errors.New("the background service was installed for a different user of this Mac")
		}
		return nil, ErrNoHelper
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(c, maxMessage)).Decode(&resp); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("the background service did not answer: %w", err)
	}
	if resp.Error != "" {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}

// Serve answers requests from root and allowedUID until l is closed.
func Serve(l *net.UnixListener, allowedUID uint32, h func(context.Context, Request) Response) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Such as running out of file descriptors: don't spin.
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go serveConn(c, allowedUID, h)
	}
}

func serveConn(c *net.UnixConn, allowedUID uint32, h func(context.Context, Request) Response) {
	defer c.Close()
	uid, err := peerUID(c)
	if err != nil || (uid != 0 && uid != allowedUID) {
		_ = json.NewEncoder(c).Encode(Response{Error: "permission denied"})
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var req Request
	if err := json.NewDecoder(io.LimitReader(c, maxMessage)).Decode(&req); err != nil {
		_ = json.NewEncoder(c).Encode(Response{Error: "invalid request"})
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	// The client sends nothing more, so a finished read means it went away.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, c)
		cancel()
	}()
	resp := h(ctx, req)
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = json.NewEncoder(c).Encode(resp)
}
