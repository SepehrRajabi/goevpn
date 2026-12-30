package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func serve(t *testing.T, uid uint32, h func(context.Context, Request) Response) string {
	t.Helper()
	// t.TempDir is too long for a unix socket path.
	dir, err := os.MkdirTemp("/tmp", "goevpn")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); os.RemoveAll(dir) })
	go Serve(l, uid, h) //nolint:errcheck
	return p
}

func TestCall(t *testing.T) {
	p := serve(t, uint32(os.Getuid()), func(_ context.Context, r Request) Response {
		if r.Op == OpUp {
			return Response{Error: "nope: " + r.Config}
		}
		return Response{Status: Status{State: Connected}}
	})
	r, err := Call(t.Context(), p, Request{Op: OpStatus})
	if err != nil || r.Status.State != Connected {
		t.Fatal(r, err)
	}
	if _, err = Call(t.Context(), p, Request{Op: OpUp, Config: "x"}); err == nil || err.Error() != "nope: x" {
		t.Fatal(err)
	}
}

func TestOtherUsersAreRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	p := serve(t, uint32(os.Getuid())+1, func(context.Context, Request) Response {
		t.Error("handler reached")
		return Response{}
	})
	if _, err := Call(t.Context(), p, Request{Op: OpStatus}); err == nil || err.Error() != "permission denied" {
		t.Fatal(err)
	}
}

func TestCancelReachesTheHelper(t *testing.T) {
	cancelled := make(chan struct{})
	p := serve(t, uint32(os.Getuid()), func(ctx context.Context, _ Request) Response {
		<-ctx.Done()
		close(cancelled)
		return Response{}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := Call(ctx, p, Request{Op: OpUp}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("helper kept going")
	}
}

func TestNoHelper(t *testing.T) {
	if _, err := Call(t.Context(), "/tmp/goevpn-does-not-exist", Request{}); !errors.Is(err, ErrNoHelper) {
		t.Fatal(err)
	}
}
