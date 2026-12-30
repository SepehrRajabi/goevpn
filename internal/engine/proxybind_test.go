package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// session starts a proxySession without TLS and without a server.
func session(t *testing.T) (*proxyBind, *proxySession, conn.ReceiveFunc) {
	t.Helper()
	b := &proxyBind{url: &url.URL{Scheme: "https", Host: "x"}, report: func(error) {}, pin: func(int) error { return nil }}
	b.addrs = append(b.addrs, mustAddr("127.0.0.1:1"))
	s := &proxySession{b: b, want: make(chan struct{}, 1), ready: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	b.s = s
	return b, s, s.receive
}

func mustAddr(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func pipe() (*proxyConn, net.Conn) {
	a, b := net.Pipe()
	return &proxyConn{Conn: a, r: bufio.NewReader(a), done: make(chan struct{})}, b
}

func recv(t *testing.T, f conn.ReceiveFunc) (string, error) {
	t.Helper()
	buf := make([]byte, 1500)
	sizes := make([]int, 1)
	type result struct {
		s   string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		_, err := f([][]byte{buf}, sizes, make([]conn.Endpoint, 1))
		ch <- result{string(buf[:sizes[0]]), err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-time.After(3 * time.Second):
		t.Fatal("receive hangs")
		return "", nil
	}
}

func TestFraming(t *testing.T) {
	b, s, receive := session(t)
	// Sent before the connection exists: must be queued, not lost.
	if err := b.Send([][]byte{[]byte("early")}, nil); err != nil {
		t.Fatal(err)
	}
	c, far := pipe()
	go s.serve(c)
	want := "\x00\x05early"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(far, got); err != nil || string(got) != want {
		t.Fatalf("%q %v", got, err)
	}
	go func() {
		// Split in the middle of a header, an empty packet in between.
		for _, p := range []string{"\x00", "\x03on", "e\x00\x00\x00\x03two"} {
			_, _ = io.WriteString(far, p)
		}
	}()
	for _, want := range []string{"one", "two"} {
		if got, err := recv(t, receive); err != nil || got != want {
			t.Fatalf("%q %v", got, err)
		}
	}
	// The connection breaks and a new one takes over.
	far.Close()
	c2, far2 := pipe()
	go func() {
		for {
			s.mu.Lock()
			free := s.cur == nil
			s.mu.Unlock()
			if free {
				break
			}
			time.Sleep(time.Millisecond)
		}
		go s.serve(c2)
		_, _ = io.WriteString(far2, "\x00\x05again")
	}()
	if got, err := recv(t, receive); err != nil || got != "again" {
		t.Fatalf("%q %v", got, err)
	}
	b.Close()
	if _, err := recv(t, receive); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{[]byte("x")}, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestSilentServerIsDropped(t *testing.T) {
	t.Parallel()
	_, s, _ := session(t)
	c, far := pipe()
	go io.Copy(io.Discard, far) //nolint:errcheck
	go s.serve(c)
	c.write(make([]byte, keepaliveSize))
	if c.waiting.Load() != 0 {
		t.Fatal("waits for an answer to a keepalive")
	}
	c.write(make([]byte, 100))
	c.waiting.Add(-int64(answerTimeout)) // pretend it was long ago
	select {
	case <-c.done:
		if !strings.Contains(c.err.Error(), "stopped answering") {
			t.Fatal(c.err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("dead connection kept")
	}
}

func TestQueueIsBounded(t *testing.T) {
	b, s, _ := session(t)
	for range 10 * queueSize {
		_ = b.Send([][]byte{{1}}, nil)
	}
	if len(s.queue) != queueSize {
		t.Fatal(len(s.queue))
	}
}

// Closing at any moment of connecting must neither hang nor panic.
func TestCloseWhileConnecting(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			if _, err := l.Accept(); err != nil { // accepts, never answers
				return
			}
		}
	}()
	b := &proxyBind{url: &url.URL{Scheme: "https", Host: l.Addr().String()}, report: func(error) {}, pin: func(int) error { return nil }}
	b.addrs = append(b.addrs, mustAddr(l.Addr().String()))
	for i := range 200 {
		fns, _, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		_ = b.Send([][]byte{{1}}, nil)
		time.Sleep(time.Duration(i%10) * time.Millisecond / 5)
		b.Close()
		if _, err := recv(t, fns[0]); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	}
}

func TestPinFailureIsReported(t *testing.T) {
	t.Parallel()
	reported := make(chan error, 10)
	b := &proxyBind{url: &url.URL{Scheme: "https", Host: "127.0.0.1:1"}, report: func(err error) { reported <- err },
		pin: func(int) error { return errors.New("no uplink") }}
	b.addrs = append(b.addrs, mustAddr("127.0.0.1:1"))
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_ = b.Send([][]byte{{1}}, nil)
	if err := <-reported; err == nil || !strings.Contains(err.Error(), "no uplink") {
		t.Fatal(err)
	}
}
