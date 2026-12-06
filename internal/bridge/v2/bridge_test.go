package v2

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

type fakeWhoIs struct {
	peer identityv2.TailnetPeerIdentity
	err  error
}

func (f fakeWhoIs) Resolve(context.Context, string) (identityv2.TailnetPeerIdentity, error) {
	return f.peer, f.err
}

type fakeAuth struct {
	allow atomic.Bool
	calls atomic.Int32
}

func (f *fakeAuth) Authorize(context.Context, identityv2.TailnetPeerIdentity) (bool, error) {
	f.calls.Add(1)
	return f.allow.Load(), nil
}

type dialCounter struct {
	n    atomic.Int32
	real net.Dialer
}

func (d *dialCounter) dial(ctx context.Context, addr string) (net.Conn, error) {
	d.n.Add(1)
	return d.real.DialContext(ctx, "tcp", addr)
}

func testBridge(t *testing.T, whois WhoIsResolver, auth Authorizer) *Bridge {
	t.Helper()
	c := cfgv2.Defaults()
	c.Bridge.MaxConnections = 4
	c.Bridge.PerPeerLimit = 2
	c.Bridge.WhoIsTimeoutMs = 500
	b, err := New(c, auth, whois, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// trackingLocalCount verifies the "no dial before authorization" invariant by
// replacing the local dial function through a real listener count proxy is
// not possible without injection; instead we assert that a rejected peer
// never creates a session and never reaches the local listener.
func TestUnknownPeerRejected(t *testing.T) {
	whois := fakeWhoIs{err: errors.New("not a tailnet peer")}
	auth := &fakeAuth{}
	b := testBridge(t, whois, auth)
	defer b.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go b.Serve(context.Background(), ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, _ = conn.Read(buf) // should close without data
	if auth.calls.Load() != 0 {
		t.Fatalf("authorizer called for unresolved peer")
	}
	if b.ActiveCount() != 0 {
		t.Fatal("session registered for unresolved peer")
	}
}

func TestUnauthorizedPeerRejected(t *testing.T) {
	whois := fakeWhoIs{peer: identityv2.TailnetPeerIdentity{StableID: "77"}}
	auth := &fakeAuth{} // deny
	b := testBridge(t, whois, auth)
	defer b.Close()

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go b.Serve(context.Background(), ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Read(make([]byte, 1))
	if auth.calls.Load() != 1 {
		t.Fatalf("authorizer calls=%d want 1", auth.calls.Load())
	}
	if b.ActiveCount() != 0 {
		t.Fatal("session registered for unauthorized peer")
	}
}

func TestAllowedPeerBridgesBytes(t *testing.T) {
	// local SSHD stand-in
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	go func() {
		c, err := localLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c) // echo
	}()

	c := cfgv2.Defaults()
	c.Bridge.MaxConnections = 4
	c.Bridge.PerPeerLimit = 2
	b, err := New(c, &fakeAuthAllow{}, fakeWhoIs{peer: identityv2.TailnetPeerIdentity{StableID: "88"}}, localLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go b.Serve(context.Background(), ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	payload := []byte("OUTBOUNDALL-BRIDGE-OK\n")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("got %q", buf)
	}
}

type fakeAuthAllow struct{}

func (fakeAuthAllow) Authorize(context.Context, identityv2.TailnetPeerIdentity) (bool, error) {
	return true, nil
}

func TestRevokeClosesSession(t *testing.T) {
	localLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer localLn.Close()
	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	c := cfgv2.Defaults()
	b, err := New(c, fakeAuthAllow{}, fakeWhoIs{peer: identityv2.TailnetPeerIdentity{StableID: "99"}}, localLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go b.Serve(context.Background(), ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("hello\n"))
	time.Sleep(100 * time.Millisecond)
	if b.ActiveCount() != 1 {
		t.Fatalf("active=%d want 1", b.ActiveCount())
	}
	n := b.RevokePeer("99")
	if n != 1 {
		t.Fatalf("revoke count=%d", n)
	}
	if b.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after revoke=%d want 0 (completion semantics)", b.ActiveCount())
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Drain buffered echo first; revoke must close the socket (EOF/reset), not
	// merely let our read deadline fire.
	for {
		_, err = conn.Read(make([]byte, 64))
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("revoke did not close the connection (read deadline fired)")
			}
			break
		}
	}
	if err == nil {
		t.Fatal("connection survived revoke")
	}
}

func TestValidateLocalAddr(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:22", "127.0.0.1:19022"} {
		if err := validateLocalAddr(addr); err != nil {
			t.Errorf("rejected valid %q: %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:22", "localhost:22", ":22", "127.0.0.1:x", "192.168.1.2:22"} {
		if err := validateLocalAddr(addr); err == nil {
			t.Errorf("accepted invalid %q", addr)
		}
	}
}
