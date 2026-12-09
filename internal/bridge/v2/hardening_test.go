package v2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

type blockingWhoIs struct {
	release chan struct{}
	peer    identityv2.TailnetPeerIdentity
	once    sync.Once
}

func (w *blockingWhoIs) Resolve(ctx context.Context, addr string) (identityv2.TailnetPeerIdentity, error) {
	select {
	case <-w.release:
		return w.peer, nil
	case <-ctx.Done():
		return identityv2.TailnetPeerIdentity{}, ctx.Err()
	}
}
func (w *blockingWhoIs) unblock() { w.once.Do(func() { close(w.release) }) }

type countingDial struct {
	n    atomic.Int32
	real net.Dialer
}

func (d *countingDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.n.Add(1)
	return d.real.DialContext(ctx, network, addr)
}

func testCfg(max, perPeer int, whoTimeoutMs int) *cfgv2.NodeConfig {
	c := cfgv2.Defaults()
	c.Bridge.MaxConnections = max
	c.Bridge.PerPeerLimit = perPeer
	c.Bridge.WhoIsTimeoutMs = whoTimeoutMs
	c.Bridge.IdleTimeoutMs = 0
	return c
}

type denyPath struct{}

func (denyPath) Admit() (int, error) { return 0, errors.New("no valid path") }

type allowPath struct{}

func (allowPath) Admit() (int, error) { return 1, nil }

// The transport path gate blocks admission after identity checks and before
// the loopback sshd dial.
func TestPathGateBlocksLocalDial(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gate  PathAdmitter
		wantN int32
	}{
		{"denied", denyPath{}, 0},
		{"allowed", allowPath{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &countingDial{}
			b, err := NewWithDialer(testCfg(4, 2, 5000), allowAuth{},
				staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "path", CapVersion: 152}},
				"127.0.0.1:1", d.dial)
			if err != nil {
				t.Fatal(err)
			}
			b.WithPathGate(tc.gate)
			defer b.Close()
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			defer ln.Close()
			go b.Serve(context.Background(), ln)
			c, _ := net.Dial("tcp", ln.Addr().String())
			_, _ = c.Write([]byte("x"))
			time.Sleep(300 * time.Millisecond)
			c.Close()
			if got := d.n.Load(); got != tc.wantN {
				t.Fatalf("local dials = %d, want %d", got, tc.wantN)
			}
		})
	}
}

// A.1: global pending+active cap enforced before goroutine creation.
func TestGlobalAdmissionCapIncludingPending(t *testing.T) {
	wl := &blockingWhoIs{release: make(chan struct{}), peer: identityv2.TailnetPeerIdentity{StableID: "p1", CapVersion: 152}}
	b, err := NewWithDialer(testCfg(3, 3, 5000), allowAuth{}, wl, "127.0.0.1:1", (&countingDial{}).dial)
	if err != nil {
		t.Fatal(err)
	}
	defer wl.unblock()
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go b.Serve(context.Background(), ln)

	var conns []net.Conn
	for i := 0; i < 10; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b.AdmissionCount() == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := b.AdmissionCount(); got != 3 {
		t.Fatalf("admission count=%d want 3", got)
	}
	if got := b.PendingCount(); got != 3 {
		t.Fatalf("pending=%d want 3", got)
	}
	wl.unblock()
	time.Sleep(200 * time.Millisecond)
	if got := b.AdmissionCount(); got > 3 {
		t.Fatalf("cap exceeded after whois: %d", got)
	}
}

// A.2: per-peer keyed by StableID, not RemoteAddr.
func TestPerPeerLimitByStableID(t *testing.T) {
	wl := &blockingWhoIs{release: make(chan struct{}), peer: identityv2.TailnetPeerIdentity{StableID: "same", CapVersion: 152}}
	d := &countingDial{}
	b, err := NewWithDialer(testCfg(10, 2, 5000), allowAuth{}, wl, "127.0.0.1:1", d.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go b.Serve(context.Background(), ln)
	var cs []net.Conn
	for i := 0; i < 5; i++ {
		c, _ := net.Dial("tcp", ln.Addr().String())
		cs = append(cs, c)
	}
	defer func() {
		for _, c := range cs {
			_ = c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	wl.unblock()
	time.Sleep(500 * time.Millisecond)
	b.mu.Lock()
	per := b.perPeer["same"]
	b.mu.Unlock()
	if per > 2 {
		t.Fatalf("perPeer=%d want <=2", per)
	}
}

// A.7: rejected peers never trigger a local dial.
func TestFailBeforeDialCounter(t *testing.T) {
	cases := []struct {
		name string
		who  WhoIsResolver
		auth Authorizer
	}{
		{"unknown", errWhoIs{errors.New("unknown peer")}, allowAuth{}},
		{"unauthorized", staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "1", CapVersion: 152}}, denyAuth{}},
		{"emptyStableID", staticWhoIs{identityv2.TailnetPeerIdentity{CapVersion: 152}}, allowAuth{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &countingDial{}
			b, err := NewWithDialer(testCfg(8, 4, 500), tc.auth, tc.who, "127.0.0.1:1", d.dial)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			defer ln.Close()
			go b.Serve(context.Background(), ln)
			c, _ := net.Dial("tcp", ln.Addr().String())
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Read(make([]byte, 1))
			c.Close()
			time.Sleep(100 * time.Millisecond)
			if got := d.n.Load(); got != 0 {
				t.Fatalf("dial count=%d want 0", got)
			}
		})
	}
}

type whoIsHookFunc func(ctx context.Context, addr string) (identityv2.TailnetPeerIdentity, error)

func (f whoIsHookFunc) Resolve(ctx context.Context, addr string) (identityv2.TailnetPeerIdentity, error) {
	return f(ctx, addr)
}

type errWhoIs struct{ err error }

func (e errWhoIs) Resolve(context.Context, string) (identityv2.TailnetPeerIdentity, error) {
	return identityv2.TailnetPeerIdentity{}, e.err
}

type staticWhoIs struct {
	p identityv2.TailnetPeerIdentity
}

func (s staticWhoIs) Resolve(context.Context, string) (identityv2.TailnetPeerIdentity, error) {
	return s.p, nil
}

type allowAuth struct{}

func (allowAuth) Authorize(context.Context, identityv2.TailnetPeerIdentity) (bool, error) {
	return true, nil
}

type denyAuth struct{}

func (denyAuth) Authorize(context.Context, identityv2.TailnetPeerIdentity) (bool, error) {
	return false, nil
}

// A.3: half-close propagation — client CloseWrite, server still writes reply.
func TestHalfClosePropagates(t *testing.T) {
	localLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer localLn.Close()
	go func() {
		c, err := localLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		_, _ = io.ReadAll(io.LimitReader(c, 1024)) // read until EOF
		_ = buf
		_, _ = c.Write([]byte("REPLY_AFTER_EOF\n"))
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	c := cfgv2.Defaults()
	b, err := NewWithDialer(c, allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "h1", CapVersion: 152}}, localLn.Addr().String(), (&countingDial{}).dial)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go b.Serve(context.Background(), ln)
	conn, _ := net.Dial("tcp", ln.Addr().String())
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("REQUEST\n"))
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	buf := make([]byte, len("REPLY_AFTER_EOF\n"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("reply after EOF: %v", err)
	}
	if string(buf) != "REPLY_AFTER_EOF\n" {
		t.Fatalf("got %q", buf)
	}
}

// A.1.5: Serve unblocks Accept on Close; idempotent.
func TestCloseUnblocksAccept(t *testing.T) {
	b, _ := New(testCfg(4, 2, 500), allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "1"}}, "127.0.0.1:1")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	go func() { done <- b.Serve(context.Background(), ln) }()
	time.Sleep(100 * time.Millisecond)
	b.Close()
	b.Close() // idempotent
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit after Close")
	}
}

// A.4: revoke between WhoIs and session registration must block the dial.
func TestRevokeBetweenWhoIsAndRegister(t *testing.T) {
	wl := &blockingWhoIs{release: make(chan struct{}), peer: identityv2.TailnetPeerIdentity{StableID: "race", CapVersion: 152}}
	d := &countingDial{}
	b, err := NewWithDialer(testCfg(8, 4, 5000), allowAuth{}, wl, "127.0.0.1:1", d.dial)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	b.whois = whoIsHookFunc(func(ctx context.Context, addr string) (identityv2.TailnetPeerIdentity, error) {
		entered <- struct{}{} // WhoIs resolved peer identity
		<-gate                // pause BEFORE returning to the bridge
		return identityv2.TailnetPeerIdentity{StableID: "race", CapVersion: 152}, nil
	})
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go b.Serve(context.Background(), ln)
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	// Wait until handler is paused after WhoIs (before bind/register).
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not reach AfterWhoIs")
	}
	// Revoke while paused; must be observed by the atomic admission check.
	b.RevokePeer("race")
	close(gate)
	wl.unblock()
	time.Sleep(300 * time.Millisecond)
	if got := d.n.Load(); got != 0 {
		t.Fatalf("local dial after revoke = %d want 0", got)
	}
	if b.ActiveCount() != 0 {
		t.Fatalf("active after revoke = %d want 0", b.ActiveCount())
	}
}

type seqWhoIs struct{ n atomic.Int32 }

func (s *seqWhoIs) Resolve(context.Context, string) (identityv2.TailnetPeerIdentity, error) {
	i := s.n.Add(1)
	return identityv2.TailnetPeerIdentity{StableID: fmt.Sprintf("p%d", i), CapVersion: 152}, nil
}

// TestRevokeLatencyBatch measures app-layer revoke latency over N active
// sessions: MarkRevoked must close the session and the client must observe it.
// Logged p50/p95/max are archived as A15 evidence (this does not measure the
// time for a remote sshd to tear down its PTY, which needs a real SSH server).
func TestRevokeLatencyBatch(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	const rounds = 30
	b, err := NewWithDialer(testCfg(rounds+2, 2, 2000), allowAuth{}, &seqWhoIs{}, echoLn.Addr().String(), (&countingDial{}).dial)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go b.Serve(context.Background(), ln)

	lat := make([]time.Duration, 0, rounds)
	for i := 1; i <= rounds; i++ {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		payload := []byte(fmt.Sprintf("ping-%d\n", i))
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		// Session is registered before the local dial/echo completes.
		deadline := time.Now().Add(2 * time.Second)
		for b.ActiveCount() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		peer := fmt.Sprintf("p%d", i)
		start := time.Now()
		closed := b.MarkRevoked(peer)
		if closed != 1 {
			t.Fatalf("round %d: closed=%d want 1", i, closed)
		}
		// Client must observe the closed bridge socket.
		_, _ = conn.Read(make([]byte, 1))
		lat = append(lat, time.Since(start))
		_ = conn.Close()
		if b.ActiveCount() != 0 {
			t.Fatalf("round %d: active=%d want 0", i, b.ActiveCount())
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) time.Duration { return lat[int(float64(len(lat)-1)*q)] }
	t.Logf("REVOKE_LATENCY n=%d p50=%s p95=%s max=%s", len(lat), p(0.50), p(0.95), lat[len(lat)-1])
}
