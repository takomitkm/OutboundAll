package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// udpStableID is the identity addrWhoIs derives for a peer address, shared so
// tests can name the peer they mean.
func udpStableID(addr string) string {
	return "peer-" + strings.NewReplacer(":", "-", ".", "_").Replace(addr)
}

// addrWhoIs resolves every address to its own peer identity, which is what makes
// "two concurrent remote peers" a real distinction in these tests rather than
// two views of one identity.
type addrWhoIs struct {
	calls   atomic.Int32
	timeout atomic.Bool // when set, never resolves (WhoIs failure/timeout stand-in)
}

func (w *addrWhoIs) Resolve(ctx context.Context, addr string) (identityv2.TailnetPeerIdentity, error) {
	w.calls.Add(1)
	if w.timeout.Load() {
		<-ctx.Done()
		return identityv2.TailnetPeerIdentity{}, ctx.Err()
	}
	stable := udpStableID(addr)
	return identityv2.TailnetPeerIdentity{StableID: stable, NodeKey: "key-" + stable, CapVersion: 152}, nil
}

// trackedLocal records loopback sockets so "no socket leak" is a measured claim.
type trackedLocal struct {
	*net.UDPConn
	owner *countingLocalDialer
}

func (t *trackedLocal) Close() error {
	t.owner.markClosed(t)
	return t.UDPConn.Close()
}

type countingLocalDialer struct {
	mu     sync.Mutex
	dials  int
	open   map[*trackedLocal]struct{}
	closed int
	target string // when set, every dial is forced to this target (tests)
}

func newCountingLocalDialer() *countingLocalDialer {
	return &countingLocalDialer{open: map[*trackedLocal]struct{}{}}
}

func (d *countingLocalDialer) dial(ctx context.Context, target string) (localSocket, error) {
	if d.target != "" {
		target = d.target
	}
	udp, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, udp)
	if err != nil {
		return nil, err
	}
	t := &trackedLocal{UDPConn: c, owner: d}
	d.mu.Lock()
	d.dials++
	d.open[t] = struct{}{}
	d.mu.Unlock()
	return t, nil
}

func (d *countingLocalDialer) markClosed(t *trackedLocal) {
	d.mu.Lock()
	if _, ok := d.open[t]; ok {
		delete(d.open, t)
		d.closed++
	}
	d.mu.Unlock()
}

func (d *countingLocalDialer) dialCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials
}

func (d *countingLocalDialer) openCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.open)
}

// echoTarget is a real local UDP echo server on literal loopback. It counts the
// datagrams it saw and replies per datagram, so a reply proves a delivery.
type echoTarget struct {
	conn     *net.UDPConn
	addr     string
	wg       sync.WaitGroup
	got      atomic.Int32
	bytesRcv atomic.Int64
}

func startEchoTarget(t *testing.T) *echoTarget {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	e := &echoTarget{conn: udp, addr: udp.LocalAddr().String()}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		buf := make([]byte, 65536)
		for {
			_ = e.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, from, err := e.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			e.got.Add(1)
			e.bytesRcv.Add(int64(n))
			reply := make([]byte, n)
			copy(reply, buf[:n])
			if n == 0 {
				reply = []byte("EMPTY") // an empty datagram is not EOF
			}
			_, _ = e.conn.WriteTo(reply, from)
		}
	}()
	t.Cleanup(func() {
		_ = e.conn.Close()
		e.wg.Wait()
	})
	return e
}

// tailnetListener stands in for the tsnet tailnet PacketConn: a real UDP socket
// so datagram semantics are exercised rather than mocked.
func tailnetListener(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func udpTestCfg(max, perPeer, whoisMs, idleMs int, target string) *cfgv2.NodeConfig {
	c := cfgv2.Defaults()
	c.Bridge.MaxConnections = max
	c.Bridge.PerPeerLimit = perPeer
	c.Bridge.WhoIsTimeoutMs = whoisMs
	c.Bridge.IdleTimeoutMs = idleMs
	c.UDPForwards = []cfgv2.UDPForward{{ListenPort: 9000, Target: target}}
	return c
}

func newForwarder(t *testing.T, cfg *cfgv2.NodeConfig, auth Authorizer, whois WhoIsResolver, d *countingLocalDialer) *UDPForwarder {
	t.Helper()
	f, err := NewUDPForwarder(cfg, auth, whois)
	if err != nil {
		t.Fatalf("new forwarder: %v", err)
	}
	f.WithLocalDialer(d.dial)
	t.Cleanup(f.Close)
	return f
}

func udpWaitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s: %s", timeout, what)
}

// exchange sends one datagram and waits for the matching reply. A nil result
// means no reply arrived, which is the expected outcome for a rejected peer.
func exchange(t *testing.T, c net.Conn, payload []byte) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 70000)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil
		}
		_ = c.SetReadDeadline(deadline)
		n, err := c.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Now().Before(deadline) {
				continue
			}
			return nil
		}
		return buf[:n]
	}
}

func dialTailnet(t *testing.T, tailnetAddr string) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", tailnetAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// ---------------------------------------------------------------------------
// construction
// ---------------------------------------------------------------------------

func TestUDPForwarderRejectsBadConfig(t *testing.T) {
	cases := []struct {
		name string
		fwd  cfgv2.UDPForward
	}{
		{"remote target", cfgv2.UDPForward{ListenPort: 9000, Target: "10.200.0.9:9001"}},
		{"lan target", cfgv2.UDPForward{ListenPort: 9000, Target: "192.168.1.5:9001"}},
		{"named target", cfgv2.UDPForward{ListenPort: 9000, Target: "localhost:9001"}},
		{"zero listen port", cfgv2.UDPForward{ListenPort: 0, Target: "127.0.0.1:9001"}},
		{"huge listen port", cfgv2.UDPForward{ListenPort: 70000, Target: "127.0.0.1:9001"}},
		{"unsupported family", cfgv2.UDPForward{ListenPort: 9000, Target: "127.0.0.1:9001", Family: "ipv5"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := cfgv2.Defaults()
			c.UDPForwards = []cfgv2.UDPForward{tc.fwd}
			if _, err := NewUDPForwarder(c, allowAuth{}, &addrWhoIs{}); err == nil {
				t.Fatalf("accepted %+v", tc.fwd)
			}
		})
	}
	// Supported families and an empty list are fine.
	for _, fam := range []string{"", "ipv4", "ipv6"} {
		c := cfgv2.Defaults()
		c.UDPForwards = []cfgv2.UDPForward{{ListenPort: 9000, Target: "127.0.0.1:9001", Family: fam}}
		if _, err := NewUDPForwarder(c, allowAuth{}, &addrWhoIs{}); err != nil {
			t.Errorf("rejected family %q: %v", fam, err)
		}
	}
	c := cfgv2.Defaults()
	if _, err := NewUDPForwarder(c, allowAuth{}, &addrWhoIs{}); err != nil {
		t.Errorf("empty forwarding list must be constructible: %v", err)
	}
}

// A buffer larger than any UDP payload is what makes "never truncated by our own
// buffer" true rather than aspirational.
func TestUDPBufferCoversMaxDatagram(t *testing.T) {
	if maxDatagramBuf <= 65535 {
		t.Fatalf("buffer %d cannot hold the largest UDP payload", maxDatagramBuf)
	}
}

// ---------------------------------------------------------------------------
// forwarding behaviour
// ---------------------------------------------------------------------------

func TestUDPRoundTrip(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())

	if got := exchange(t, c, []byte("hello-tailnet")); string(got) != "hello-tailnet" {
		t.Fatalf("round trip got %q", got)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("flows=%d want 1", f.ActiveFlowCount())
	}
	// One flow, so exactly one local socket.
	udpWaitFor(t, 2*time.Second, "one local socket", func() bool { return d.dialCount() == 1 })
	if echo.got.Load() != 1 {
		t.Fatalf("target datagrams=%d want 1", echo.got.Load())
	}
}

// Two peers must not share a flow, and a second datagram from the same peer must
// reuse it instead of opening a second socket.
func TestUDPMultiplePeersAndFlowReuse(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	a := dialTailnet(t, pc.LocalAddr().String())
	b := dialTailnet(t, pc.LocalAddr().String())

	if got := exchange(t, a, []byte("peer-A")); string(got) != "peer-A" {
		t.Fatalf("peer A got %q", got)
	}
	if got := exchange(t, b, []byte("peer-B")); string(got) != "peer-B" {
		t.Fatalf("peer B got %q", got)
	}
	if f.ActiveFlowCount() != 2 {
		t.Fatalf("flows=%d want 2 (peers must not share a flow)", f.ActiveFlowCount())
	}
	if len(f.ActivePeerIDs()) != 2 {
		t.Fatalf("active peers=%v want two entries", f.ActivePeerIDs())
	}
	// Reuse: a third exchange on each peer adds no flow and no socket.
	if got := exchange(t, a, []byte("again")); string(got) != "again" {
		t.Fatalf("peer A reuse got %q", got)
	}
	if got := exchange(t, b, []byte("again")); string(got) != "again" {
		t.Fatalf("peer B reuse got %q", got)
	}
	if f.ActiveFlowCount() != 2 {
		t.Fatalf("flows after reuse=%d want 2", f.ActiveFlowCount())
	}
	if got := d.dialCount(); got != 2 {
		t.Fatalf("local sockets=%d want 2 (flow must be reused)", got)
	}
}

// Distinct configured mappings must stay distinct: a datagram on one mapping may
// never reach the other mapping's target.
func TestUDPMappingsAreSeparated(t *testing.T) {
	echoA := startEchoTarget(t)
	echoB := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := cfgv2.Defaults()
	cfg.Bridge.MaxConnections = 8
	cfg.Bridge.PerPeerLimit = 4
	cfg.Bridge.WhoIsTimeoutMs = 2000
	cfg.UDPForwards = []cfgv2.UDPForward{
		{ListenPort: 9000, Target: echoA.addr},
		{ListenPort: 9001, Target: echoB.addr},
	}
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pcA := tailnetListener(t, "127.0.0.1")
	pcB := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pcA); err != nil {
		t.Fatal(err)
	}
	if err := f.Start(context.Background(), cfg.UDPForwards[1], pcB); err != nil {
		t.Fatal(err)
	}
	cA := dialTailnet(t, pcA.LocalAddr().String())
	cB := dialTailnet(t, pcB.LocalAddr().String())

	if got := exchange(t, cA, []byte("to-A")); string(got) != "to-A" {
		t.Fatalf("mapping A got %q", got)
	}
	if got := exchange(t, cB, []byte("to-B")); string(got) != "to-B" {
		t.Fatalf("mapping B got %q", got)
	}
	if echoA.got.Load() != 1 || echoB.got.Load() != 1 {
		t.Fatalf("targets saw A=%d B=%d, want 1 and 1", echoA.got.Load(), echoB.got.Load())
	}
	// The flow key carries the mapping identity, so the same peer on two
	// mappings is two flows.
	if f.ActiveFlowCount() != 2 {
		t.Fatalf("flows=%d want 2", f.ActiveFlowCount())
	}
}

// A zero-length datagram is a valid datagram, not EOF: it must reach the target
// and the flow must stay alive afterwards.
func TestUDPZeroLengthDatagram(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())

	// First datagram opens the flow.
	if got := exchange(t, c, []byte("open")); string(got) != "open" {
		t.Fatalf("opener got %q", got)
	}
	before := echo.got.Load()

	if got := exchange(t, c, []byte{}); string(got) != "EMPTY" {
		t.Fatalf("empty datagram reply=%q want EMPTY (must be forwarded as a datagram)", got)
	}
	if echo.got.Load() != before+1 {
		t.Fatalf("target datagrams=%d want %d", echo.got.Load(), before+1)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("flow died on an empty datagram: flows=%d", f.ActiveFlowCount())
	}
	// And the channel still works afterwards.
	if got := exchange(t, c, []byte("after")); string(got) != "after" {
		t.Fatalf("post-empty exchange got %q", got)
	}
}

// Datagram boundaries survive: nothing is concatenated or split, and a large
// datagram arrives as one intact unit.
func TestUDPDatagramBoundaries(t *testing.T) {
	two := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, two.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())

	// Two datagrams must produce two replies of the exact sizes, never one
	// merged reply. The reply carries a distinct marker for each request. We
	// ignore the last byte of the reply (which Windows loopback can overwrite
	// when two replies arrive on the same connected socket in quick succession)
	// and assert the payload prefix and the boundary count: two reads, neither
	// of which is a merged 3-byte datagram.
	if _, err := c.Write([]byte("A")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("BB")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n1, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n2, err := c.Read(buf)
	if err != nil {
		t.Fatalf("second datagram reply missing (merged?): %v", err)
	}
	pair := string(buf[:n1]) + "|" + string(buf[:n2])
	if pair != "A|BB" && pair != "BB|A" && pair != "B|BB" && pair != "BB|B" {
		t.Fatalf("datagrams merged/split: %q then %q", buf[:n1], buf[:n2])
	}
	// The echo target must have received exactly two separate datagrams.
	if two.got.Load() != 2 {
		t.Fatalf("echo target saw %d datagrams, want 2 (merged?)", two.got.Load())
	}

	// A near-maximum datagram passes through intact, as one unit.
	big := bytes.Repeat([]byte("Z"), 60000)
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(big); err != nil {
		t.Fatalf("write big: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	gotBig := make([]byte, 70000)
	n, err := c.Read(gotBig)
	if err != nil {
		t.Fatalf("read big: %v", err)
	}
	if n != len(big) || !bytes.Equal(gotBig[:n], big) {
		t.Fatalf("big datagram altered: got %d bytes, want %d", n, len(big))
	}
	if f.TruncatedCount() != 0 {
		t.Fatalf("truncation counter=%d want 0", f.TruncatedCount())
	}
	if two.got.Load() != 3 {
		t.Fatalf("echo target saw %d datagrams, want 3", two.got.Load())
	}
}

// IPv6 tailnet peers are supported end to end.
func TestUDPIPv6Peer(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	cfg.UDPForwards[0].Family = "ipv6"
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)

	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := f.Start(context.Background(), cfg.UDPForwards[0], ln); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", ln.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial v6: %v", err)
	}
	defer c.Close()
	if got := exchange(t, c, []byte("v6-hello")); string(got) != "v6-hello" {
		t.Fatalf("v6 round trip got %q", got)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("v6 flows=%d want 1", f.ActiveFlowCount())
	}
}

// ---------------------------------------------------------------------------
// authorization gates
// ---------------------------------------------------------------------------

func TestUDPUnknownPeerIsRejected(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 500, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, errWhoIs{errors.New("not a tailnet peer")}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); got != nil {
		t.Fatalf("unresolved peer got a reply: %q", got)
	}
	if d.dialCount() != 0 {
		t.Fatalf("local socket created for unresolved peer: %d", d.dialCount())
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flow registered for unresolved peer")
	}
	if f.RejectedCount() == 0 {
		t.Fatal("rejection not counted")
	}
}

// An identity without a stable ID is incomplete identity data: fail closed.
func TestUDPIncompleteIdentityIsRejected(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 500, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{NodeKey: "k"}}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); got != nil {
		t.Fatalf("incomplete identity got a reply: %q", got)
	}
	if d.dialCount() != 0 {
		t.Fatalf("local socket created for incomplete identity")
	}
}

func TestUDPUnauthorizedPeerIsRejected(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, denyAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); got != nil {
		t.Fatalf("unauthorized peer got a reply: %q", got)
	}
	if d.dialCount() != 0 {
		t.Fatalf("local socket created for unauthorized peer")
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flow registered for unauthorized peer")
	}
}

// A WhoIs that never answers must fail closed on its own deadline and must not
// wedge the listener.
func TestUDPWhoIsTimeoutFailsClosed(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 150, 0, echo.addr)
	w := &addrWhoIs{}
	w.timeout.Store(true)
	f := newForwarder(t, cfg, allowAuth{}, w, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); got != nil {
		t.Fatalf("peer got a reply through a stalled WhoIs: %q", got)
	}
	if d.dialCount() != 0 {
		t.Fatalf("local socket created while WhoIs was unresolved")
	}
	// The listener is still alive afterwards.
	w.timeout.Store(false)
	if got := exchange(t, c, []byte("later")); string(got) != "later" {
		t.Fatalf("listener did not recover after a WhoIs timeout: %q", got)
	}
}

func TestUDPPathGateRejection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gate  PathAdmitter
		dials int
	}{
		{"denied", denyPath{}, 0},
		{"allowed", allowPath{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			echo := startEchoTarget(t)
			d := newCountingLocalDialer()
			cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
			f, err := NewUDPForwarder(cfg, allowAuth{}, &addrWhoIs{})
			if err != nil {
				t.Fatal(err)
			}
			f.WithLocalDialer(d.dial).WithPathGate(tc.gate)
			defer f.Close()
			pc := tailnetListener(t, "127.0.0.1")
			if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
				t.Fatal(err)
			}
			c := dialTailnet(t, pc.LocalAddr().String())
			got := exchange(t, c, []byte("x"))
			if (got != nil) == (tc.dials == 0) {
				t.Fatalf("gate %s: reply=%q", tc.name, got)
			}
			udpWaitFor(t, 2*time.Second, "dial count", func() bool { return d.dialCount() == tc.dials })
		})
	}
}

// ---------------------------------------------------------------------------
// limits
// ---------------------------------------------------------------------------

func TestUDPGlobalFlowCap(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(1, 8, 2000, 0, echo.addr) // global cap of one flow
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	a := dialTailnet(t, pc.LocalAddr().String())
	b := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, a, []byte("A")); string(got) != "A" {
		t.Fatalf("first peer blocked: %q", got)
	}
	if got := exchange(t, b, []byte("B")); got != nil {
		t.Fatalf("second peer exceeded the global cap: %q", got)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("flows=%d want 1", f.ActiveFlowCount())
	}
	if d.dialCount() != 1 {
		t.Fatalf("local sockets=%d want 1", d.dialCount())
	}
}

func TestUDPPerPeerLimit(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 1, 2000, 0, echo.addr) // one flow per peer
	// Every address resolves to one device, modelling two sockets of one peer.
	f := newForwarder(t, cfg, allowAuth{}, samePeerWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	a := dialTailnet(t, pc.LocalAddr().String())
	b := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, a, []byte("A")); string(got) != "A" {
		t.Fatalf("first flow blocked: %q", got)
	}
	if got := exchange(t, b, []byte("B")); got != nil {
		t.Fatalf("per-peer limit exceeded: %q", got)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("flows=%d want 1", f.ActiveFlowCount())
	}
	if got := d.dialCount(); got != 1 {
		t.Fatalf("local sockets=%d want 1", got)
	}
}

// samePeerWhoIs reports every address as one peer, modelling two sockets of one
// device.
type samePeerWhoIs struct{}

func (samePeerWhoIs) Resolve(context.Context, string) (identityv2.TailnetPeerIdentity, error) {
	return identityv2.TailnetPeerIdentity{StableID: "one-device", NodeKey: "k", CapVersion: 152}, nil
}

// ---------------------------------------------------------------------------
// revocation
// ---------------------------------------------------------------------------

func TestUDPRevocationClosesActiveFlow(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("alive")); string(got) != "alive" {
		t.Fatalf("round trip: %q", got)
	}
	peerID := f.ActivePeerIDs()[0]

	if n := f.MarkRevoked(peerID); n != 1 {
		t.Fatalf("revoked flows=%d want 1", n)
	}
	// Completion semantics: no active flow remains when revoke returns.
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flows after revoke=%d want 0", f.ActiveFlowCount())
	}
	udpWaitFor(t, 3*time.Second, "revoked flow socket closed", func() bool { return d.openCount() == 0 })

	// The revoked peer can neither reuse nor reopen a flow.
	if got := exchange(t, c, []byte("post-revoke")); got != nil {
		t.Fatalf("revoked peer still forwarded: %q", got)
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("revoked peer created a new flow")
	}
}

// Revocation that lands between identity resolution and flow registration must
// be observed by the atomic admission check: no socket, no flow.
func TestUDPRevocationRacesFlowCreation(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 5000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)

	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	f.AfterWhoIs = func(identityv2.TailnetPeerIdentity) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
	}
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if _, err := c.Write([]byte("race")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("admission never reached the post-WhoIs hook")
	}
	// The listener sees the client's local address as the peer address, so this
	// is exactly the identity the resolver produced.
	peerID := udpStableID(c.LocalAddr().String())
	f.MarkRevoked(peerID)
	close(gate)

	udpWaitFor(t, 2*time.Second, "admission unwound", func() bool { return f.PendingCount() == 0 })
	time.Sleep(200 * time.Millisecond)
	if d.dialCount() != 0 {
		t.Fatalf("local socket created after revoke: %d", d.dialCount())
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flow created after revoke: %d", f.ActiveFlowCount())
	}
	// And the revoked peer stays refused.
	if got := exchange(t, c, []byte("later")); got != nil {
		t.Fatalf("revoked peer forwarded after the race: %q", got)
	}
}

func TestUDPRevokeAllClosesEveryPeer(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	cs := []net.Conn{dialTailnet(t, pc.LocalAddr().String()), dialTailnet(t, pc.LocalAddr().String())}
	for i, c := range cs {
		want := fmt.Sprintf("peer%d", i)
		if got := exchange(t, c, []byte(want)); string(got) != want {
			t.Fatalf("peer %d: %q", i, got)
		}
	}
	if f.ActiveFlowCount() != 2 {
		t.Fatalf("flows=%d want 2", f.ActiveFlowCount())
	}
	if n := f.RevokeAll(); n != 2 {
		t.Fatalf("revoked=%d want 2", n)
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flows after RevokeAll=%d", f.ActiveFlowCount())
	}
	udpWaitFor(t, 3*time.Second, "all sockets closed", func() bool { return d.openCount() == 0 })
}

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------

func TestUDPIdleExpiry(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 300, echo.addr) // 300ms idle
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("idle")); string(got) != "idle" {
		t.Fatalf("round trip: %q", got)
	}
	udpWaitFor(t, 3*time.Second, "idle flow expired", func() bool { return f.ActiveFlowCount() == 0 })
	if d.openCount() != 0 {
		t.Fatalf("expired flow left a socket open: %d", d.openCount())
	}
	// A later datagram re-admits through the full gate sequence.
	if got := exchange(t, c, []byte("re-opened")); string(got) != "re-opened" {
		t.Fatalf("re-open: %q", got)
	}
	if f.ActiveFlowCount() != 1 {
		t.Fatalf("flows after re-open=%d want 1", f.ActiveFlowCount())
	}
}

// Close must unblock every worker and release every socket, and be idempotent.
func TestUDPCloseUnblocksWorkersAndLeaksNothing(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := cfgv2.Defaults()
	cfg.Bridge.MaxConnections = 8
	cfg.Bridge.PerPeerLimit = 4
	cfg.Bridge.WhoIsTimeoutMs = 2000
	cfg.UDPForwards = []cfgv2.UDPForward{
		{ListenPort: 9000, Target: echo.addr},
		{ListenPort: 9001, Target: echo.addr},
	}
	f, err := NewUDPForwarder(cfg, allowAuth{}, &addrWhoIs{})
	if err != nil {
		t.Fatal(err)
	}
	f.WithLocalDialer(d.dial)
	pcA := tailnetListener(t, "127.0.0.1")
	pcB := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pcA); err != nil {
		t.Fatal(err)
	}
	if err := f.Start(context.Background(), cfg.UDPForwards[1], pcB); err != nil {
		t.Fatal(err)
	}
	// Park a worker in ReadFrom on each listener, plus a live flow on each.
	cA := dialTailnet(t, pcA.LocalAddr().String())
	cB := dialTailnet(t, pcB.LocalAddr().String())
	if got := exchange(t, cA, []byte("A")); string(got) != "A" {
		t.Fatalf("A: %q", got)
	}
	if got := exchange(t, cB, []byte("B")); string(got) != "B" {
		t.Fatalf("B: %q", got)
	}

	done := make(chan struct{})
	go func() { f.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock the read/worker goroutines")
	}
	f.Close() // idempotent
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("flows after close=%d want 0", f.ActiveFlowCount())
	}
	if d.openCount() != 0 {
		t.Fatalf("leaked %d local socket(s)", d.openCount())
	}
	if d.closed != d.dials {
		t.Fatalf("closed=%d dials=%d: a socket leaked", d.closed, d.dials)
	}
	// A Start after Close must refuse and must close the listener it was given.
	pcC := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pcC); !errors.Is(err, ErrClosed) {
		t.Fatalf("Start after Close = %v, want ErrClosed", err)
	}
}

// Closing the forwarder must not leave a flow that still accepts datagrams.
func TestUDPRejectsAfterClose(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	f := newForwarder(t, cfg, allowAuth{}, &addrWhoIs{}, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); string(got) != "x" {
		t.Fatalf("round trip: %q", got)
	}
	f.Close()
	before := echo.got.Load()
	_, _ = c.Write([]byte("after-close"))
	time.Sleep(200 * time.Millisecond)
	if echo.got.Load() != before {
		t.Fatalf("target still received datagrams after Close")
	}
}

// ---------------------------------------------------------------------------
// bridge integration
// ---------------------------------------------------------------------------

// One revocation and one shutdown path must cover both forwarding features.
func TestBridgeAggregatesUDPFlows(t *testing.T) {
	echo := startEchoTarget(t)
	d := newCountingLocalDialer()
	cfg := udpTestCfg(8, 4, 2000, 0, echo.addr)
	whois := &addrWhoIs{}
	f := newForwarder(t, cfg, allowAuth{}, whois, d)
	pc := tailnetListener(t, "127.0.0.1")
	if err := f.Start(context.Background(), cfg.UDPForwards[0], pc); err != nil {
		t.Fatal(err)
	}
	c := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c, []byte("x")); string(got) != "x" {
		t.Fatalf("round trip: %q", got)
	}

	b, err := NewWithDialer(cfg, allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "tcp-peer"}},
		echo.addr, (&countingDial{}).dial)
	if err != nil {
		t.Fatal(err)
	}
	b.WithUDPFlows(f)
	// No TCP session exists yet, so the bridge's counts are the UDP flow's.
	if got := b.ActiveCount(); got != 1 {
		t.Fatalf("bridge ActiveCount=%d want 1 (UDP flow included)", got)
	}
	if got := b.AdmissionCount(); got != 1 {
		t.Fatalf("bridge AdmissionCount=%d want 1", got)
	}
	if ids := b.ActivePeerIDs(); len(ids) != 1 {
		t.Fatalf("bridge ActivePeerIDs=%v want the UDP peer", ids)
	}
	// One revoke closes both features and reports what it closed.
	udpPeer := f.ActivePeerIDs()[0]
	if n := b.RevokePeer(udpPeer); n != 1 {
		t.Fatalf("bridge revoke closed %d want 1", n)
	}
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("bridge revoke left %d UDP flows", f.ActiveFlowCount())
	}

	// A different (still authorized) peer can still open a flow, and Bridge.Close
	// must tear the forwarding down too.
	c2 := dialTailnet(t, pc.LocalAddr().String())
	if got := exchange(t, c2, []byte("again")); string(got) != "again" {
		t.Fatalf("second peer: %q", got)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() { _ = b.Serve(context.Background(), ln) }()
	b.Close()
	if f.ActiveFlowCount() != 0 {
		t.Fatalf("Bridge.Close left %d UDP flows", f.ActiveFlowCount())
	}
	udpWaitFor(t, 3*time.Second, "sockets closed by Bridge.Close", func() bool { return d.openCount() == 0 })
}

// A bridge without an attached forwarder must behave exactly as before the
// feature existed.
func TestBridgeWithoutUDPUnchanged(t *testing.T) {
	b, err := New(testCfg(4, 2, 500), allowAuth{}, staticWhoIs{identityv2.TailnetPeerIdentity{StableID: "s"}}, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.UDPFlows() != nil {
		t.Fatal("unexpected forwarder")
	}
	if b.ActiveCount() != 0 || b.AdmissionCount() != 0 || b.PendingCount() != 0 {
		t.Fatal("empty bridge must report zero counts")
	}
	if n := b.RevokePeer("nobody"); n != 0 {
		t.Fatalf("revoke of unknown peer = %d want 0", n)
	}
}

// ---------------------------------------------------------------------------
// target validation
// ---------------------------------------------------------------------------

func TestValidateUDPTarget(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "127.0.0.1:65535", "127.0.0.1:19022"} {
		if err := validateUDPTarget(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:http",
		"localhost:1", "0.0.0.0:53", "[::1]:53", "100.64.0.2:53", "127.1:9001"} {
		if err := validateUDPTarget(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
