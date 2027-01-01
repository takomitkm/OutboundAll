package v2

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
)

// fakePacketConn is a stand-in tailnet listener used to prove shutdown
// coordination without a live tsnet node.
type fakePacketConn struct{ closed int }

func (c *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (c *fakePacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (c *fakePacketConn) Close() error                           { c.closed++; return nil }
func (c *fakePacketConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (c *fakePacketConn) SetDeadline(time.Time) error            { return nil }
func (c *fakePacketConn) SetReadDeadline(time.Time) error        { return nil }
func (c *fakePacketConn) SetWriteDeadline(time.Time) error       { return nil }

func newTestProvider(t *testing.T) *Provider {
	t.Helper()
	c := cfgv2.Defaults()
	c.Tailnet.StateDir = filepath.Join(t.TempDir(), "state")
	p, err := New(c)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return p
}

// The supported packet networks are exactly the ones tsnet's ListenPacket
// accepts; everything else is rejected before any socket work.
func TestListenPacketNetworkWhitelist(t *testing.T) {
	p := newTestProvider(t)
	defer p.Close()
	for _, net := range []string{"udp", "udp4"} {
		// Address is valid, so the only remaining failure is the lifecycle one.
		_, err := p.ListenPacket(net, "100.64.0.5:9000")
		if !errors.Is(err, ErrNotStarted) {
			t.Errorf("ListenPacket(%q) = %v, want ErrNotStarted", net, err)
		}
	}
	_, err := p.ListenPacket("udp6", "[fd7a:115c:a1e0::5]:9000")
	if !errors.Is(err, ErrNotStarted) {
		t.Errorf("ListenPacket(udp6) = %v, want ErrNotStarted", err)
	}
	for _, bad := range []string{"tcp", "tcp4", "ip", "udplite", "", "UDP"} {
		if _, err := p.ListenPacket(bad, "100.64.0.5:9000"); !errors.Is(err, ErrPacketNetwork) {
			t.Errorf("ListenPacket network %q accepted: %v", bad, err)
		}
	}
	// The TCP-only Listen path must keep rejecting packet networks.
	if _, err := p.Listen("udp", "100.64.0.5:9000"); err == nil {
		t.Error("Listen accepted udp")
	}
}

// Wildcard, unspecified, non-IP and family-mismatched bind addresses are
// rejected: a UDP forward must bind an explicit tailnet address, never a host
// interface or a wildcard.
func TestListenPacketAddressRules(t *testing.T) {
	p := newTestProvider(t)
	defer p.Close()
	bad := []struct{ network, addr string }{
		{"udp", ":9000"},                // wildcard: would not be a tailnet bind
		{"udp", "0.0.0.0:9000"},         // unspecified
		{"udp", "[::]:9000"},            // unspecified v6
		{"udp", "224.0.0.1:9000"},       // multicast
		{"udp", "example.invalid:9000"}, // not an IP literal
		{"udp", "100.64.0.5"},           // missing port
		{"udp4", "[fd7a:115c:a1e0::5]:9000"},
		{"udp6", "100.64.0.5:9000"},
	}
	for _, tc := range bad {
		if _, err := p.ListenPacket(tc.network, tc.addr); !errors.Is(err, ErrPacketAddr) {
			t.Errorf("ListenPacket(%q, %q) = %v, want ErrPacketAddr", tc.network, tc.addr, err)
		}
	}
	good := []struct{ network, addr string }{
		{"udp", "100.64.0.5:9000"},
		{"udp4", "100.64.0.5:9000"},
		{"udp6", "[fd7a:115c:a1e0::5]:9000"},
		{"udp", "[fd7a:115c:a1e0::5]:9000"},
	}
	for _, tc := range good {
		// Reaching ErrNotStarted proves the address rules passed.
		if _, err := p.ListenPacket(tc.network, tc.addr); !errors.Is(err, ErrNotStarted) {
			t.Errorf("ListenPacket(%q, %q) = %v, want ErrNotStarted", tc.network, tc.addr, err)
		}
	}
}

// Close must shut down tracked UDP listeners with the node, and ClosePacket must
// release one early without leaking the tracking entry.
func TestCloseClosesTrackedPacketConns(t *testing.T) {
	p := newTestProvider(t)
	a, b := &fakePacketConn{}, &fakePacketConn{}
	p.mu.Lock()
	p.packetConns = map[net.PacketConn]struct{}{a: {}, b: {}}
	p.mu.Unlock()
	if got := p.packetListenerCount(); got != 2 {
		t.Fatalf("tracked=%d want 2", got)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if a.closed != 1 || b.closed != 1 {
		t.Fatalf("listeners not closed on Close: a=%d b=%d", a.closed, b.closed)
	}
	if got := p.packetListenerCount(); got != 0 {
		t.Fatalf("tracked after close=%d want 0", got)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if a.closed != 1 {
		t.Fatalf("double close closed a listener twice: %d", a.closed)
	}
}

func TestClosePacketReleasesOneListener(t *testing.T) {
	p := newTestProvider(t)
	defer p.Close()
	a, b := &fakePacketConn{}, &fakePacketConn{}
	p.mu.Lock()
	p.packetConns = map[net.PacketConn]struct{}{a: {}, b: {}}
	p.mu.Unlock()

	if err := p.ClosePacket(a); err != nil {
		t.Fatalf("close packet: %v", err)
	}
	if a.closed != 1 {
		t.Fatalf("conn not closed: %d", a.closed)
	}
	if got := p.packetListenerCount(); got != 1 {
		t.Fatalf("tracked=%d want 1", got)
	}
	if err := p.ClosePacket(nil); err != nil {
		t.Fatalf("nil conn: %v", err)
	}
	// Provider Close now only owns b.
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if a.closed != 1 || b.closed != 1 {
		t.Fatalf("close counts a=%d b=%d, want 1/1", a.closed, b.closed)
	}
}
