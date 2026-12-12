package v2

import (
	"context"
	"os"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
)

// TestProviderPeerRelayLive is a manual integration test. Set
// OUTBOUNDALL_LIVE_HEADSCALE and OUTBOUNDALL_LIVE_AUTHKEY to run it against a
// reachable Headscale; otherwise it skips. It proves the product's tsnet
// provider (not just the tailscaled CLI) registers the native relay server and
// binds the configured UDP port.
func TestProviderPeerRelayLive(t *testing.T) {
	control := os.Getenv("OUTBOUNDALL_LIVE_HEADSCALE")
	key := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")
	if control == "" || key == "" {
		t.Skip("live Headscale not configured")
	}
	c := cfgv2.Defaults()
	c.Tailnet.ControlURL = control
	c.Tailnet.StateDir = t.TempDir()
	c.Tailnet.Hostname = "oa-relay-live"
	c.Tailnet.PeerRelayPort = 40123

	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := p.Start(ctx, key); err != nil {
		t.Fatalf("start: %v", err)
	}
	st, err := p.RelayServerSessions(ctx)
	if err != nil {
		t.Fatalf("relay sessions: %v", err)
	}
	if st.UDPPort == nil || *st.UDPPort != 40123 {
		t.Fatalf("relay UDP port = %v, want 40123", st.UDPPort)
	}
	paths, err := p.PeerPaths(ctx)
	if err != nil {
		t.Fatalf("peer paths: %v", err)
	}
	if paths == nil {
		t.Fatal("nil peer paths")
	}
}
