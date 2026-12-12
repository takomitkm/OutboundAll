package v2

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
)

// TestProviderPeerRelayLive is a manual integration test. Set
// OUTBOUNDALL_LIVE_HEADSCALE and OUTBOUNDALL_LIVE_AUTHKEY to run it against a
// reachable Headscale; otherwise it skips. It proves the product's tsnet
// provider (not just the tailscaled CLI):
//   - registers the native relay server feature,
//   - actually binds the configured UDP port (verified via the OS socket table,
//     not merely the prefs value),
//   - reports a running server through the local API,
//   - and stops serving when the relay is disabled.
func TestProviderPeerRelayLive(t *testing.T) {
	control := os.Getenv("OUTBOUNDALL_LIVE_HEADSCALE")
	key := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")
	if control == "" || key == "" {
		t.Skip("live Headscale not configured")
	}
	const port = 40123
	c := cfgv2.Defaults()
	c.Tailnet.ControlURL = control
	c.Tailnet.StateDir = t.TempDir()
	c.Tailnet.Hostname = "oa-relay-live"
	c.Tailnet.PeerRelayPort = port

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
	if st.UDPPort == nil || *st.UDPPort != port {
		t.Fatalf("relay UDP port = %v, want %d", st.UDPPort, port)
	}
	if !udpPortBound(port) {
		t.Fatalf("relay server did not bind UDP port %d (prefs set but no socket)", port)
	}
	if paths, err := p.PeerPaths(ctx); err != nil || paths == nil {
		t.Fatalf("peer paths: %v (nil=%t)", err, paths == nil)
	}

	// Disabling the relay must stop the server, not just clear the pref.
	if err := configurePeerRelay(ctx, p.server, &cfgv2.Tailnet{PeerRelayPort: 0}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st, err := p.RelayServerSessions(ctx)
		if err == nil && st.UDPPort == nil && !udpPortBound(port) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	st, _ = p.RelayServerSessions(ctx)
	t.Fatalf("relay server still running after disable: UDPPort=%v bound=%t", st.UDPPort, udpPortBound(port))
}

// udpPortBound reports whether any local UDP socket listens on port (Linux
// /proc view). On other platforms it returns false and the caller should rely
// on the local API check instead.
func udpPortBound(port int) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	want := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			if strings.HasSuffix(fields[1], want) {
				// The local_address column ends with :PORT.
				if _, err := strconv.ParseUint(fields[1][strings.LastIndex(fields[1], ":")+1:], 16, 32); err == nil {
					fh.Close()
					return true
				}
			}
		}
		fh.Close()
	}
	return false
}
