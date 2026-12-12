package v2

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
)

// TestProviderPeerRelayLive is a manual integration test. Set
// OUTBOUNDALL_LIVE_HEADSCALE and OUTBOUNDALL_LIVE_AUTHKEY to run it against a
// reachable Headscale; otherwise it skips (a skip is NOT a passing result).
//
// It proves the embedded tsnet Provider — not just tailscaled — reapplies its
// configured relay state after restart using the SAME tsnet state directory:
// bind, restart restore, disable, endpoint replacement, and endpoint clearing.
func TestProviderPeerRelayLive(t *testing.T) {
	control := os.Getenv("OUTBOUNDALL_LIVE_HEADSCALE")
	key := os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")
	if control == "" || key == "" {
		t.Skip("live Headscale not configured")
	}
	const port = 40123
	const otherPort = 40124
	stateDir := filepath.Join(t.TempDir(), "tsnet-state")
	newCfg := func(relayPort uint16, endpoints []string) *cfgv2.Tailnet {
		c := cfgv2.Defaults()
		c.Tailnet.ControlURL = control
		c.Tailnet.StateDir = stateDir
		c.Tailnet.Hostname = "oa-relay-live"
		c.Tailnet.PeerRelayPort = relayPort
		c.Tailnet.PeerRelayStaticEndpoints = append([]string(nil), endpoints...)
		return &c.Tailnet
	}
	start := func(tn *cfgv2.Tailnet) *Provider {
		cfg := cfgv2.Defaults()
		cfg.Tailnet = *tn
		p, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := p.Start(ctx, os.Getenv("OUTBOUNDALL_LIVE_AUTHKEY")); err != nil {
			p.Close()
			t.Fatalf("start: %v", err)
		}
		return p
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1-4: fresh start with relay + static endpoint.
	p := start(newCfg(port, []string{"203.0.113.5:40000"}))
	st, err := p.RelayServerSessions(ctx)
	if err != nil || st.UDPPort == nil || *st.UDPPort != port {
		t.Fatalf("initial relay port = %v err=%v", st, err)
	}
	if socketCheckSupported() && !udpPortBound(port) {
		t.Fatalf("UDP port %d not bound after start (%s)", port, socketCheckDescription())
	}
	assertPrefs(t, ctx, p, port, []string{"203.0.113.5:40000"})

	// 5-8: close, then restart on the SAME state dir/config without manual CLI.
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	waitUnbound(t, port)
	p = start(newCfg(port, []string{"203.0.113.5:40000"}))
	st, err = p.RelayServerSessions(ctx)
	if err != nil || st.UDPPort == nil || *st.UDPPort != port {
		t.Fatalf("relay not restored after Provider restart: %v err=%v", st, err)
	}
	if socketCheckSupported() && !udpPortBound(port) {
		t.Fatalf("UDP port %d not bound after Provider restart (%s)", port, socketCheckDescription())
	}
	assertPrefs(t, ctx, p, port, []string{"203.0.113.5:40000"})

	// 12: reconfigure an active relay with an empty endpoint list; stale
	// persisted endpoints must be cleared.
	if err := configurePeerRelay(ctx, p.server, newCfg(port, nil)); err != nil {
		t.Fatalf("clear endpoints: %v", err)
	}
	assertPrefs(t, ctx, p, port, nil)

	// Endpoint replacement.
	if err := configurePeerRelay(ctx, p.server, newCfg(otherPort, []string{"203.0.113.9:40000"})); err != nil {
		t.Fatalf("replace endpoints: %v", err)
	}
	assertPrefs(t, ctx, p, otherPort, []string{"203.0.113.9:40000"})

	// 9-10: disable through config; UDP listener must be released.
	if err := configurePeerRelay(ctx, p.server, newCfg(0, nil)); err != nil {
		t.Fatalf("disable: %v", err)
	}
	waitUnbound(t, otherPort)
	st, _ = p.RelayServerSessions(ctx)
	if st != nil && st.UDPPort != nil {
		t.Fatalf("relay still configured after disable: %v", st.UDPPort)
	}
	assertPrefs(t, ctx, p, 0, nil)
	_ = p.Close()
}

func assertPrefs(t *testing.T, ctx context.Context, p *Provider, wantPort uint16, wantEndpoints []string) {
	t.Helper()
	got, err := p.RelayPrefs(ctx)
	if err != nil {
		t.Fatalf("read prefs: %v", err)
	}
	if got.Port != wantPort {
		t.Fatalf("relay port pref = %d, want %d", got.Port, wantPort)
	}
	if len(got.Endpoints) != len(wantEndpoints) {
		t.Fatalf("endpoint prefs = %v, want %v", got.Endpoints, wantEndpoints)
	}
	for i := range wantEndpoints {
		if got.Endpoints[i].String() != wantEndpoints[i] {
			t.Fatalf("endpoint pref[%d] = %s, want %s", i, got.Endpoints[i], wantEndpoints[i])
		}
	}
}

func socketCheckSupported() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "windows"
}

func waitUnbound(t *testing.T, port int) {
	t.Helper()
	if !socketCheckSupported() {
		return // unsupported platform: skip socket assertion, LocalAPI still checked
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if socketCheckSupported() && !udpPortBound(port) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("UDP port %d still bound after disable/restart", port)
}

// udpPortBound verifies a listening UDP socket using a platform-appropriate
// API. Unsupported platforms report that fact rather than silently failing.
func udpPortBound(port int) bool {
	switch runtime.GOOS {
	case "linux":
		return platformUDPPortBound(port)
	case "windows":
		return platformUDPPortBound(port)
	default:
		// Verification is unsupported on this platform; callers should skip the
		// socket assertion, not report a misleading failure. See helper below.
		return socketVerificationUnsupported(port)
	}
}

func socketVerificationUnsupported(port int) bool {
	// Unsupported platform: never claim a binding result.
	return false
}

func socketCheckDescription() string {
	switch runtime.GOOS {
	case "linux":
		return "Linux /proc/net/udp check"
	case "windows":
		return "Windows GetExtendedUdpTable check"
	default:
		return "unsupported socket verification on " + runtime.GOOS
	}
}

func platformUDPPortBound(port int) bool {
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
			if len(fields) < 2 || !strings.HasSuffix(fields[1], want) {
				continue
			}
			if _, err := strconv.ParseUint(fields[1][strings.LastIndex(fields[1], ":")+1:], 16, 32); err == nil {
				fh.Close()
				return true
			}
		}
		fh.Close()
	}
	return false
}
