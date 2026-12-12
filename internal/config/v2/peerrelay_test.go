package v2

import (
	"strings"
	"testing"
)

func TestPeerRelayPortDefaultsOff(t *testing.T) {
	c := Defaults()
	if c.Tailnet.PeerRelayPort != 0 {
		t.Fatalf("default peer relay port = %d, want 0 (relay must be opt-in)", c.Tailnet.PeerRelayPort)
	}
}

func TestPeerRelayPortRoundTrip(t *testing.T) {
	c := Defaults()
	c.Tailnet.PeerRelayPort = 40000
	c.Tailnet.PeerRelayStaticEndpoints = []string{"10.200.0.10:40000"}

	canonical := c.ToCanonical()
	if canonical.Node.Tailnet.PeerRelayPort != 40000 {
		t.Fatal("peer relay port lost in ToCanonical")
	}
	back := FromCanonical(canonical)
	if back.Tailnet.PeerRelayPort != 40000 {
		t.Fatal("peer relay port lost in FromCanonical")
	}
	if len(back.Tailnet.PeerRelayStaticEndpoints) != 1 || back.Tailnet.PeerRelayStaticEndpoints[0] != "10.200.0.10:40000" {
		t.Fatalf("static endpoints lost: %v", back.Tailnet.PeerRelayStaticEndpoints)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("valid relay config rejected: %v", err)
	}
}

func TestPeerRelayStaticEndpointValidated(t *testing.T) {
	c := Defaults()
	c.Tailnet.PeerRelayStaticEndpoints = []string{"not-an-endpoint"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "peer_relay_static_endpoints") {
		t.Fatalf("bad static endpoint accepted or wrong error: %v", err)
	}
}
