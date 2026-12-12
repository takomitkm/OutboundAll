package v2

import (
	"testing"

	"tailscale.com/feature"
	"tailscale.com/ipn/ipnstate"
)

func featureIsRegistered(name string) bool { return feature.IsRegistered(name) }

func TestClassifyPeerPath(t *testing.T) {
	tests := []struct {
		name string
		ps   *ipnstate.PeerStatus
		want PathType
		ep   string
	}{
		{"nil", nil, PathNone, ""},
		{
			"direct wins over relay and derp",
			&ipnstate.PeerStatus{CurAddr: "10.0.0.2:41641", PeerRelay: "10.0.0.1:40000:vni:1", Relay: "headscale"},
			PathDirect, "10.0.0.2:41641",
		},
		{
			"relay to self wins over derp",
			&ipnstate.PeerStatus{PeerRelay: "10.0.0.1:40000:vni:1", Relay: "headscale"},
			PathPeerRelay, "10.0.0.1:40000:vni:1",
		},
		{
			"derp only",
			&ipnstate.PeerStatus{Relay: "headscale"},
			PathDERP, "headscale",
		},
		{"none", &ipnstate.PeerStatus{}, PathNone, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyPeerPath(tt.ps)
			if got.Type != tt.want || got.Endpoint != tt.ep {
				t.Fatalf("classify = (%q,%q), want (%q,%q)", got.Type, got.Endpoint, tt.want, tt.ep)
			}
		})
	}
}

func TestRelayServerFeatureRegistered(t *testing.T) {
	// The relay server extension is registered by a blank import in provider.go;
	// tsnet does not import it. Without this, enabling PeerRelayPort silently
	// advertises willingness to relay but never binds a UDP relay server.
	if !featureIsRegistered("relayserver") {
		t.Fatal("relayserver feature not registered")
	}
}
