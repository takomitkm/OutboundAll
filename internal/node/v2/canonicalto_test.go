package runtime

import (
	"testing"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
)

// canonicalTo feeds the tailnet provider, whose New() runs NodeConfig.Validate.
// If Transport is not copied, every valid config fails with
// 'transport.report_ttl_seconds must be 1..300' and 'v2 node run' can never
// start — caught by the Phase 10.2 real-node E2E.
func TestCanonicalToCopiesTransport(t *testing.T) {
	c := &canonical.Config{
		ConfigVersion: 2,
		DataDir:       t.TempDir(),
		Node: canonical.Node{
			Name: "n1",
			Mode: "temporary",
			Tailnet: canonical.Tailnet{
				ControlURL: "http://127.0.0.1:18081",
				StateDir:   t.TempDir(),
				ListenAddr: ":2222",
				Hostname:   "n1",
			},
			SSHD: canonical.SSHD{Listen: "127.0.0.1:19022"},
			Bridge: canonical.BridgePolicy{
				MaxConnections: 16, WhoIsTimeoutSeconds: 3,
				RequireAuthorizedPeer: true, MaxIdleSeconds: 300, PerPeerLimit: 4,
			},
			Security: canonical.Security{
				RequireTailnetClientVersion: "1.106.0",
				RequirePQWireGuardHandshake: true,
				RequirePQSSHKEX:             true,
				AllowedSSHKEX:               append([]string(nil), canonical.ApprovedSSHKEX...),
			},
			Transport: canonical.Transport{
				DelayAddr: "127.0.0.1:19099", DelayIdentity: "delay-1", NodeIdentity: "n1",
				ReportTTLSeconds: 30, DecisionTTLSeconds: 30, ProbeIntervalSecs: 10,
				RequirePathDecision: false,
			},
		},
	}
	nc := canonicalTo(c)
	if nc.Transport.ReportTTLSeconds != 30 || nc.Transport.DecisionTTLSeconds != 30 ||
		nc.Transport.ProbeIntervalSecs != 10 || nc.Transport.DelayAddr != "127.0.0.1:19099" ||
		nc.Transport.DelayIdentity != "delay-1" || nc.Transport.NodeIdentity != "n1" {
		t.Fatalf("transport not copied: %+v", nc.Transport)
	}
	if err := nc.Validate(); err != nil {
		t.Fatalf("canonicalTo output does not validate: %v", err)
	}
}
