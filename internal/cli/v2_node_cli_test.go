package cli

import (
	"strings"
	"testing"

	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
)

func TestFormatNodeStatusContainsRequiredFields(t *testing.T) {
	st := ipc.NodeStatus{
		NodeName: "A-takomi", NodeID: "node-1", WindowsUser: "COMPUTER\\takomi",
		RuntimeState: "ready", SSHDListen: "127.0.0.1:19022", SSHDReady: true,
		TailnetReady: true, TailnetIPs: []string{"100.64.0.1"}, BridgeListener: "100.64.0.1:2222",
		ActiveSessions: 4, ActiveUsers: 2, RequirePQWireGuard: true,
		PQWireGuardEvidence: "hybrid initiation/response", PQSSHKEX: "mlkem768x25519-sha256",
		LastPolicySync: "2026-12-10T00:00:00Z", LastError: "none",
	}
	out := formatNodeStatus(st)
	for _, field := range []string{
		"NODE", "WINDOWS-USER", "RUNTIME", "SSHD", "TAILNET", "BRIDGE-LISTENER",
		"SESSIONS", "PQ-WIREGUARD", "SSH-KEX", "POLICY-SYNC", "LAST-ERROR",
	} {
		if !strings.Contains(out, field) {
			t.Fatalf("missing field %s in output:\n%s", field, out)
		}
	}
	for _, leak := range []string{"PRIVATE KEY", "preauth", "token", "ca_key"} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(leak)) {
			t.Fatalf("status output leaked %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "active=4 users=2") {
		t.Fatalf("session counts missing:\n%s", out)
	}
}

func TestFormatNodeStatusZeroValuesAreHonest(t *testing.T) {
	out := formatNodeStatus(ipc.NodeStatus{})
	for _, want := range []string{"never", "none"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing honest default %q:\n%s", want, out)
		}
	}
}
