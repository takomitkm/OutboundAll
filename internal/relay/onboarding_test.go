package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/takomitkm/outboundall/internal/crypto"
)

// TestControllerPublicKeysExcludesRestrictedKeys locks §5.1: only plain SSH
// user keys may become controller keys; node/credential/forced-command keys
// and restricted keys must never be promoted.
func TestControllerPublicKeysExcludesRestrictedKeys(t *testing.T) {
	user, _ := crypto.Generate("student-laptop")
	node, _ := crypto.Generate("OutboundAll-node-a")
	cred, _ := crypto.Generate("OutboundAll-credential-c1")
	lines := []string{
		user.Public.Line(),
		node.Public.Line(),
		cred.Public.Line(),
		`restrict,command="/bin/false" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRestrictedExample restricted`,
		`no-port-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRestrictedFwd fwd`,
	}
	keys := ControllerPublicKeys(strings.Join(lines, "\n"))
	if len(keys) != 1 {
		t.Fatalf("want 1 controller key, got %d: %+v", len(keys), keys)
	}
	if keys[0].Fingerprint != user.Public.Fingerprint() {
		t.Fatalf("wrong key promoted: %s", keys[0].Fingerprint)
	}
}

// TestInviteSingleUseAndHashOnly verifies a token is consumed once and never
// persisted in plaintext.
func TestInviteSingleUseAndHashOnly(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "registry.json"), filepath.Join(dir, "registry.lock"))
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(ak, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	id, token, err := st.CreateInvitation(15*time.Minute, 1, "node")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := st.Load()
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), token) {
		t.Fatal("plaintext token leaked into registry")
	}

	h := &Helper{Store: st, AKPath: ak, Now: func() time.Time { return time.Now() }}
	_, _ = crypto.Generate("tunnel") // ensure keygen path stays healthy
	// direct helper redemption (the HTTP path shares inviteUsable/invite state)
	first, code := h.RedeemInvite(id, "redeem "+token+" A-win")
	if code != 0 || !strings.Contains(first, "CREDENTIAL-B64=") {
		t.Fatalf("first redeem failed: %s", first)
	}
	second, code := h.RedeemInvite(id, "redeem "+token+" B-win")
	if code == 0 || !strings.Contains(second, "DENY") {
		t.Fatalf("replayed token must be denied: %s", second)
	}
}

// TestHTTPEnrollBindsTunnelKey verifies the HTTP enrollment binds the submitted
// tunnel key into the relay authorized_keys and spends the token.
func TestHTTPEnrollBindsTunnelKey(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "registry.json"), filepath.Join(dir, "registry.lock"))
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(ak, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	id, token, err := st.CreateInvitation(15*time.Minute, 1, "node")
	if err != nil {
		t.Fatal(err)
	}
	srv := &HTTPServer{Store: st, AKPath: ak, HelperPath: "/bin/OutboundAll", Now: time.Now}
	mux := srv.NewHTTPMux()
	pub, _ := crypto.Generate("tunnel")
	body, _ := json.Marshal(enrollRequest{
		Token: token, InviteID: id, NodeName: "A-takomi",
		TunnelPub: pub.Public.Line(), WindowsUser: "takomi", Hostname: "A",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp enrollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK || resp.Node != "a-takomi" {
		t.Fatalf("bad enroll response: %s (%v)", rec.Body.String(), err)
	}
	r, _ := st.Load()
	n := r.Nodes["a-takomi"]
	if n == nil || n.TunnelKeyFP != pub.Public.Fingerprint() || n.Hardware.User != "takomi" {
		t.Fatalf("node not bound correctly: %+v", n)
	}
	akRaw, _ := os.ReadFile(ak)
	if !strings.Contains(string(akRaw), "OutboundAll-node-a-takomi") {
		t.Fatal("node key not written to relay authorized_keys")
	}
	// second use of the same token must fail
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", strings.NewReader(string(body)))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatal("replayed invitation must not enroll")
	}
}

// TestServiceKeyLineHasNoShell locks §102-side identity: the dedicated key must
// be a forced command with no forwarding/pty/agent, never a normal shell key.
func TestServiceKeyLineHasNoShell(t *testing.T) {
	kp, _ := crypto.Generate("svc")
	line := ServiceKeyLine("/bin/OutboundAll", kp.Public)
	for _, token := range []string{
		"restrict,command=", "relay-helper service", "no-port-forwarding",
		"no-pty", "no-user-rc", "no-agent-forwarding", "no-X11-forwarding",
	} {
		if !strings.Contains(line, token) {
			t.Fatalf("service key line missing %q: %s", token, line)
		}
	}
	// a normal shell line must not equal the forced-command line
	if strings.HasPrefix(line, "ssh-ed25519") {
		t.Fatal("service key must not be a unrestricted login key")
	}
}

// TestClassmateKeyIsJumpOnly locks the real-E2E security finding: `restrict`
// alone does not stop command execution, so a classmate key MUST carry
// command= (deny) while still allowing permitopen for ProxyJump.
func TestClassmateKeyIsJumpOnly(t *testing.T) {
	kp, _ := crypto.Generate("classmate")
	line := ClassmateKeyLine("/bin/OutboundAll", []int{13441, 13445}, kp.Public)
	for _, want := range []string{
		"command=", "relay-helper deny", "port-forwarding",
		`permitopen="127.0.0.1:13441"`, `permitopen="127.0.0.1:13445"`,
		"OutboundAll-classmate",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("classmate line missing %q: %s", want, line)
		}
	}
	if strings.Contains(line, "no-port-forwarding") {
		t.Fatal("classmate key must keep port-forwarding for ProxyJump")
	}
}

// TestParseBridgeCommand locks the only accepted bridge request shape.
func TestParseBridgeCommand(t *testing.T) {
	if n, err := ParseBridgeCommand("connect oa-1"); err != nil || n != "oa-1" {
		t.Fatalf("connect oa-1: %q %v", n, err)
	}
	for _, bad := range []string{"", "connect", "shell oa", "connect a b", "connect ../x"} {
		if _, err := ParseBridgeCommand(bad); err == nil {
			t.Fatalf("must reject %q", bad)
		}
	}
}

// TestBuildBridgeMapOnlyActiveNodes locks that revoked/pending nodes are not
// reachable through the password bridge.
func TestBuildBridgeMapOnlyActiveNodes(t *testing.T) {
	r := &Registry{
		Nodes: map[string]*NodeRecord{
			"a": {State: "active", Ports: Ports{SSH: 13441}, Hardware: Hardware{User: "takomi"}},
			"b": {State: "revoked", Ports: Ports{SSH: 13443}},
			"c": {State: "pending", Ports: Ports{SSH: 13445}},
		},
	}
	m := BuildBridgeMap(r)
	if len(m.Nodes) != 1 {
		t.Fatalf("want 1 active node, got %+v", m.Nodes)
	}
	if m.Nodes["a"].Port != 13441 || m.Nodes["a"].User != "takomi" {
		t.Fatalf("wrong bridge entry: %+v", m.Nodes["a"])
	}
}
