package revoke

import (
	"encoding/json"
	"os"
	"path/filepath"

	"errors"
	"fmt"
	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSessions struct {
	mu      sync.Mutex
	revoked []string
	closed  int
}

func (f *fakeSessions) RevokePeer(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, id)
	f.closed++
	return 1
}
func (f *fakeSessions) RevokeAll() int { return 0 }

type fakeHeadscale struct {
	expired string
	removed string
	err     error
}

func (f *fakeHeadscale) ExpireNode(id string) error { f.expired = id; return f.err }
func (f *fakeHeadscale) RemoveNode(id string) error { f.removed = id; return f.err }

type fakeUninstaller struct {
	nodeID   string
	keepData bool
	err      error
}

func (f *fakeUninstaller) UninstallNode(id string, keep bool) error {
	f.nodeID, f.keepData = id, keep
	return f.err
}

type fakeAuditor struct {
	mu     sync.Mutex
	events []string
	err    error
}

func (a *fakeAuditor) Record(action, target, detail string, at time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, action+"|"+target+"|"+detail)
	return nil
}

func peer(stable, key, user string) identityv2.TailnetPeerIdentity {
	return identityv2.TailnetPeerIdentity{StableID: stable, NodeKey: key, UserID: user, CapVersion: identityv2.PQHybridHandshakeCap}
}

func testRegistry(t *testing.T) *authv3.Registry {
	t.Helper()
	dir := t.TempDir()
	r := authv3.NewRegistry()
	r.Users["u-alice"] = authv3.User{ID: "u-alice", Status: authv3.UserActive}
	r.Users["u-bob"] = authv3.User{ID: "u-bob", Status: authv3.UserActive}
	r.Nodes["A-alice"] = authv3.Node{ID: "A-alice", Status: authv3.UserActive, OSUser: "alice", AuthorizedUsers: []string{"u-alice"}}
	r.Devices["dev-1"] = authv3.Device{StableID: "dev-1", NodeKey: "nodekey:1", UserID: "u-alice", Status: authv3.UserActive}
	r.Devices["dev-2"] = authv3.Device{StableID: "dev-2", NodeKey: "nodekey:2", UserID: "u-alice", Status: authv3.UserActive}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.json")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	registryPaths[t] = path
	return r
}

func loadRegistry(t *testing.T, path string) (*authv3.Registry, error) {
	t.Helper()
	if path == "" {
		path = registryPaths[t]
	}
	return authv3.Load(path)
}

func TestRevokeDeviceDoesNotRevokeSiblings(t *testing.T) {
	reg := testRegistry(t)
	sessions := &fakeSessions{}
	audit := &fakeAuditor{}
	s := &Service{Registry: reg, RegistryPath: registryPaths[t], Sessions: sessions, Auditor: audit, Now: func() time.Time { return time.Unix(1, 0) }}
	closed, err := s.RevokeDevice("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if closed != 1 {
		t.Fatalf("closed=%d", closed)
	}
	if len(sessions.revoked) != 1 || sessions.revoked[0] != "dev-1" {
		t.Fatalf("revoked sessions = %v", sessions.revoked)
	}
	if ok, _ := reg.Authorize("A-alice", peer("dev-2", "nodekey:2", "u-alice")); !ok {
		t.Fatal("sibling device lost authorization")
	}
	if ok, _ := reg.Authorize("A-alice", peer("dev-1", "nodekey:1", "u-alice")); ok {
		t.Fatal("revoked device still authorized")
	}
	if len(audit.events) != 1 || !strings.Contains(audit.events[0], "revoke-device|dev-1") {
		t.Fatalf("audit = %v", audit.events)
	}
}

func TestRevokeUserClosesAllDevicesAndPersists(t *testing.T) {
	reg := testRegistry(t)
	sessions := &fakeSessions{}
	audit := &fakeAuditor{}
	s := &Service{Registry: reg, RegistryPath: registryPaths[t], Sessions: sessions, Auditor: audit, Now: func() time.Time { return time.Unix(2, 0) }}
	closed, err := s.RevokeUser("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if closed != 2 {
		t.Fatalf("closed=%d want 2", closed)
	}
	if len(sessions.revoked) != 2 {
		t.Fatalf("revoked = %v", sessions.revoked)
	}
	loaded, err := loadRegistry(t, s.RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := loaded.Authorize("A-alice", peer("dev-1", "nodekey:1", "u-alice")); got || err == nil {
		t.Fatalf("persisted revoke did not take effect: got=%v err=%v", got, err)
	}
	if len(audit.events) != 1 || !strings.Contains(audit.events[0], "revoke-user|u-alice") {
		t.Fatalf("audit = %v", audit.events)
	}
}

func TestHeadscaleNodeRevokeIsDistinct(t *testing.T) {
	reg := testRegistry(t)
	hs := &fakeHeadscale{}
	audit := &fakeAuditor{}
	s := &Service{Registry: reg, Headscale: hs, Auditor: audit, Now: func() time.Time { return time.Unix(3, 0) }}
	if err := s.RevokeHeadscaleNode("A-alice", "expire"); err != nil {
		t.Fatal(err)
	}
	if hs.expired != "A-alice" || hs.removed != "" {
		t.Fatalf("headscale call: expired=%q removed=%q", hs.expired, hs.removed)
	}
	// Headscale node revoke must not change OutboundAll authorization.
	if ok, _ := reg.Authorize("A-alice", peer("dev-1", "nodekey:1", "u-alice")); !ok {
		t.Fatal("headscale node revoke unexpectedly changed app authorization")
	}
	if len(audit.events) != 1 || !strings.Contains(audit.events[0], "revoke-headscale-node|A-alice") {
		t.Fatalf("audit = %v", audit.events)
	}
}

func TestUninstallIsDistinct(t *testing.T) {
	reg := testRegistry(t)
	u := &fakeUninstaller{}
	audit := &fakeAuditor{}
	s := &Service{Registry: reg, Uninstaller: u, Auditor: audit, Now: func() time.Time { return time.Unix(4, 0) }}
	if err := s.UninstallNode("A-alice", true); err != nil {
		t.Fatal(err)
	}
	if u.nodeID != "A-alice" || !u.keepData {
		t.Fatalf("uninstaller args: %+v", u)
	}
	if ok, _ := reg.Authorize("A-alice", peer("dev-1", "nodekey:1", "u-alice")); !ok {
		t.Fatal("uninstall unexpectedly changed app authorization")
	}
	if len(audit.events) != 1 || !strings.Contains(audit.events[0], "uninstall-node|A-alice") {
		t.Fatalf("audit = %v", audit.events)
	}
}

func TestAuditFailureFailsOperation(t *testing.T) {
	reg := testRegistry(t)
	audit := &fakeAuditor{err: errors.New("audit disk full")}
	s := &Service{Registry: reg, RegistryPath: registryPaths[t], Sessions: &fakeSessions{}, Auditor: audit, Now: func() time.Time { return time.Unix(5, 0) }}
	if _, err := s.RevokeDevice("dev-1"); err == nil || !strings.Contains(err.Error(), "audit disk full") {
		t.Fatalf("audit failure swallowed: %v", err)
	}
}

func TestMissingTargetsRejected(t *testing.T) {
	s := &Service{}
	if _, err := s.RevokeDevice(""); !errors.Is(err, ErrMissingTarget) {
		t.Fatalf("device: %v", err)
	}
	if _, err := s.RevokeUser(""); !errors.Is(err, ErrMissingTarget) {
		t.Fatalf("user: %v", err)
	}
	if err := s.RevokeHeadscaleNode("", "expire"); !errors.Is(err, ErrMissingTarget) {
		t.Fatalf("headscale: %v", err)
	}
	if err := s.UninstallNode("", true); !errors.Is(err, ErrMissingTarget) {
		t.Fatalf("uninstall: %v", err)
	}
}

var registryPaths = map[*testing.T]string{}

var _ = fmt.Sprintf

func TestFileAuditorAppendsProtectedJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewFileAuditor(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Record("revoke-device", "dev-1", "closed=1", time.Unix(6, 0)); err != nil {
		t.Fatal(err)
	}
	if err := a.Record("revoke-user", "u-1", "closed=2", time.Unix(7, 0)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d: %q", len(lines), b)
	}
	for _, l := range lines {
		var m map[string]string
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad audit json %q: %v", l, err)
		}
		if m["at"] == "" || m["action"] == "" || m["target"] == "" {
			t.Fatalf("incomplete audit event: %v", m)
		}
	}
}
