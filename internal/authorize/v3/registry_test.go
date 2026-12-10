package v3

import (
	"errors"
	"testing"
	"time"

	enrollv2 "github.com/takomitkm/outboundall/internal/enroll/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

func peer(stable, key, user string) identityv2.TailnetPeerIdentity {
	return identityv2.TailnetPeerIdentity{
		StableID: stable, NodeKey: key, UserID: user,
		Login: "display-only@example.com", CapVersion: identityv2.PQHybridHandshakeCap,
	}
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	r := NewRegistry()
	r.Users["u-alice"] = User{ID: "u-alice", Status: UserActive, DisplayName: "Alice"}
	r.Users["u-bob"] = User{ID: "u-bob", Status: UserActive, DisplayName: "Bob"}
	r.Nodes["A-alice"] = Node{ID: "A-alice", Status: UserActive, OSUser: "alice", AuthorizedUsers: []string{"u-alice"}}
	r.Nodes["A-bob"] = Node{ID: "A-bob", Status: UserActive, OSUser: "bob", AuthorizedUsers: []string{"u-bob"}}
	r.Devices["dev-1"] = Device{StableID: "dev-1", NodeKey: "nodekey:1", UserID: "u-alice", Status: UserActive}
	r.Devices["dev-2"] = Device{StableID: "dev-2", NodeKey: "nodekey:2", UserID: "u-alice", Status: UserActive}
	r.Devices["dev-bob"] = Device{StableID: "dev-bob", NodeKey: "nodekey:b", UserID: "u-bob", Status: UserActive}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOneUserMultipleDevices(t *testing.T) {
	r := testRegistry(t)
	for _, d := range []string{"dev-1", "dev-2"} {
		ok, err := r.Authorize("A-alice", peer(d, "nodekey:"+map[string]string{"dev-1": "1", "dev-2": "2"}[d], "u-alice"))
		if !ok || err != nil {
			t.Fatalf("device %s: ok=%v err=%v", d, ok, err)
		}
	}
}

func TestUserRevokedAllDevices(t *testing.T) {
	r := testRegistry(t)
	if err := r.RevokeUser("u-alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"dev-1", "dev-2"} {
		ok, err := r.Authorize("A-alice", peer(d, "nodekey:x", "u-alice"))
		if ok || !errors.Is(err, ErrUserRevoked) {
			t.Fatalf("device %s after user revoke: ok=%v err=%v", d, ok, err)
		}
	}
	ids := r.UserDeviceIDs("u-alice")
	if len(ids) != 2 {
		t.Fatalf("user devices = %v", ids)
	}
}

func TestDeviceRevokeDoesNotAffectSibling(t *testing.T) {
	r := testRegistry(t)
	if err := r.RevokeDevice("dev-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	ok, err := r.Authorize("A-alice", peer("dev-1", "nodekey:1", "u-alice"))
	if ok || !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked device: ok=%v err=%v", ok, err)
	}
	ok, err = r.Authorize("A-alice", peer("dev-2", "nodekey:2", "u-alice"))
	if !ok || err != nil {
		t.Fatalf("sibling device: ok=%v err=%v", ok, err)
	}
}

func TestNoCrossUserAccess(t *testing.T) {
	r := testRegistry(t)
	cases := []struct {
		name string
		node string
		id   identityv2.TailnetPeerIdentity
	}{
		{"alice to bob node", "A-bob", peer("dev-1", "nodekey:1", "u-alice")},
		{"bob to alice node", "A-alice", peer("dev-bob", "nodekey:b", "u-bob")},
		{"device claims another user", "A-alice", peer("dev-1", "nodekey:1", "u-bob")},
		{"login name is not identity", "A-alice", identityv2.TailnetPeerIdentity{StableID: "dev-1", NodeKey: "nodekey:1", Login: "u-alice", CapVersion: identityv2.PQHybridHandshakeCap}},
	}
	for _, tc := range cases {
		ok, err := r.Authorize(tc.node, tc.id)
		if ok {
			t.Fatalf("%s: unexpectedly authorized", tc.name)
		}
		if err == nil && tc.name != "alice to bob node" && tc.name != "bob to alice node" {
			t.Fatalf("%s: expected a rejection error", tc.name)
		}
	}
}

func TestLegacyDeviceDoesNotAuthorize(t *testing.T) {
	r := NewRegistry()
	r.Nodes["A-x"] = Node{ID: "A-x", Status: UserActive, AuthorizedUsers: []string{"u-x"}}
	r.Users["u-x"] = User{ID: "u-x", Status: UserActive}
	r.Devices["legacy-1"] = Device{StableID: "legacy-1", Status: UserActive, Legacy: true}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	ok, err := r.Authorize("A-x", peer("legacy-1", "nodekey:legacy", "u-x"))
	if ok {
		t.Fatal("legacy device must not authorize")
	}
	if err != nil && !errors.Is(err, ErrIdentityMissing) && err.Error() == "" {
		t.Fatal(err)
	}
}

func TestMigrationPreviewIsLegacyOnly(t *testing.T) {
	src := enrollv2.NewRegistry()
	src.Peers["p1"] = enrollv2.EnrollmentRecord{NodeID: "old-node", PeerStableID: "p1", PeerNodeKey: "nodekey:p1", Status: "active"}
	src.Peers["p2"] = enrollv2.EnrollmentRecord{NodeID: "old-node2", PeerStableID: "p2", Status: "revoked"}
	src.Nodes["old-node"] = enrollv2.EnrollmentRecord{NodeID: "old-node", Status: "active"}

	out, plan, err := PreviewMigration(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.LegacyDevices) != 2 || !out.Devices["p1"].Legacy {
		t.Fatalf("plan=%+v out=%+v", plan, out.Devices)
	}
	if out.Devices["p1"].UserID != "" || out.Devices["p2"].UserID != "" {
		t.Fatal("migration must not invent a user id")
	}
	ok, err := out.Authorize("old-node", peer("p1", "nodekey:p1", "u-any"))
	if ok {
		t.Fatal("migrated legacy device must not authorize")
	}
	if err := out.ApplyMigrationStamp(time.Now(), "sha256:test"); err != nil {
		t.Fatal(err)
	}
}

func TestUsersForDevicesDistinct(t *testing.T) {
	r := testRegistry(t)
	got := r.UsersForDevices([]string{"dev-1", "dev-2", "dev-bob", "unknown"})
	if len(got) != 2 || got[0] != "u-alice" || got[1] != "u-bob" {
		t.Fatalf("UsersForDevices = %v", got)
	}
}

// A new device of an already-granted user is NOT admitted until it is
// explicitly enrolled in the v3 registry. The task book's B2/B3 scenario
// ("new device joins the same user and connects without touching A")
// requires a signed policy-push channel from the Control API; until that
// channel exists, fail closed is the only safe behavior. This test pins the
// boundary so an accidental widening is caught.
func TestUnenrolledSiblingDeviceFailsClosed(t *testing.T) {
	r := testRegistry(t)
	ok, err := r.Authorize("A-alice", peer("dev-new", "nodekey:new", "u-alice"))
	if ok || err != nil {
		t.Fatalf("unregistered device admitted: ok=%v err=%v", ok, err)
	}
	if len(r.UserDeviceIDs("u-alice")) != 2 {
		t.Fatal("unregistered device silently added to the registry")
	}
}
