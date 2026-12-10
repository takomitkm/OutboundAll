package v3

import (
	"context"
	"testing"
	"time"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

func peerOf(stable, key, user string) identityv2.TailnetPeerIdentity {
	return identityv2.TailnetPeerIdentity{StableID: stable, NodeKey: key, UserID: user, CapVersion: identityv2.PQHybridHandshakeCap}
}

func TestBridgeAuthorizeUsesUserLevelRevocation(t *testing.T) {
	r := testRegistry(t)
	// Bridge authorization must consult the v3 user/device registry for the
	// concrete Node, not a separate StableID-only store.
	ok, err := r.AuthorizeFor(context.Background(), "A-alice", peerOf("dev-1", "nodekey:1", "u-alice"))
	if err != nil {
		t.Fatalf("authorized user denied: err=%v", err)
	}
	if !ok {
		t.Fatal("authorized user denied")
	}
	if err := r.RevokeUser("u-alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	ok, err = r.AuthorizeFor(context.Background(), "A-alice", peerOf("dev-1", "nodekey:1", "u-alice"))
	if ok || err == nil {
		t.Fatalf("revoked user still authorized over bridge: ok=%v err=%v", ok, err)
	}
}

func TestBridgeAuthorizeFailsClosedWithoutIdentity(t *testing.T) {
	r := testRegistry(t)
	for _, p := range []identityv2.TailnetPeerIdentity{
		{StableID: "dev-1", CapVersion: identityv2.PQHybridHandshakeCap},
		{StableID: "dev-1", NodeKey: "nodekey:1", CapVersion: identityv2.PQHybridHandshakeCap},
	} {
		if ok, err := r.AuthorizeFor(context.Background(), "A-alice", p); ok || err == nil {
			t.Fatalf("incomplete identity accepted: %+v ok=%v err=%v", p, ok, err)
		}
	}
}

func TestBridgeAuthorizeRejectsLegacyDeviceEvenForKnownUser(t *testing.T) {
	r := testRegistry(t)
	r.Devices["legacy"] = Device{StableID: "legacy", Status: UserActive, Legacy: true, UserID: "u-alice"}
	ok, err := r.AuthorizeFor(context.Background(), "A-alice", peerOf("legacy", "nodekey:l", "u-alice"))
	if ok {
		t.Fatal("legacy device authorized")
	}
	_ = err // nil is acceptable: legacy devices fail closed without a distinct error
}

func TestDoubleRevokeIsSafe(t *testing.T) {
	r := testRegistry(t)
	if err := r.RevokeDevice("dev-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Second revoke of an already-revoked device must not panic or change state.
	if err := r.RevokeDevice("dev-1", time.Now()); err != nil {
		t.Fatalf("second device revoke errored: %v", err)
	}
	if err := r.RevokeUser("u-alice", time.Now()); err != nil {
		t.Fatalf("user revoke after device revoke errored: %v", err)
	}
	if err := r.RevokeUser("u-alice", time.Now()); err != nil {
		t.Fatalf("second user revoke errored: %v", err)
	}
}
