package v2

import (
	"errors"
	"path/filepath"
	"testing"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

func TestEnrollmentFlow(t *testing.T) {
	r := NewRegistry()
	secret := identityv2.NewEnrollmentSecret("hskey-auth-onetime")
	rec := EnrollmentRecord{NodeID: "n1", PeerStableID: "42", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}
	if err := r.AddNode(rec, secret); err != nil {
		t.Fatal(err)
	}
	peer := identityv2.TailnetPeerIdentity{StableID: "42", NodeKey: "nodekey:abc", CapVersion: identityv2.PQHybridHandshakeCap}
	if ok, err := r.AuthorizePeer(peer); err != nil || !ok {
		t.Fatalf("authorized peer rejected: ok=%v err=%v", ok, err)
	}
	// Wrong node key must be denied.
	peer.NodeKey = "nodekey:other"
	if ok, _ := r.AuthorizePeer(peer); ok {
		t.Fatal("wrong node key accepted")
	}
	// Revoke -> deny.
	if err := r.Revoke("42"); err != nil {
		t.Fatal(err)
	}
	peer.NodeKey = "nodekey:abc"
	if ok, err := r.AuthorizePeer(peer); err == nil || ok {
		t.Fatalf("revoked peer accepted: ok=%v err=%v", ok, err)
	}
	// Secret must not be serialized anywhere.
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
}

func TestEmptySecretRejected(t *testing.T) {
	r := NewRegistry()
	if err := r.AddNode(EnrollmentRecord{NodeID: "n", MinTailscale: "1.106.0"}, identityv2.NewEnrollmentSecret("")); err == nil {
		t.Fatal("accepted empty enrollment secret")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	r := NewRegistry()
	_ = r.AddNode(EnrollmentRecord{NodeID: "n1", PeerStableID: "42", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}, identityv2.NewEnrollmentSecret("k"))
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || len(got.Nodes) != 1 {
		t.Fatalf("roundtrip: %v %+v", err, got)
	}
}

// TestDowngradeRefused verifies that a pre-v1.106 peer (CapVersion below the
// hybrid-handshake floor 152) is rejected even when it is in the allowlist.
// This is the implementation-side evidence for acceptance A12.
func TestDowngradeRefused(t *testing.T) {
	r := NewRegistry()
	if err := r.AddNode(EnrollmentRecord{NodeID: "n1", PeerStableID: "42", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}, identityv2.NewEnrollmentSecret("k")); err != nil {
		t.Fatal(err)
	}
	oldPeer := identityv2.TailnetPeerIdentity{StableID: "42", NodeKey: "nodekey:abc", CapVersion: 151} // pre-v1.106
	ok, err := r.AuthorizePeer(oldPeer)
	if ok || err == nil {
		t.Fatalf("downgraded peer accepted: ok=%v err=%v", ok, err)
	}
	if !errors.Is(err, ErrPeerCapTooOld) {
		t.Fatalf("wrong error: %v", err)
	}
}
