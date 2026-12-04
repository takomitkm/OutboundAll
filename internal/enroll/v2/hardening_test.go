package v2

import (
	"path/filepath"
	"sync"
	"testing"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

func TestCanonicalNodeID(t *testing.T) {
	if got, err := identityv2.CanonicalNodeID("stable-1", 42); err != nil || got != "stable-1" {
		t.Fatalf("stable: got=%q err=%v", got, err)
	}
	if got, err := identityv2.CanonicalNodeID("", 42); err != nil || got != "42" {
		t.Fatalf("fallback: got=%q err=%v", got, err)
	}
	if _, err := identityv2.CanonicalNodeID("", 0); err == nil {
		t.Fatal("accepted empty identity")
	}
	pair, err := identityv2.NewIdentityPair("", 42, "nodekey:abc")
	if err != nil || pair.StableID != "42" || pair.NodeKey != "nodekey:abc" {
		t.Fatalf("pair=%+v err=%v", pair, err)
	}
	if _, err := identityv2.NewIdentityPair("42", 0, ""); err == nil {
		t.Fatal("accepted missing node key")
	}
}

func TestCapVerFloorCannotBeLowered(t *testing.T) {
	for _, v := range []int{151, 1, 0, -1} {
		r := NewRegistry()
		r.MinPeerCapVersion = v
		if err := r.Validate(); err == nil {
			t.Fatalf("accepted MinPeerCapVersion=%d", v)
		}
	}
	// Missing field on load defaults to safe 152.
	path := filepath.Join(t.TempDir(), "reg.json")
	r := NewRegistry()
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.MinPeerCapVersion != identityv2.PQHybridHandshakeCap {
		t.Fatalf("load floor=%d err=%v", loaded.MinPeerCapVersion, err)
	}
}

func TestUnknownStatusFailClosed(t *testing.T) {
	if ValidStatus("active") != true || ValidStatus("revoked") != true {
		t.Fatal("valid statuses rejected")
	}
	for _, s := range []string{"", "ACTIVE", "pending", "bogus"} {
		if ValidStatus(s) {
			t.Fatalf("accepted unknown status %q", s)
		}
	}
}

func TestConcurrentAuthorizeRevokeSave(t *testing.T) {
	r := NewRegistry()
	if err := r.AddNode(EnrollmentRecord{NodeID: "n1", PeerStableID: "p1", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}, identityv2.NewEnrollmentSecret("k")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "reg.json")
	if err := Save(path, r); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = r.AuthorizePeer(identityv2.TailnetPeerIdentity{StableID: "p1", NodeKey: "nodekey:abc", CapVersion: 152})
		}()
		go func() { defer wg.Done(); _ = Save(path, r) }()
		go func() { defer wg.Done(); _ = r.Revoke("p1") }()
	}
	wg.Wait()
	ok, err := r.AuthorizePeer(identityv2.TailnetPeerIdentity{StableID: "p1", NodeKey: "nodekey:abc", CapVersion: 152})
	if ok || err == nil {
		t.Fatalf("revoked peer still authorized: ok=%v err=%v", ok, err)
	}
}

func TestRevokeAndSavePersists(t *testing.T) {
	r := NewRegistry()
	_ = r.AddNode(EnrollmentRecord{NodeID: "n1", PeerStableID: "p1", PeerNodeKey: "nodekey:abc", MinTailscale: "1.106.0"}, identityv2.NewEnrollmentSecret("k"))
	path := filepath.Join(t.TempDir(), "reg.json")
	_ = Save(path, r)
	if err := r.RevokeAndSave(path, "p1"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Peers["p1"].Status != "revoked" {
		t.Fatal("revoke not persisted")
	}
}
