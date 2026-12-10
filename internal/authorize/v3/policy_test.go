package v3

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func policyKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func testPolicyDoc(user, node string, serial uint64, now time.Time) PolicyDocument {
	return PolicyDocument{
		Version: 1, UserID: user, NodeID: node,
		Devices:   []PolicyDevice{{StableID: "dev-new", NodeKey: "nodekey:new"}},
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
		Serial:    serial,
	}
}

func TestSignedPolicyRoundTripAndRejections(t *testing.T) {
	pub, priv := policyKeys(t)
	now := time.Now()
	doc := testPolicyDoc("u-alice", "A-alice", 1, now)
	payload, err := SignPolicy(priv, doc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyPolicy(pub, payload, "A-alice", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != "u-alice" || len(got.Devices) != 1 || got.Serial != 1 {
		t.Fatalf("bad doc: %+v", got)
	}

	// wrong key
	otherPub, _ := policyKeys(t)
	if _, err := VerifyPolicy(otherPub, payload, "A-alice", now); !errors.Is(err, ErrPolicyBadSignature) {
		t.Fatalf("wrong key accepted: %v", err)
	}
	// tampered field
	var env map[string]json.RawMessage
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatal(err)
	}
	var d PolicyDocument
	if err := json.Unmarshal(env["doc"], &d); err != nil {
		t.Fatal(err)
	}
	d.Devices = append(d.Devices, PolicyDevice{StableID: "evil", NodeKey: "nodekey:evil"})
	env["doc"], _ = json.Marshal(d)
	tampered, _ := json.Marshal(env)
	if _, err := VerifyPolicy(pub, tampered, "A-alice", now); !errors.Is(err, ErrPolicyBadSignature) {
		t.Fatalf("tampered policy accepted: %v", err)
	}
	// node mismatch
	if _, err := VerifyPolicy(pub, payload, "A-other", now); !errors.Is(err, ErrPolicyNodeMismatch) {
		t.Fatalf("wrong node accepted: %v", err)
	}
	// expired
	if _, err := VerifyPolicy(pub, payload, "A-alice", now.Add(11*time.Minute)); !errors.Is(err, ErrPolicyExpired) {
		t.Fatalf("expired policy accepted: %v", err)
	}
}

func TestApplySignedPolicyAddsDevicesAndGrant(t *testing.T) {
	pub, priv := policyKeys(t)
	now := time.Now()
	r := NewRegistry()
	r.Users["u-alice"] = User{ID: "u-alice", Status: UserActive}
	r.Nodes["A-alice"] = Node{ID: "A-alice", Status: UserActive, AuthorizedUsers: nil}
	doc := testPolicyDoc("u-alice", "A-alice", 7, now)
	payload, _ := SignPolicy(priv, doc)
	if _, err := r.ApplySignedPolicy(pub, payload, "A-alice", now); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Devices["dev-new"]; !ok {
		t.Fatal("device not added")
	}
	ok, err := r.Authorize("A-alice", peer("dev-new", "nodekey:new", "u-alice"))
	if !ok || err != nil {
		t.Fatalf("device not authorized after policy: ok=%v err=%v", ok, err)
	}
	if len(r.Nodes["A-alice"].AuthorizedUsers) != 1 {
		t.Fatal("user not granted on node")
	}
	// stale replay
	if _, err := r.ApplySignedPolicy(pub, payload, "A-alice", now); !errors.Is(err, ErrPolicyStale) {
		t.Fatalf("stale policy accepted: %v", err)
	}
}

func TestApplySignedPolicyNeverOverridesRevocation(t *testing.T) {
	pub, priv := policyKeys(t)
	now := time.Now()
	r := NewRegistry()
	r.Users["u-alice"] = User{ID: "u-alice", Status: UserActive}
	r.Nodes["A-alice"] = Node{ID: "A-alice", Status: UserActive, AuthorizedUsers: []string{"u-alice"}}
	r.Devices["dev-old"] = Device{StableID: "dev-old", NodeKey: "nodekey:old", UserID: "u-alice", Status: UserRevoked}
	doc := PolicyDocument{Version: 1, UserID: "u-alice", NodeID: "A-alice",
		Devices:  []PolicyDevice{{StableID: "dev-old", NodeKey: "nodekey:old"}, {StableID: "dev-new", NodeKey: "nodekey:new"}},
		IssuedAt: now.UTC().Format(time.RFC3339), ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339), Serial: 2}
	payload, _ := SignPolicy(priv, doc)
	if _, err := r.ApplySignedPolicy(pub, payload, "A-alice", now); err != nil {
		t.Fatal(err)
	}
	if r.Devices["dev-old"].Status != UserRevoked {
		t.Fatal("policy resurrected a revoked device")
	}
	// revoked user: apply rejected, no devices added
	if err := r.RevokeUser("u-alice", now); err != nil {
		t.Fatal(err)
	}
	doc2 := testPolicyDoc("u-alice", "A-alice", 9, now)
	doc2.Devices = []PolicyDevice{{StableID: "dev-late", NodeKey: "nodekey:late"}}
	p2, _ := SignPolicy(priv, doc2)
	if _, err := r.ApplySignedPolicy(pub, p2, "A-alice", now); !errors.Is(err, ErrUserRevoked) {
		t.Fatalf("policy applied for revoked user: %v", err)
	}
	if _, ok := r.Devices["dev-late"]; ok {
		t.Fatal("revoked user got a new device via policy")
	}
}

func TestApplySignedPolicyRejectsKeyConflictAtomically(t *testing.T) {
	pub, priv := policyKeys(t)
	now := time.Now()
	r := NewRegistry()
	r.Users["u-alice"] = User{ID: "u-alice", Status: UserActive}
	r.Nodes["A-alice"] = Node{ID: "A-alice", Status: UserActive, AuthorizedUsers: []string{"u-alice"}}
	r.Devices["dev-1"] = Device{StableID: "dev-1", NodeKey: "nodekey:1", UserID: "u-alice", Status: UserActive}
	doc := PolicyDocument{Version: 1, UserID: "u-alice", NodeID: "A-alice",
		Devices:  []PolicyDevice{{StableID: "dev-1", NodeKey: "nodekey:OTHER"}, {StableID: "dev-2", NodeKey: "nodekey:2"}},
		IssuedAt: now.UTC().Format(time.RFC3339), ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339), Serial: 3}
	payload, _ := SignPolicy(priv, doc)
	if _, err := r.ApplySignedPolicy(pub, payload, "A-alice", now); !errors.Is(err, ErrPolicyDeviceConflict) {
		t.Fatalf("key conflict accepted: %v", err)
	}
	if _, ok := r.Devices["dev-2"]; ok {
		t.Fatal("partial apply happened")
	}
	if r.Devices["dev-1"].NodeKey != "nodekey:1" {
		t.Fatal("existing device key overwritten")
	}
}
