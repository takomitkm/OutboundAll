package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

type fakePuller struct {
	mu      sync.Mutex
	calls   int
	payload []byte
	err     error
}

func (f *fakePuller) Pull(ctx context.Context, userID string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.payload, f.err
}

func syncRegistryAndPolicy(t *testing.T, now time.Time) (*authv3.Registry, ed25519.PublicKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := authv3.NewRegistry()
	r.Users["u-alice"] = authv3.User{ID: "u-alice", Status: authv3.UserActive}
	r.Nodes["A-alice"] = authv3.Node{ID: "A-alice", Status: authv3.UserActive}
	doc := authv3.PolicyDocument{
		Version: 1, UserID: "u-alice", NodeID: "A-alice",
		Devices:   []authv3.PolicyDevice{{StableID: "dev-new", NodeKey: "nodekey:new"}},
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
		Serial:    1,
	}
	payload, err := authv3.SignPolicy(priv, doc)
	if err != nil {
		t.Fatal(err)
	}
	return r, pub, payload
}

// A new device of a known user is pulled from Control on first denial and
// admitted without touching the Node's local registry.
func TestSyncingAuthorizerPullsPolicyOnUnknownDevice(t *testing.T) {
	now := time.Now()
	reg, pub, payload := syncRegistryAndPolicy(t, now)
	puller := &fakePuller{payload: payload}
	inner := &v3AuthorizerForTest{reg: reg, nodeID: "A-alice"}
	applied := 0
	sync := &SyncingAuthorizer{Inner: inner, Registry: reg, Pub: pub, NodeID: "A-alice",
		Puller: puller, Now: func() time.Time { return now }, MinInterval: 0,
		OnApplied: func() { applied++ }}
	peer := identityv2.TailnetPeerIdentity{
		StableID: "dev-new", NodeKey: "nodekey:new", UserID: "u-alice",
		Login: "alice", CapVersion: identityv2.PQHybridHandshakeCap,
	}
	ok, err := sync.Authorize(context.Background(), peer)
	if !ok || err != nil {
		t.Fatalf("policy pull did not admit the new device: ok=%v err=%v", ok, err)
	}
	if puller.calls != 1 {
		t.Fatalf("pull calls = %d", puller.calls)
	}
	if applied != 1 {
		t.Fatalf("OnApplied calls = %d, want 1", applied)
	}
	// second call: already admitted locally, no pull
	if ok, _ := sync.Authorize(context.Background(), peer); !ok {
		t.Fatal("device not admitted after policy")
	}
	if puller.calls != 1 {
		t.Fatalf("unexpected extra pull: %d", puller.calls)
	}
	if applied != 1 {
		t.Fatalf("unexpected extra OnApplied: %d", applied)
	}
}

// A bad signature must not admit anything, and the denial is preserved.
func TestSyncingAuthorizerRejectsBadPolicy(t *testing.T) {
	now := time.Now()
	reg, _, _ := syncRegistryAndPolicy(t, now)
	otherPub, _, _ := func() (ed25519.PublicKey, ed25519.PrivateKey, []byte) {
		p, k, _ := ed25519.GenerateKey(rand.Reader)
		return p, k, nil
	}()
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	doc := authv3.PolicyDocument{Version: 1, UserID: "u-alice", NodeID: "A-alice",
		Devices:   []authv3.PolicyDevice{{StableID: "dev-new", NodeKey: "nodekey:new"}},
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339), Serial: 1}
	payload, _ := authv3.SignPolicy(priv2, doc)
	puller := &fakePuller{payload: payload}
	inner := &v3AuthorizerForTest{reg: reg, nodeID: "A-alice"}
	sync := &SyncingAuthorizer{Inner: inner, Registry: reg, Pub: otherPub, NodeID: "A-alice",
		Puller: puller, Now: func() time.Time { return now }, MinInterval: 0}
	peer := identityv2.TailnetPeerIdentity{
		StableID: "dev-new", NodeKey: "nodekey:new", UserID: "u-alice",
		Login: "alice", CapVersion: identityv2.PQHybridHandshakeCap,
	}
	if ok, _ := sync.Authorize(context.Background(), peer); ok {
		t.Fatal("badly signed policy admitted the device")
	}
}

// A revoked user is a hard denial: no policy pull is attempted, so a policy
// can never bring a revoked user back.
func TestSyncingAuthorizerDoesNotPullForRevokedUser(t *testing.T) {
	now := time.Now()
	reg, pub, _ := syncRegistryAndPolicy(t, now)
	reg.Users["u-alice"] = authv3.User{ID: "u-alice", Status: authv3.UserRevoked}
	reg.Devices["dev-old"] = authv3.Device{
		StableID: "dev-old", NodeKey: "nodekey:old", UserID: "u-alice", Status: authv3.UserActive,
	}
	puller := &fakePuller{err: context.DeadlineExceeded}
	inner := &v3AuthorizerForTest{reg: reg, nodeID: "A-alice"}
	sync := &SyncingAuthorizer{Inner: inner, Registry: reg, Pub: pub, NodeID: "A-alice",
		Puller: puller, Now: func() time.Time { return now }, MinInterval: 0}
	peer := identityv2.TailnetPeerIdentity{
		StableID: "dev-old", NodeKey: "nodekey:old", UserID: "u-alice",
		Login: "alice", CapVersion: identityv2.PQHybridHandshakeCap,
	}
	ok, err := sync.Authorize(context.Background(), peer)
	if ok {
		t.Fatal("revoked user admitted")
	}
	if err == nil {
		t.Fatal("revoked user denial did not surface an error")
	}
	if puller.calls != 0 {
		t.Fatalf("policy pull attempted for revoked user: %d calls", puller.calls)
	}
}

// The pull is rate-limited so a denied peer cannot force unbounded fetches.
func TestSyncingAuthorizerRateLimitsPulls(t *testing.T) {
	now := time.Now()
	reg, pub, _ := syncRegistryAndPolicy(t, now)
	puller := &fakePuller{err: context.DeadlineExceeded}
	inner := &v3AuthorizerForTest{reg: reg, nodeID: "A-alice"}
	sync := &SyncingAuthorizer{Inner: inner, Registry: reg, Pub: pub, NodeID: "A-alice",
		Puller: puller, Now: func() time.Time { return now }, MinInterval: time.Minute}
	peer := identityv2.TailnetPeerIdentity{
		StableID: "dev-new", NodeKey: "nodekey:new", UserID: "u-alice",
		Login: "alice", CapVersion: identityv2.PQHybridHandshakeCap,
	}
	for i := 0; i < 4; i++ {
		_, _ = sync.Authorize(context.Background(), peer)
	}
	if puller.calls != 1 {
		t.Fatalf("rate limit not applied: %d calls", puller.calls)
	}
	_ = hex.EncodeToString
}
