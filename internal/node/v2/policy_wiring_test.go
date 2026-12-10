package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	canonical "github.com/takomitkm/outboundall/internal/configv2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// registryAuthorizer must wrap the v3 authorizer with the policy syncer when
// a Control public key and puller are configured.
func TestRegistryAuthorizerWrapsPolicySyncer(t *testing.T) {
	now := time.Now()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := authv3.NewRegistry()
	reg.Users["u-alice"] = authv3.User{ID: "u-alice", Status: authv3.UserActive}
	reg.Nodes["A-alice"] = authv3.Node{ID: "A-alice", Status: authv3.UserActive}
	doc := authv3.PolicyDocument{Version: 1, UserID: "u-alice", NodeID: "A-alice",
		Devices:   []authv3.PolicyDevice{{StableID: "dev-new", NodeKey: "nodekey:new"}},
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339), Serial: 1}
	payload, _ := authv3.SignPolicy(priv, doc)
	puller := &fakePuller{payload: payload}

	cfg := &canonical.Config{Node: canonical.Node{Transport: canonical.Transport{NodeIdentity: "A-alice"}}}
	rt := &Runtime{cfg: Config{Config: cfg, AuthorizeV3: reg, PolicyPubKey: pub, PolicyPuller: puller}}
	auth := rt.registryAuthorizer()
	peer := identityv2.TailnetPeerIdentity{
		StableID: "dev-new", NodeKey: "nodekey:new", UserID: "u-alice",
		Login: "alice", CapVersion: identityv2.PQHybridHandshakeCap,
	}
	ok, err := auth.Authorize(context.Background(), peer)
	if !ok || err != nil {
		t.Fatalf("wired authorizer did not apply policy: ok=%v err=%v", ok, err)
	}
	if puller.calls != 1 {
		t.Fatalf("pull calls = %d", puller.calls)
	}
}
