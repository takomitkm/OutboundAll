package runtime

import (
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// Authorizer is the bridge admission contract.
type Authorizer interface {
	Authorize(ctx context.Context, peer identityv2.TailnetPeerIdentity) (bool, error)
}

// PolicyPuller fetches the Control-signed policy for one user.
type PolicyPuller interface {
	Pull(ctx context.Context, userID string) ([]byte, error)
}

// SyncingAuthorizer wraps the v3 authorizer: when admission fails closed for
// a peer, it pulls the signed policy from Control once (rate-limited), applies
// it, and retries. A denied peer can therefore force at most one fetch per
// MinInterval, and a bad/expired/replayed policy never admits anything.
type SyncingAuthorizer struct {
	Inner       Authorizer
	Registry    *authv3.Registry
	Pub         ed25519.PublicKey
	NodeID      string
	Puller      PolicyPuller
	Now         func() time.Time
	MinInterval time.Duration
	// OnApplied, when set, runs after a signed policy has been successfully
	// applied (observability: the Node status reports the last policy sync).
	OnApplied func()

	mu       sync.Mutex
	lastPull time.Time
}

func (s *SyncingAuthorizer) Authorize(ctx context.Context, peer identityv2.TailnetPeerIdentity) (bool, error) {
	ok, err := s.Inner.Authorize(ctx, peer)
	if ok || err != nil {
		// err != nil covers the hard denials (revoked device/user, cap floor):
		// a policy pull must not override them.
		return ok, err
	}
	if peer.UserID == "" || s.Puller == nil || s.Registry == nil ||
		len(s.Pub) != ed25519.PublicKeySize || s.NodeID == "" {
		return false, nil
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	s.mu.Lock()
	if !s.lastPull.IsZero() && now.Sub(s.lastPull) < s.MinInterval {
		s.mu.Unlock()
		return false, nil
	}
	s.lastPull = now
	s.mu.Unlock()

	payload, perr := s.Puller.Pull(ctx, peer.UserID)
	if perr != nil {
		return false, nil // keep the original fail-closed denial
	}
	if _, aerr := s.Registry.ApplySignedPolicy(s.Pub, payload, s.NodeID, now); aerr != nil {
		return false, nil
	}
	if s.OnApplied != nil {
		s.OnApplied()
	}
	return s.Inner.Authorize(ctx, peer)
}

type v3AuthorizerForTest struct {
	reg    *authv3.Registry
	nodeID string
}

func (a *v3AuthorizerForTest) Authorize(ctx context.Context, peer identityv2.TailnetPeerIdentity) (bool, error) {
	return a.reg.AuthorizeFor(ctx, a.nodeID, peer)
}
