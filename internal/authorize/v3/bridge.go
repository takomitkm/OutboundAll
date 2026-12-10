package v3

import (
	"context"
	"fmt"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

// AuthorizeFor implements the bridgev2.Authorizer contract for one concrete
// Node. It consults the same v3 user/device registry used by revocation, so a
// user or device revoked through the IPC/CLI path is denied on the next
// admission, and existing sessions are closed by the bridge revoke path.
func (r *Registry) AuthorizeFor(ctx context.Context, nodeID string, peer identityv2.TailnetPeerIdentity) (bool, error) {
	if peer.StableID == "" || peer.NodeKey == "" || peer.UserID == "" {
		return false, fmt.Errorf("%w: stable id, node key and user id are required", ErrIdentityMissing)
	}
	if peer.CapVersion < r.MinCapVersion {
		return false, fmt.Errorf("%w: got %d want >= %d", ErrCapTooOld, peer.CapVersion, r.MinCapVersion)
	}
	r.mu.RLock()
	dev, ok := r.Devices[peer.StableID]
	r.mu.RUnlock()
	if !ok {
		return false, nil
	}
	if dev.Status == UserRevoked {
		return false, ErrDeviceRevoked
	}
	// User-level check first (S1/S7): a revoked user is denied even when the
	// device record is legacy or carries stale key material.
	r.mu.RLock()
	u, known := r.Users[dev.UserID]
	r.mu.RUnlock()
	if !known {
		return false, nil
	}
	if u.Status == UserRevoked {
		return false, ErrUserRevoked
	}
	if dev.Legacy || dev.UserID == "" {
		return false, nil
	}
	if dev.UserID != peer.UserID {
		return false, fmt.Errorf("%w: device belongs to %q, claimed %q", ErrIdentityMissing, dev.UserID, peer.UserID)
	}
	if dev.NodeKey != "" && dev.NodeKey != peer.NodeKey {
		return false, nil
	}
	r.mu.RLock()
	n, ok := r.Nodes[nodeID]
	r.mu.RUnlock()
	if !ok {
		return false, nil
	}
	if n.Status == UserRevoked {
		return false, ErrNodeRevoked
	}
	for _, uid := range n.AuthorizedUsers {
		if uid == peer.UserID {
			return true, nil
		}
	}
	return false, ErrNotAuthorized
}

var _ = context.Background
