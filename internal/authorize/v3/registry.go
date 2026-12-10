// Package v3 implements OutboundAll v2's user-level application authorization
// registry. A Headscale/Tailnet User ID is the primary authorization key;
// device StableID/NodeKey identify a specific device and can be revoked
// independently. LoginName is display-only.
package v3

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
)

const SchemaVersion = 3

var (
	ErrSchemaVersion   = errors.New("authorize-v3: schema version must be 3")
	ErrIdentityMissing = errors.New("authorize-v3: required identity field missing")
	ErrUserRevoked     = errors.New("authorize-v3: user revoked")
	ErrDeviceRevoked   = errors.New("authorize-v3: device revoked")
	ErrNodeRevoked     = errors.New("authorize-v3: node revoked")
	ErrNotAuthorized   = errors.New("authorize-v3: user has no grant for this node")
	ErrCapTooOld       = errors.New("authorize-v3: peer below PQ hybrid capability")
)

// UserStatus is active|revoked.
type UserStatus string

const (
	UserActive  UserStatus = "active"
	UserRevoked UserStatus = "revoked"
)

// User is a Headscale/Tailscale user account, keyed by its stable User ID.
type User struct {
	ID          string     `json:"id"`
	Status      UserStatus `json:"status"`
	DisplayName string     `json:"display_name,omitempty"`
	LoginName   string     `json:"login_name,omitempty"` // display/audit only
}

// Node is an OutboundAll Node A, keyed by its application Node ID.
type Node struct {
	ID              string     `json:"id"`
	Status          UserStatus `json:"status"` // active|revoked (same value domain)
	OSUser          string     `json:"os_user"`
	AuthorizedUsers []string   `json:"authorized_users"`
}

// Device is one Tailnet device B, keyed by StableID.
type Device struct {
	StableID string     `json:"stable_id"`
	NodeKey  string     `json:"node_key,omitempty"`
	UserID   string     `json:"user_id,omitempty"` // empty for legacy device-only records
	Status   UserStatus `json:"status"`
	Legacy   bool       `json:"legacy_device_only,omitempty"`
}

// Registry is the authoritative v3 authorization document.
type Registry struct {
	SchemaVersion int               `json:"schema_version"`
	MinCapVersion int               `json:"min_peer_capability_version"`
	Users         map[string]User   `json:"users"`
	Nodes         map[string]Node   `json:"nodes"`
	Devices       map[string]Device `json:"devices"`
	PolicySerial  map[string]uint64 `json:"policy_serial,omitempty"` // "user|node" -> last applied serial
	Audit         []AuditEvent      `json:"audit,omitempty"`
	mu            sync.RWMutex
}

// AuditEvent records an authorization or revocation change.
type AuditEvent struct {
	At     string `json:"at"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail,omitempty"`
}

// NewRegistry creates an empty v3 registry with the PQ capability floor.
func NewRegistry() *Registry {
	return &Registry{
		SchemaVersion: SchemaVersion,
		MinCapVersion: identityv2.PQHybridHandshakeCap,
		Users:         map[string]User{},
		Nodes:         map[string]Node{},
		Devices:       map[string]Device{},
		PolicySerial:  map[string]uint64{},
	}
}

// Validate enforces fail-closed invariants.
func (r *Registry) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: got %d", ErrSchemaVersion, r.SchemaVersion)
	}
	if r.MinCapVersion < identityv2.PQHybridHandshakeCap {
		return fmt.Errorf("%w: registry floor %d below %d", ErrCapTooOld, r.MinCapVersion, identityv2.PQHybridHandshakeCap)
	}
	for id, u := range r.Users {
		if id == "" || u.ID == "" || u.Status != UserActive && u.Status != UserRevoked {
			return fmt.Errorf("authorize-v3: bad user %q: %+v", id, u)
		}
	}
	for id, n := range r.Nodes {
		if id == "" || n.ID == "" || n.Status != UserActive && n.Status != UserRevoked {
			return fmt.Errorf("authorize-v3: bad node %q: %+v", id, n)
		}
		for _, uid := range n.AuthorizedUsers {
			if uid == "" {
				return fmt.Errorf("authorize-v3: node %q has empty authorized user", id)
			}
		}
	}
	for sid, d := range r.Devices {
		if sid == "" || d.StableID == "" {
			return fmt.Errorf("authorize-v3: bad device key %q: %+v", sid, d)
		}
		if d.Status != UserActive && d.Status != UserRevoked {
			return fmt.Errorf("authorize-v3: device %q has bad status %q", sid, d.Status)
		}
		if !d.Legacy && d.UserID == "" {
			return fmt.Errorf("%w: device %q has no user id", ErrIdentityMissing, sid)
		}
	}
	return nil
}

// Authorize implements bridgev2.Authorizer for one Node. It requires an
// authenticated UserID from WhoIs; display-only LoginName can never satisfy
// authorization.
func (r *Registry) Authorize(nodeID string, peer identityv2.TailnetPeerIdentity) (bool, error) {
	if peer.StableID == "" || peer.NodeKey == "" || peer.UserID == "" {
		return false, ErrIdentityMissing
	}
	if peer.CapVersion < r.MinCapVersion {
		return false, fmt.Errorf("%w: got %d want >= %d", ErrCapTooOld, peer.CapVersion, r.MinCapVersion)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	dev, ok := r.Devices[peer.StableID]
	if !ok {
		return false, nil
	}
	if dev.Status == UserRevoked {
		return false, ErrDeviceRevoked
	}
	// User-level authorization is checked before device key matching so a
	// revoked user is reported even with stale/mismatched device material.
	u, ok := r.Users[dev.UserID]
	if !ok {
		return false, nil
	}
	if u.Status == UserRevoked {
		return false, ErrUserRevoked
	}
	if dev.Legacy || dev.UserID == "" {
		// Legacy device-only grants do not imply a user-level grant.
		return false, nil
	}
	if dev.UserID != peer.UserID {
		// Never let a device claim another user.
		return false, fmt.Errorf("%w: device belongs to %q, claimed %q", ErrIdentityMissing, dev.UserID, peer.UserID)
	}
	if dev.NodeKey != "" && dev.NodeKey != peer.NodeKey {
		return false, nil
	}
	n, ok := r.Nodes[nodeID]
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

// RevokeUser marks a user revoked. Use bridge.RevokePeer for active sessions.
func (r *Registry) RevokeUser(userID string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.Users[userID]
	if !ok {
		return fmt.Errorf("authorize-v3: user %q not found", userID)
	}
	u.Status = UserRevoked
	r.Users[userID] = u
	r.Audit = append(r.Audit, AuditEvent{At: at.UTC().Format(time.RFC3339), Action: "revoke-user", Target: userID})
	return nil
}

// RevokeDevice marks one device revoked without affecting other devices of
// the same user.
func (r *Registry) RevokeDevice(stableID string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.Devices[stableID]
	if !ok {
		return fmt.Errorf("authorize-v3: device %q not found", stableID)
	}
	d.Status = UserRevoked
	r.Devices[stableID] = d
	r.Audit = append(r.Audit, AuditEvent{At: at.UTC().Format(time.RFC3339), Action: "revoke-device", Target: stableID})
	return nil
}

// UsersForDevices returns the distinct user IDs that own any of the given
// device StableIDs. It is used by status reporting and never authorizes by
// itself.
func (r *Registry) UsersForDevices(stableIDs []string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	set := map[string]bool{}
	for _, sid := range stableIDs {
		if d, ok := r.Devices[sid]; ok && d.UserID != "" {
			set[d.UserID] = true
		}
	}
	out := make([]string, 0, len(set))
	for uid := range set {
		out = append(out, uid)
	}
	sort.Strings(out)
	return out
}

// UserDeviceIDs returns all device StableIDs for a user, for session cleanup.
func (r *Registry) UserDeviceIDs(userID string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for sid, d := range r.Devices {
		if d.UserID == userID {
			out = append(out, sid)
		}
	}
	sort.Strings(out)
	return out
}
