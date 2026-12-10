// Package v2 defines typed identity objects for v2. Each identity has a
// distinct Go type so that credentials cannot be confused across domains.
//
// Security rule (architecture §7): a Tailscale identity is not permission to
// run a Shell; an SSH key is not permission to bypass bridge authorization;
// a Headscale PreAuthKey is not a runtime session credential.
package v2

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// TailnetPeerIdentity is a verified Tailscale peer identity from WhoIs.
// StableID and NodeKey identify the device; UserID identifies the Headscale /
// Tailscale user account and is the primary key for user-level authorization.
// Login is display-only and must not be used as a stable security identity.
type TailnetPeerIdentity struct {
	StableID   string
	NodeKey    string
	UserID     string
	Login      string
	CapVersion int
}

func (i TailnetPeerIdentity) String() string {
	return fmt.Sprintf("peer(stable=%s node=%s user=%s login=%s capver=%d)", i.StableID, shortKey(i.NodeKey), i.UserID, i.Login, i.CapVersion)
}

// PQHybridHandshakeCap is the minimum Tailscale capability version for the
// hybrid (ML-KEM-768) WireGuard handshake: CapabilityVersion 152, introduced
// in Tailscale v1.106 ("Client supports hybrid post-quantum handshakes").
const PQHybridHandshakeCap = 152

// SSHHostIdentity identifies the Node SSH host key (classical Ed25519).
type SSHHostIdentity struct {
	Fingerprint string
}

func (i SSHHostIdentity) String() string { return "sshhost(" + i.Fingerprint + ")" }

// ControllerSSHIdentity identifies a Controller manager SSH key.
type ControllerSSHIdentity struct {
	KeyID       string
	Fingerprint string
}

func (i ControllerSSHIdentity) String() string { return "sshmgr(" + i.KeyID + ")" }

// HeadscaleEnrollmentSecret is a short-lived, single-use PreAuthKey.
// It must never be logged, serialized, or formatted.
type HeadscaleEnrollmentSecret struct {
	value string
}

func NewEnrollmentSecret(v string) HeadscaleEnrollmentSecret {
	return HeadscaleEnrollmentSecret{value: v}
}

func (s HeadscaleEnrollmentSecret) Value() string    { return s.value }
func (s HeadscaleEnrollmentSecret) String() string   { return "<redacted>" }
func (s HeadscaleEnrollmentSecret) GoString() string { return "<redacted>" }
func (s HeadscaleEnrollmentSecret) MarshalJSON() ([]byte, error) {
	return []byte(`"<redacted>"`), nil
}

// OutboundAllNodeIdentity is the application-level Node identity.
type OutboundAllNodeIdentity struct {
	ID string
}

func (i OutboundAllNodeIdentity) String() string { return "node(" + i.ID + ")" }

// SessionID is an ephemeral, auditable bridge session identifier.
type SessionID string

func NewSessionID() (SessionID, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return SessionID(hex.EncodeToString(b)), nil
}

func (s SessionID) String() string { return "session(" + string(s) + ")" }

// ParseSessionID validates a session ID string.
func ParseSessionID(s string) (SessionID, error) {
	if len(s) != 32 {
		return "", errors.New("identity: bad session id length")
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", errors.New("identity: bad session id format")
		}
	}
	return SessionID(s), nil
}

func shortKey(k string) string {
	if len(k) <= 12 {
		return k
	}
	return k[:12] + "..."
}

// CanonicalNodeID normalizes a Tailscale stable ID / numeric node ID.
// StableID is preferred; numeric NodeID is the documented fallback used by
// Headscale's TailNode().StableID (strconv.FormatUint(nodeID)).
func CanonicalNodeID(stableID string, numericID uint64) (string, error) {
	if stableID != "" {
		return stableID, nil
	}
	if numericID != 0 {
		return fmt.Sprintf("%d", numericID), nil
	}
	return "", errors.New("identity: missing stable id and node id")
}

// IdentityPair binds the stable node identity and the node public key as
// separate fields. They must never be substituted for one another.
type IdentityPair struct {
	StableID string
	NodeKey  string
}

// NewIdentityPair validates and canonicalizes a peer identity pair.
func NewIdentityPair(stableID string, numericID uint64, nodeKey string) (IdentityPair, error) {
	sid, err := CanonicalNodeID(stableID, numericID)
	if err != nil {
		return IdentityPair{}, err
	}
	if nodeKey == "" {
		return IdentityPair{}, errors.New("identity: missing node key")
	}
	return IdentityPair{StableID: sid, NodeKey: nodeKey}, nil
}
