package configv2

import (
	"fmt"
	"strings"
)

// Identities in v2 are strictly separated (docs/01-V2-ARCHITECTURE.md §7).
// Secret-bearing types implement fmt.Stringer and json.Marshaler to REDACT
// themselves; they must never enter generic formatting, error wrapping,
// config dumps, or logs.

// TailnetPeerIdentity is the authenticated Tailscale peer of a bridge session.
// Derived from WhoIs; stable across re-enrollment of the same device.
type TailnetPeerIdentity struct {
	StableID  string // headscale/official stable node id (decimal or nodekey reference)
	NodeKey   string // peer node public key (public material, safe to log)
	Hostname  string
	LoginName string // user/login the node is enrolled under
	Tags      []string
	Online    bool
}

func (i TailnetPeerIdentity) String() string {
	return fmt.Sprintf("peer{stable=%s host=%q login=%q online=%t}", i.StableID, i.Hostname, i.LoginName, i.Online)
}

// Description returns a safe trace string without exposing node material
// beyond public identity fields.
func (i TailnetPeerIdentity) Description() string { return i.String() }

// SSHHostIdentity is the SSH server host identity pinned by the Controller.
type SSHHostIdentity struct {
	Fingerprint string // "SHA256:..." pinned out of band at enrollment
	KeyType     string // ssh-ed25519
}

func (i SSHHostIdentity) String() string {
	return fmt.Sprintf("host{fp=%s type=%s}", i.Fingerprint, i.KeyType)
}

// ControllerSSHIdentity is the operator's manager key identity.
// The private key is never held by this type.
type ControllerSSHIdentity struct {
	ManagerPublicKey string // authorized_keys line content
}

func (i ControllerSSHIdentity) String() string {
	return "controller{manager-key}"
}

// HeadscaleEnrollmentSecret is a short-lived PreAuthKey. Zero-value redacts.
type HeadscaleEnrollmentSecret struct {
	key string // never serialized
}

// NewHeadscaleEnrollmentSecret wraps a short-lived key with redaction.
func NewHeadscaleEnrollmentSecret(key string) HeadscaleEnrollmentSecret {
	return HeadscaleEnrollmentSecret{key: key}
}

// Reveal is the ONLY access path; callers must not persist the result.
func (s HeadscaleEnrollmentSecret) Reveal() string { return s.key }

func (s HeadscaleEnrollmentSecret) String() string {
	if s.key == "" {
		return "enrollment-secret{}"
	}
	return "enrollment-secret{redacted}"
}

// MarshalJSON outputs only presence, never the key.
func (s HeadscaleEnrollmentSecret) MarshalJSON() ([]byte, error) {
	return []byte(`{"headscale_preauth_key":"<redacted>"}`), nil
}

// UnmarshalJSON is rejected: secrets never load from config/environment dumps.
func (s *HeadscaleEnrollmentSecret) UnmarshalJSON([]byte) error {
	return fmt.Errorf("headscale preauth key must never be loaded from serialized form")
}

// OutboundAllNodeIdentity is the application-registry identity of a Node.
type OutboundAllNodeIdentity struct {
	// AppID is the OutboundAll registry primary key (distinct from tailnet stable id).
	AppID string
	// TailnetRef references the enrolled Tailscale device (stable id).
	TailnetRef string
	// HostKeyFP is the pinned SSH host fingerprint.
	HostKeyFP string
}

func (i OutboundAllNodeIdentity) String() string {
	return fmt.Sprintf("node{app=%s tailnet=%s}", mask(i.AppID), mask(i.TailnetRef))
}

// SessionID names one admitted bridge session (ephemeral, auditable).
type SessionID string // opaque; generated as random hex at admission

func (s SessionID) String() string { return string(s) }

// mask hides the middle of a stable identifier for logs.
func mask(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}
