package v3

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrPolicyBadSignature   = errors.New("authorize-v3: policy signature invalid")
	ErrPolicyExpired        = errors.New("authorize-v3: policy expired")
	ErrPolicyNodeMismatch   = errors.New("authorize-v3: policy targets another node")
	ErrPolicyStale          = errors.New("authorize-v3: policy serial replayed")
	ErrPolicyDeviceConflict = errors.New("authorize-v3: policy conflicts with an existing device")
)

// PolicyDevice is one device grant inside a signed policy document.
type PolicyDevice struct {
	StableID string `json:"stable_id"`
	NodeKey  string `json:"node_key"`
}

// PolicyDocument is the Control-signed admission policy for one user+node.
type PolicyDocument struct {
	Version   int            `json:"version"`
	UserID    string         `json:"user_id"`
	NodeID    string         `json:"node_id"`
	Devices   []PolicyDevice `json:"devices"`
	IssuedAt  string         `json:"issued_at"`
	ExpiresAt string         `json:"expires_at"`
	Serial    uint64         `json:"serial"`
}

type policyEnvelope struct {
	Doc json.RawMessage `json:"doc"`
	Sig string          `json:"sig"`
}

func canonicalPolicyBytes(doc PolicyDocument) ([]byte, error) {
	return json.Marshal(doc)
}

// SignPolicy wraps the canonical document and signs it with the Control
// signing key.
func SignPolicy(priv ed25519.PrivateKey, doc PolicyDocument) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("authorize-v3: signing key required")
	}
	canonical, err := canonicalPolicyBytes(doc)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canonical)
	return json.Marshal(policyEnvelope{Doc: canonical, Sig: hex.EncodeToString(sig)})
}

// VerifyPolicy verifies the envelope and its binding to this node and window.
func VerifyPolicy(pub ed25519.PublicKey, payload []byte, nodeID string, now time.Time) (PolicyDocument, error) {
	if len(pub) != ed25519.PublicKeySize {
		return PolicyDocument{}, errors.New("authorize-v3: trusted policy key required")
	}
	var env policyEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return PolicyDocument{}, fmt.Errorf("%w: envelope: %v", ErrPolicyBadSignature, err)
	}
	sig, err := hex.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return PolicyDocument{}, fmt.Errorf("%w: signature encoding", ErrPolicyBadSignature)
	}
	if !ed25519.Verify(pub, env.Doc, sig) {
		return PolicyDocument{}, ErrPolicyBadSignature
	}
	var doc PolicyDocument
	if err := json.Unmarshal(env.Doc, &doc); err != nil {
		return PolicyDocument{}, fmt.Errorf("%w: document: %v", ErrPolicyBadSignature, err)
	}
	if doc.Version != 1 {
		return PolicyDocument{}, fmt.Errorf("%w: unsupported version %d", ErrPolicyBadSignature, doc.Version)
	}
	if doc.UserID == "" || doc.NodeID == "" || doc.Serial == 0 {
		return PolicyDocument{}, fmt.Errorf("%w: document missing required fields", ErrPolicyBadSignature)
	}
	if doc.NodeID != nodeID {
		return PolicyDocument{}, ErrPolicyNodeMismatch
	}
	exp, err := time.Parse(time.RFC3339, doc.ExpiresAt)
	if err != nil {
		return PolicyDocument{}, fmt.Errorf("%w: expiry malformed", ErrPolicyBadSignature)
	}
	if !now.Before(exp) {
		return PolicyDocument{}, ErrPolicyExpired
	}
	return doc, nil
}

// ApplySignedPolicy verifies and applies a Control-signed policy to this
// registry. It is the automatic-admission path for a new device of an
// already-known user, without any local action on the Node.
//
// Safety rules: a revoked user is rejected outright; a revoked device is
// never resurrected; a conflicting device key fails the whole document
// atomically; serials are monotonic per (user,node) so replays are rejected.
func (r *Registry) ApplySignedPolicy(pub ed25519.PublicKey, payload []byte, nodeID string, now time.Time) (int, error) {
	doc, err := VerifyPolicy(pub, payload, nodeID, now)
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	u, known := r.Users[doc.UserID]
	if !known {
		return 0, ErrNotAuthorized
	}
	if u.Status == UserRevoked {
		return 0, ErrUserRevoked
	}
	n, nodeKnown := r.Nodes[doc.NodeID]
	if !nodeKnown {
		return 0, ErrNotAuthorized
	}
	if n.Status == UserRevoked {
		return 0, ErrNodeRevoked
	}
	serialKey := doc.UserID + "|" + doc.NodeID
	if r.PolicySerial == nil {
		r.PolicySerial = map[string]uint64{}
	}
	if doc.Serial <= r.PolicySerial[serialKey] {
		return 0, ErrPolicyStale
	}
	for _, d := range doc.Devices {
		if d.StableID == "" {
			return 0, ErrPolicyDeviceConflict
		}
		cur, exists := r.Devices[d.StableID]
		if !exists {
			continue
		}
		if cur.Status == UserRevoked {
			continue
		}
		if cur.UserID != "" && cur.UserID != doc.UserID {
			return 0, ErrPolicyDeviceConflict
		}
		if cur.NodeKey != "" && d.NodeKey != "" && cur.NodeKey != d.NodeKey {
			return 0, ErrPolicyDeviceConflict
		}
	}
	added := 0
	for _, d := range doc.Devices {
		if cur, exists := r.Devices[d.StableID]; exists {
			if cur.Status != UserRevoked {
				continue
			}
			continue
		}
		r.Devices[d.StableID] = Device{
			StableID: d.StableID, NodeKey: d.NodeKey, UserID: doc.UserID, Status: UserActive,
		}
		added++
	}
	if !containsString(n.AuthorizedUsers, doc.UserID) {
		n.AuthorizedUsers = append(n.AuthorizedUsers, doc.UserID)
		r.Nodes[doc.NodeID] = n
	}
	r.PolicySerial[serialKey] = doc.Serial
	r.Audit = append(r.Audit, AuditEvent{
		At: now.UTC().Format(time.RFC3339), Action: "policy-apply",
		Target: doc.UserID + "|" + doc.NodeID,
		Detail: fmt.Sprintf("serial=%d added=%d", doc.Serial, added),
	})
	return added, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
