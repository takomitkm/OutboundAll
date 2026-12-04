// Package v2 implements the OutboundAll v2 application registry and the
// short-lived, manual Headscale PreAuthKey enrollment flow.
//
// Headscale's node registry is NOT the application registry. This package
// owns machine display names, peer allowlist state, manager key association,
// SSH host-key pin, version floors, and session policy.
package v2

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
	"github.com/takomitkm/outboundall/internal/platform"
)

const RegistryVersion = 2

var (
	ErrNotFound      = errors.New("enrollv2: not found")
	ErrBadEnrollment = errors.New("enrollv2: invalid enrollment record")
	ErrRevoked       = errors.New("enrollv2: peer revoked")
	ErrPeerCapTooOld = errors.New("enrollv2: peer below PQ hybrid-handshake capability (downgrade refused)")
)

// EnrollmentRecord is the app-level record for one enrolled Node or peer.
type EnrollmentRecord struct {
	NodeID             string   `json:"node_id"`
	PeerStableID       string   `json:"peer_stable_id"`
	PeerNodeKey        string   `json:"peer_node_key,omitempty"`
	HostKeyFingerprint string   `json:"host_key_fingerprint,omitempty"`
	ManagerKeyID       string   `json:"manager_key_id,omitempty"`
	Tags               []string `json:"tags,omitempty"`
	MinTailscale       string   `json:"min_tailscale_version"`
	Status             string   `json:"status"` // active|revoked
}

// Registry is the v2 application registry (separate from Headscale).
type Registry struct {
	ConfigVersion int `json:"config_version"`
	// MinPeerCapVersion refuses peers below this Tailscale capability version.
	// Default 152 = hybrid ML-KEM-768 handshake capability (Tailscale v1.106+).
	MinPeerCapVersion int                         `json:"min_peer_capability_version"`
	Nodes             map[string]EnrollmentRecord `json:"nodes"`
	Peers             map[string]EnrollmentRecord `json:"peers"`

	mu sync.RWMutex `json:"-"`
}

func NewRegistry() *Registry {
	return &Registry{
		ConfigVersion:     RegistryVersion,
		MinPeerCapVersion: identityv2.PQHybridHandshakeCap,
		Nodes:             map[string]EnrollmentRecord{},
		Peers:             map[string]EnrollmentRecord{},
	}
}

func Load(path string) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewRegistry(), nil
		}
		return nil, err
	}
	r := &Registry{}
	if err := json.Unmarshal(raw, r); err != nil {
		return nil, fmt.Errorf("enrollv2: %w", err)
	}
	// Safe default: files written before this field existed get the PQ floor.
	if r.MinPeerCapVersion == 0 {
		r.MinPeerCapVersion = identityv2.PQHybridHandshakeCap
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func Save(path string, r *Registry) error {
	// Serialize validation + marshal against concurrent registry mutations
	// (Authorize/Revoke/AddNode take the same mutex). Without this, a caller
	// that uses Save while another goroutine revokes gets a data race and can
	// even persist a half-updated map.
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, 0x0a)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.HardenFile(name); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (r *Registry) Validate() error {
	if r.ConfigVersion != RegistryVersion {
		return fmt.Errorf("enrollv2: config_version must be %d", RegistryVersion)
	}
	// Production hard floor: the PQ hybrid capability gate cannot be lowered
	// by editing registry JSON. Missing/low values are refused (not silently
	// accepted); Load supplies the safe default for absent fields.
	if r.MinPeerCapVersion < identityv2.PQHybridHandshakeCap {
		return fmt.Errorf("%w: got %d want >= %d", ErrPeerCapTooOld, r.MinPeerCapVersion, identityv2.PQHybridHandshakeCap)
	}
	for id, rec := range r.Nodes {
		if strings.TrimSpace(rec.NodeID) == "" || strings.TrimSpace(rec.MinTailscale) == "" {
			return fmt.Errorf("%w: node %q", ErrBadEnrollment, id)
		}
		if !ValidStatus(rec.Status) {
			return fmt.Errorf("%w: node %q status %q", ErrBadEnrollment, id, rec.Status)
		}
	}
	for id, rec := range r.Peers {
		if strings.TrimSpace(rec.PeerStableID) == "" {
			return fmt.Errorf("%w: peer %q", ErrBadEnrollment, id)
		}
		if !ValidStatus(rec.Status) {
			return fmt.Errorf("%w: peer %q status %q", ErrBadEnrollment, id, rec.Status)
		}
		if rec.PeerNodeKey == "" {
			return fmt.Errorf("%w: peer %q missing node key pin", ErrBadEnrollment, id)
		}
	}
	return nil
}

// AddNode records an enrolled Node. The enrollment secret is never stored.
func (r *Registry) AddNode(rec EnrollmentRecord, secret identityv2.HeadscaleEnrollmentSecret) error {
	if strings.TrimSpace(secret.Value()) == "" {
		return errors.New("enrollv2: empty enrollment secret")
	}
	if strings.TrimSpace(rec.NodeID) == "" || strings.TrimSpace(rec.MinTailscale) == "" {
		return ErrBadEnrollment
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec.Status = "active"
	r.Nodes[rec.NodeID] = rec
	if rec.PeerStableID != "" {
		r.Peers[rec.PeerStableID] = rec
	}
	return nil
}

// AuthorizePeer implements bridge.Authorizer: only active, recorded peers
// whose capability version meets the PQ hybrid-handshake floor.
func (r *Registry) AuthorizePeer(peer identityv2.TailnetPeerIdentity) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.Peers[peer.StableID]
	if !ok {
		return false, nil
	}
	if rec.Status == "revoked" {
		return false, ErrRevoked
	}
	// Deployment policy: a peer below the hybrid-handshake capability must not
	// reach the Shell service; the session cannot be described as PQ-protected.
	if peer.CapVersion < r.MinPeerCapVersion {
		return false, fmt.Errorf("%w: got capver %d want >= %d", ErrPeerCapTooOld, peer.CapVersion, r.MinPeerCapVersion)
	}
	// If the record pins a node key, require it to match.
	if rec.PeerNodeKey != "" && rec.PeerNodeKey != peer.NodeKey {
		return false, nil
	}
	return rec.Status == "active", nil
}

// Revoke marks a peer revoked in the application registry. It does not close
// active bridge sessions; the session layer (Phase G) does that separately.
func (r *Registry) Revoke(peerStableID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revokeLocked(peerStableID)
}

func (r *Registry) revokeLocked(peerStableID string) error {
	rec, ok := r.Peers[peerStableID]
	if !ok {
		return ErrNotFound
	}
	rec.Status = "revoked"
	r.Peers[peerStableID] = rec
	for id, n := range r.Nodes {
		if n.PeerStableID == peerStableID {
			n.Status = "revoked"
			r.Nodes[id] = n
		}
	}
	return nil
}

// RevokeAndSave marks the peer revoked and atomically persists the result.
// On write failure the in-memory state is rolled back and the error returned.
func (r *Registry) RevokeAndSave(path string, peerStableID string) error {
	r.mu.Lock()
	prev, ok := r.Peers[peerStableID]
	if !ok || prev.Status == "revoked" {
		r.mu.Unlock()
		if !ok {
			return ErrNotFound
		}
		return nil // idempotent
	}
	// snapshot for rollback
	nodes := make(map[string]EnrollmentRecord, len(r.Nodes))
	for k, v := range r.Nodes {
		nodes[k] = v
	}
	if err := r.revokeLocked(peerStableID); err != nil {
		r.mu.Unlock()
		return err
	}
	r.mu.Unlock()
	if err := Save(path, r); err != nil {
		r.mu.Lock()
		r.Peers[peerStableID] = prev
		r.Nodes = nodes
		r.mu.Unlock()
		return err
	}
	return nil
}

// ValidStatus reports whether s is an accepted registry status.
func ValidStatus(s string) bool { return s == "active" || s == "revoked" }
