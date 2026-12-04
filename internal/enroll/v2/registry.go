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
	for id, rec := range r.Nodes {
		if strings.TrimSpace(rec.NodeID) == "" || strings.TrimSpace(rec.MinTailscale) == "" {
			return fmt.Errorf("%w: node %q", ErrBadEnrollment, id)
		}
	}
	for id, rec := range r.Peers {
		if strings.TrimSpace(rec.PeerStableID) == "" {
			return fmt.Errorf("%w: peer %q", ErrBadEnrollment, id)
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
