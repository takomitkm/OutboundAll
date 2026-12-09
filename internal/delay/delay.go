// Package delay implements the delay-machine role for the OutboundAll v2
// three-tier transport ladder.
//
// The delay machine holds the path registry and signs path decisions. It is a
// role, not a fixed host: the current deployment may be Linux "102", but
// replacing it is a configuration and credential change, not a code change.
package delay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

const storeVersion = 1

var (
	ErrStoreVersion = errors.New("delay: unsupported store version")
	ErrNoSigningKey = errors.New("delay: no signing key")
	ErrNoNodeKey    = errors.New("delay: no node key registered")
)

// Store is the delay machine's on-disk state: its decision signing key and the
// public keys of the Nodes allowed to submit path reports.
type Store struct {
	Version    int               `json:"version"`
	SigningKey string            `json:"signing_key"` // base64 (std) ed25519 private key
	Nodes      map[string]string `json:"nodes"`       // node id -> base64 (std) ed25519 public key
	PathState  tv2.MachineState  `json:"path_state,omitempty"`
}

// NewStore creates a store with a freshly generated decision signing key.
func NewStore() (*Store, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Store{
		Version:    storeVersion,
		SigningKey: base64.StdEncoding.EncodeToString(priv),
		Nodes:      map[string]string{},
	}, nil
}

// LoadStore reads and validates a store file.
func LoadStore(path string) (*Store, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Store
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("delay: parse %s: %w", path, err)
	}
	if s.Version != storeVersion {
		return nil, fmt.Errorf("%w: got %d want %d", ErrStoreVersion, s.Version, storeVersion)
	}
	if _, err := s.PrivateKey(); err != nil {
		return nil, err
	}
	if s.Nodes == nil {
		s.Nodes = map[string]string{}
	}
	return &s, nil
}

// Save writes the store atomically with restrictive permissions.
func (s *Store) Save(path string) error {
	if s.Version == 0 {
		s.Version = storeVersion
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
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

// PrivateKey returns the delay machine's ed25519 decision signing key.
func (s *Store) PrivateKey() (ed25519.PrivateKey, error) {
	if s.SigningKey == "" {
		return nil, ErrNoSigningKey
	}
	raw, err := base64.StdEncoding.DecodeString(s.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("delay: signing key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrNoSigningKey, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// PublicKey returns the delay machine's public verification key.
func (s *Store) PublicKey() (ed25519.PublicKey, error) {
	priv, err := s.PrivateKey()
	if err != nil {
		return nil, err
	}
	return priv.Public().(ed25519.PublicKey), nil
}

// RegisterNode adds or replaces a Node's report verification key.
func (s *Store) RegisterNode(nodeID string, pub ed25519.PublicKey) error {
	if nodeID == "" {
		return errors.New("delay: node id is required")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("delay: node public key is not ed25519")
	}
	if s.Nodes == nil {
		s.Nodes = map[string]string{}
	}
	s.Nodes[nodeID] = base64.StdEncoding.EncodeToString(pub)
	return nil
}

// NodeIDs lists registered node ids in stable order.
func (s *Store) NodeIDs() []string {
	out := make([]string, 0, len(s.Nodes))
	for id := range s.Nodes {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// BuildMachine creates a DelayMachine with the store's signing key and
// registers every node public key.
func (s *Store) BuildMachine(maxAge, clockSkew time.Duration) (*tv2.DelayMachine, error) {
	priv, err := s.PrivateKey()
	if err != nil {
		return nil, err
	}
	dm, err := tv2.NewDelayMachine(priv, maxAge, clockSkew)
	if err != nil {
		return nil, err
	}
	for id, b64 := range s.Nodes {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("delay: node %s key: %w", id, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("delay: node %s key: bad length %d", id, len(raw))
		}
		if err := dm.RegisterNode(id, ed25519.PublicKey(raw)); err != nil {
			return nil, err
		}
	}
	if err := dm.ImportState(s.PathState); err != nil {
		return nil, err
	}
	return dm, nil
}
