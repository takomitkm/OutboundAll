// Package relay implements the Relay-side state: node registry, port allocator,
// enrollment credentials, authorized_keys maintenance and the forced-command helper.
package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/takomitkm/outboundall/internal/lockfile"
)

const RegistryVersion = 1

var (
	ErrPortExhausted    = errors.New("relay: port pool exhausted")
	ErrNodeExists       = errors.New("relay: node already registered")
	ErrNodeMissing      = errors.New("relay: node not registered")
	ErrCredentialBad    = errors.New("relay: enrollment credential invalid")
	ErrCredentialUsed   = errors.New("relay: credential already used")
	ErrCredentialExpiry = errors.New("relay: credential expired")
	ErrInviteBad        = errors.New("relay: invitation invalid or spent")
)

// Invitation is a one-time, short-lived enrollment permit created by a relay
// administrator. Only the SHA-256 of the high-entropy token is persisted: a
// registry leak cannot be replayed as a node enrollment.
type Invitation struct {
	ID         string `json:"id"`
	TokenHash  string `json:"token_hash"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	MaxUses    int    `json:"max_uses"`
	Uses       int    `json:"uses"`
	NodePrefix string `json:"node_prefix,omitempty"`
	Revoked    bool   `json:"revoked,omitempty"`
}

// ControllerKey is one authorized controller public key in the Relay's
// controller registry. Normal SSH user keys are opted in explicitly; tunnel,
// credential and forced-command keys can never enter this set.
type ControllerKey struct {
	Fingerprint string `json:"fingerprint"`
	PublicLine  string `json:"public_line"`
	Comment     string `json:"comment,omitempty"`
	Source      string `json:"source"` // admin | authorized_keys
	AddedAt     string `json:"added_at,omitempty"`
}

// Discovery documents the Controller-facing helper endpoints. The final
// username is intentionally separate from the relay SSH user.
type Discovery struct {
	RelayAddr     string `json:"relay_addr"`
	RelayPort     int    `json:"relay_port"`
	RelayUser     string `json:"relay_user"`
	ControllerKey string `json:"controller_key_command"`
	NodeList      string `json:"node_list_command"`
}

const (
	ControllerKeysCommand = "controller-keys"
	NodeListCommand       = "node-list"
)

type PortPool struct {
	Base int `json:"base"`
	Top  int `json:"top"`
}

type Ports struct {
	SSH int `json:"ssh"`
	App int `json:"app"`
}

type Hardware struct {
	UUID     string   `json:"uuid,omitempty"`
	MACs     []string `json:"macs,omitempty"`
	User     string   `json:"user,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
}

type NodeRecord struct {
	State        string   `json:"state"` // pending | active | revoked
	Ports        Ports    `json:"ports"`
	TunnelKeyFP  string   `json:"tunnel_pubkey_fp,omitempty"`
	CredentialID string   `json:"credential_id,omitempty"`
	Hardware     Hardware `json:"hardware,omitempty"`
	RegisteredAt string   `json:"registered_at,omitempty"`
	LastCheck    string   `json:"last_check,omitempty"`
}

type Credential struct {
	Node      string `json:"node"`
	PubKeyFP  string `json:"pubkey_fp,omitempty"`
	ExpiresAt string `json:"expires_at"`
	UsedAt    string `json:"used_at,omitempty"`
	CreatedAt string `json:"created_at"`
}

type Registry struct {
	ConfigVersion int      `json:"config_version"`
	PortPool      PortPool `json:"port_pool"`
	HelperPath    string   `json:"helper_path"`
	// Advertise is the address nodes should dial for tunnel enrollment/keepalive
	// (defaults to the documented site address; co-located deployments set 127.0.0.1).
	// AdvertiseUser is the SSH account on the relay that nodes dial. Both are
	// configurable via `relay init --advertise/--relay-user` so a generic
	// deployment does not depend on a specific hostname or account name.
	Advertise      string                    `json:"advertise,omitempty"`
	AdvertiseUser  string                    `json:"advertise_user,omitempty"`
	Nodes          map[string]*NodeRecord    `json:"nodes"`
	Credentials    map[string]*Credential    `json:"credentials"`
	Invitations    map[string]*Invitation    `json:"invitations,omitempty"`
	ControllerKeys map[string]*ControllerKey `json:"controller_keys,omitempty"`
	Discovery      Discovery                 `json:"discovery,omitempty"`
	Bridge         BridgeConfig              `json:"bridge,omitempty"`
	// NodeForwardAK is an optional second authorized_keys file (absolute path)
	// used by a forwarding-only relay account so nodes can establish reverse
	// tunnels without a shell account. Empty = disabled.
	NodeForwardAK string `json:"node_forward_ak,omitempty"`
}

// Store wraps a registry file with its lock. All mutations go through WithLock.
type Store struct {
	path   string
	lock   string
	mu     sync.Mutex // in-process serialization (tests use the same Store)
	nowFn  func() time.Time
	liveFn func() []string // ports currently listening (ss -ltn equivalent), injected for tests
}

func NewStore(path, lockPath string) *Store {
	return &Store{path: path, lock: lockPath, nowFn: time.Now, liveFn: func() []string { return nil }}
}

func (s *Store) SetNow(fn func() time.Time)      { s.nowFn = fn }
func (s *Store) SetLivePorts(fn func() []string) { s.liveFn = fn }

func (s *Store) Load() (*Registry, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var r Registry
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("registry %s: %w", s.path, err)
	}
	if r.Nodes == nil {
		r.Nodes = map[string]*NodeRecord{}
	}
	if r.Credentials == nil {
		r.Credentials = map[string]*Credential{}
	}
	if r.Invitations == nil {
		r.Invitations = map[string]*Invitation{}
	}
	if r.ControllerKeys == nil {
		r.ControllerKeys = map[string]*ControllerKey{}
	}
	return &r, nil
}

// Save writes atomically (same-dir tmp + rename), assuming the caller holds the lock.
func (s *Store) Save(r *Registry) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	// keep the world-readable bridge map in sync with the registry (best effort:
	// a missing/unwritable map must never fail an enroll/revoke transaction).
	if r.Bridge.MapPath != "" {
		_ = WriteBridgeMap(r.Bridge.MapPath, r)
	}
	return nil
}

// WithLock runs fn while holding the registry lock, loading a fresh registry.
// Empty file (first run) yields a default registry.
func (s *Store) WithLock(fn func(r *Registry) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lk, err := lockfile.Acquire(s.lock)
	if err != nil {
		return err
	}
	defer lk.Release()
	r, err := s.Load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		r = &Registry{
			ConfigVersion:  RegistryVersion,
			PortPool:       PortPool{Base: 13440, Top: 13600},
			Nodes:          map[string]*NodeRecord{},
			Credentials:    map[string]*Credential{},
			Invitations:    map[string]*Invitation{},
			ControllerKeys: map[string]*ControllerKey{},
			Discovery: Discovery{
				RelayAddr: "127.0.0.1", RelayPort: 22, RelayUser: "user",
				ControllerKey: ControllerKeysCommand, NodeList: NodeListCommand,
			},
		}
	}
	if r.Invitations == nil {
		r.Invitations = map[string]*Invitation{}
	}
	if r.ControllerKeys == nil {
		r.ControllerKeys = map[string]*ControllerKey{}
	}
	if err := fn(r); err != nil {
		return err
	}
	return s.Save(r)
}

// UsedPorts returns every port referenced by a live (non-revoked) node.
func UsedPorts(r *Registry) []int {
	var out []int
	for _, n := range r.Nodes {
		if n.State == "revoked" {
			continue
		}
		out = append(out, n.Ports.SSH, n.Ports.App)
	}
	sort.Ints(out)
	return out
}

// AllocatePair picks the first free (even, odd) pair inside the pool.
// taken: registry ports; live: ports currently bound on the relay (from ss -ltn).
// Callers must run inside WithLock.
func AllocatePair(r *Registry, taken, live []int) (Ports, error) {
	used := map[int]bool{}
	for _, p := range taken {
		used[p] = true
	}
	for _, p := range live {
		used[p] = true
	}
	for base := r.PortPool.Base; base+1 < r.PortPool.Top; base += 2 {
		if !used[base] && !used[base+1] {
			return Ports{App: base, SSH: base + 1}, nil
		}
	}
	return Ports{}, ErrPortExhausted
}

// LivePortsFromSS extracts EVERY local listening port from `ss -ltn`, not just
// 127.0.0.1 listeners. A wildcard bind (0.0.0.0:13440, [::]:13440, *:13440)
// occupies the port just as surely as a loopback bind; ignoring it let
// AllocatePair hand out a port whose -R would then fail (review finding P2).
//
// ss -ltn local-address column examples:
//
//	127.0.0.1:13441   0.0.0.0:22   [::]:22   [::1]:13401   *:13440   :::13440
//
// The port is the numeric suffix after the LAST colon. State/Recv-Q/Send-Q
// columns and the peer address are skipped by requiring a numeric suffix.
func LivePortsFromSS(output string) []string {
	var out []string
	seen := map[int]bool{}
	for _, line := range strings.Split(output, "\n") {
		for _, field := range strings.Fields(line) {
			p, ok := portFromLocalAddress(field)
			if !ok || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, fmt.Sprint(p))
		}
	}
	return out
}

// portFromLocalAddress parses the numeric port of an ss local-address token.
// It accepts any host form (IPv4, bracketed IPv6, wildcard) and rejects numeric
// columns like Recv-Q/Send-Q that happen to be followed by a colon elsewhere.
func portFromLocalAddress(field string) (int, bool) {
	i := strings.LastIndex(field, ":")
	if i < 0 || i == len(field)-1 {
		return 0, false
	}
	// host part must be non-empty and must not itself be a bare number column
	host := field[:i]
	if host == "" {
		return 0, false
	}
	suffix := field[i+1:]
	for _, r := range suffix {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	p := 0
	for _, r := range suffix {
		p = p*10 + int(r-'0')
	}
	if p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}
