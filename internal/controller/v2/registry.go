// Package v2 defines the Controller-side v2 machines registry: direct
// tailnet anchors replace Relay/ProxyJump. The Controller still invokes the
// system OpenSSH client; a tailnet DNS/IP is a locator, not a trust anchor.
package v2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/takomitkm/outboundall/internal/platform"
	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
)

const RegistryVersion = 2

var (
	ErrNoAnchor        = errors.New("controllerv2: no usable tailnet anchor")
	ErrHostKeyRequired = errors.New("controllerv2: SSH host-key fingerprint required")
)

// Anchor is a direct tailnet endpoint of a Node.
type Anchor struct {
	Alias         string `json:"alias,omitempty"`
	NodeID        string `json:"node_id"`
	TailnetTarget string `json:"tailnet_target"` // MagicDNS name or tailnet IP
	TailnetPort   int    `json:"tailnet_port"`   // tsnet listener port
	OSUser        string `json:"os_user"`
	IdentityFile  string `json:"identity_file,omitempty"` // Controller-side SSH private key (optional; default ssh identities)
	// HostKeyPublic is the Node's SSH host public key line ("ssh-ed25519 AAAA...").
	// It lets the Controller write/verify the dedicated known_hosts pin without
	// trusting a served key at connect time. Optional, but when present it must
	// match HostKeyFP exactly.
	HostKeyPublic  string   `json:"host_key_public,omitempty"`
	HostKeyFP      string   `json:"host_key_fingerprint"`    // pinned out of band at enrollment
	ExpectedPeerID string   `json:"expected_peer_stable_id"` // advisory only: not verified by this CLI (see docs)
	MinTailscale   string   `json:"min_tailscale_version"`
	MinOpenSSH     string   `json:"min_openssh_version"`
	AllowedKEX     []string `json:"allowed_kex"`
	Note           string   `json:"note,omitempty"`
}

// Machine is one controlled node from the Controller's perspective.
type Machine struct {
	Display string   `json:"display,omitempty"`
	Shell   string   `json:"shell,omitempty"`
	Note    string   `json:"note,omitempty"`
	Anchors []Anchor `json:"anchors"`
}

// Registry is the v2 machines registry (machines-v2.json).
type Registry struct {
	ConfigVersion int                `json:"config_version"`
	Machines      map[string]Machine `json:"machines"`
}

func Load(path string) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{}}, nil
		}
		return nil, err
	}
	r := &Registry{}
	if err := json.Unmarshal(raw, r); err != nil {
		return nil, fmt.Errorf("controllerv2 registry: %w", err)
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
	raw = append(raw, 0x0a)
	return os.Rename(name, path)
}

func (r *Registry) Validate() error {
	if r.ConfigVersion != RegistryVersion {
		return fmt.Errorf("controllerv2: config_version must be %d", RegistryVersion)
	}
	for name, m := range r.Machines {
		for _, a := range m.Anchors {
			if strings.TrimSpace(a.TailnetTarget) == "" || a.TailnetPort < 1 || a.TailnetPort > 65535 {
				return fmt.Errorf("controllerv2: machine %q bad tailnet anchor", name)
			}
			if strings.TrimSpace(a.HostKeyFP) == "" {
				return fmt.Errorf("%w: machine %q", ErrHostKeyRequired, name)
			}
			if strings.TrimSpace(a.HostKeyPublic) != "" {
				_, _, fp, err := ParsePublicKeyLine(a.HostKeyPublic)
				if err != nil {
					return fmt.Errorf("controllerv2: machine %q host_key_public: %w", name, err)
				}
				if !sameFingerprint(fp, a.HostKeyFP) {
					return fmt.Errorf("controllerv2: machine %q host_key_public fingerprint %s != host_key_fingerprint %s", name, fp, a.HostKeyFP)
				}
			}
			for _, k := range a.AllowedKEX {
				if !sshpolicy.IsPQKEX(k) {
					return fmt.Errorf("controllerv2: machine %q non-PQ KEX %q", name, k)
				}
			}
		}
	}
	return nil
}

// SelectAnchor returns the first validated anchor for a machine name.
func (r *Registry) SelectAnchor(name string) (Anchor, error) {
	m, ok := r.Machines[name]
	if !ok {
		return Anchor{}, ErrNoAnchor
	}
	for _, a := range m.Anchors {
		if a.TailnetTarget != "" && a.HostKeyFP != "" {
			return a, nil
		}
	}
	return Anchor{}, ErrNoAnchor
}

// Names returns machine names in stable sorted order.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.Machines))
	for n := range r.Machines {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// SSHTarget returns host:port for display/diagnostics, IPv6-safe.
func (a Anchor) SSHTarget() (string, error) {
	if err := ValidateTarget(a.TailnetTarget); err != nil {
		return "", err
	}
	if a.TailnetPort < 1 || a.TailnetPort > 65535 {
		return "", fmt.Errorf("controllerv2: bad port %d", a.TailnetPort)
	}
	return net.JoinHostPort(a.TailnetTarget, strconv.Itoa(a.TailnetPort)), nil
}

// SSHHost returns the bare destination host for an `ssh` invocation. `ssh`
// does not accept scp-style host:port; the port is carried by -p.
func (a Anchor) SSHHost() (string, error) {
	if err := ValidateTarget(a.TailnetTarget); err != nil {
		return "", err
	}
	return a.TailnetTarget, nil
}
