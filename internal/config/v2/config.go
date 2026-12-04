// Package v2 defines the isolated config_version=2 schema for the
// tailnet/bridge topology. It deliberately does NOT reinterpret v1 fields:
// v1 (reverse SSH) stays in internal/config; v2 lives here.
//
// Security invariants enforced here:
//   - config_version must be exactly 2; no silent v1 upgrade.
//   - SSHD listen must be a literal 127.0.0.1:<port> (never wildcard/LAN/public).
//   - Tailnet listener is a separate tailnet-only address, never used for SSHD.
//   - PQ guards default to true in production mode; disabling them requires
//     explicit allow_insecure flag.
//   - No secret values (PreAuthKey, private key) appear in this schema.
package v2

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/takomitkm/outboundall/internal/platform"
)

const Version = 2

var (
	ErrBadVersion       = errors.New("v2: config_version must be 2")
	ErrLoopbackRequired = errors.New("v2: sshd listen must be literal 127.0.0.1:<port>")
	ErrPQRequired       = errors.New("v2: PQ guards cannot be disabled in production mode")
	ErrBadPeer          = errors.New("v2: peer allowlist invalid")
	ErrBadPort          = errors.New("v2: invalid port")
)

// Tailnet holds tsnet control-plane/listener settings.
type Tailnet struct {
	ControlURL    string   `json:"control_url"`
	StateDir      string   `json:"state_dir"`
	ListenAddress string   `json:"listen_address"` // tailnet listener (":2222"), never a host address
	Hostname      string   `json:"hostname"`
	Tags          []string `json:"tags,omitempty"`
}

// SSHD holds the loopback-only OpenSSH daemon settings.
type SSHD struct {
	Listen         string `json:"listen"`
	OpenSSHDir     string `json:"openssh_dir"`
	HostKey        string `json:"host_key"`
	AuthorizedKeys string `json:"authorized_keys"`
	Log            string `json:"log"`
	PidFile        string `json:"pid_file"`
}

// Bridge holds WhoIs-gated bridge policy.
type Bridge struct {
	MaxConnections        int  `json:"max_connections"`
	WhoIsTimeoutMs        int  `json:"whois_timeout_ms"`
	CloseOnPolicyChange   bool `json:"close_on_policy_change"`
	RequireAuthorizedPeer bool `json:"require_authorized_peer"`
	PerPeerLimit          int  `json:"per_peer_limit"`
	IdleTimeoutMs         int  `json:"idle_timeout_ms"`
}

// Security holds version floors and PQ requirements.
type Security struct {
	RequireTailnetClientVersion string   `json:"require_tailnet_client_version"`
	RequirePQWireGuardHandshake bool     `json:"require_pq_wireguard_handshake"`
	RequirePQSSHKEX             bool     `json:"require_pq_ssh_kex"`
	AllowedSSHKEX               []string `json:"allowed_ssh_kex"`
	AllowInsecure               bool     `json:"allow_insecure,omitempty"`
}

// PeerRule is an application-level allowlist entry for a Tailscale peer.
// Authorization binds to stable identity, never to tailnet IP alone.
type PeerRule struct {
	StableID  string   `json:"stable_id"` // peer.StableID() (headscale: decimal node id)
	NodeKey   string   `json:"node_key,omitempty"`
	Hostname  string   `json:"hostname,omitempty"` // informational only
	Tags      []string `json:"tags,omitempty"`
	LoginName string   `json:"login_name,omitempty"`
	Enabled   bool     `json:"enabled"`
}

// NodeConfig is the v2 node configuration (config_version=2).
type NodeConfig struct {
	ConfigVersion int        `json:"config_version"`
	Mode          string     `json:"mode"` // persistent|temporary
	Tailnet       Tailnet    `json:"tailnet"`
	SSHD          SSHD       `json:"sshd"`
	Bridge        Bridge     `json:"bridge"`
	Security      Security   `json:"security"`
	Peers         []PeerRule `json:"peers"`
}

// Defaults returns a conservative v2 baseline (all PQ guards on).
func Defaults() *NodeConfig {
	return &NodeConfig{
		ConfigVersion: Version,
		Mode:          "persistent",
		Tailnet: Tailnet{
			ControlURL:    "https://headscale.example.invalid",
			StateDir:      "v2/tsnet-state",
			ListenAddress: ":2222",
			Hostname:      "outboundall-node",
			Tags:          []string{"tag:outboundall-node"},
		},
		SSHD: SSHD{
			Listen:         "127.0.0.1:19022",
			OpenSSHDir:     "openssh",
			HostKey:        "keys/host_ed25519",
			AuthorizedKeys: "keys/authorized_keys",
			Log:            "logs/sshd.log",
			PidFile:        "state/sshd.pid",
		},
		Bridge: Bridge{
			MaxConnections:        16,
			WhoIsTimeoutMs:        3000,
			CloseOnPolicyChange:   true,
			RequireAuthorizedPeer: true,
			PerPeerLimit:          4,
			IdleTimeoutMs:         300000,
		},
		Security: Security{
			RequireTailnetClientVersion: "1.106.0",
			RequirePQWireGuardHandshake: true,
			RequirePQSSHKEX:             true,
			AllowedSSHKEX: []string{
				"mlkem768x25519-sha256",
				"sntrup761x25519-sha512",
			},
		},
	}
}

// Load reads and validates a v2 config file.
func Load(path string) (*NodeConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg NodeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("v2 config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("v2 config %s: %w", path, err)
	}
	return &cfg, nil
}

// Save writes atomically with hardened permissions (0600 / NTFS ACL).
func Save(path string, cfg *NodeConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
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
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.HardenFile(tmpName); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Validate enforces the v2 security invariants.
func (c *NodeConfig) Validate() error {
	if c.ConfigVersion != Version {
		return fmt.Errorf("%w: got %d", ErrBadVersion, c.ConfigVersion)
	}
	if c.Mode != "persistent" && c.Mode != "temporary" {
		return fmt.Errorf("v2: mode must be persistent or temporary, got %q", c.Mode)
	}
	if err := checkLoopback(c.SSHD.Listen); err != nil {
		return err
	}
	if err := checkPort(c.SSHD.Listen); err != nil {
		return err
	}
	if strings.TrimSpace(c.Tailnet.ControlURL) == "" {
		return errors.New("v2: tailnet.control_url is required")
	}
	if strings.TrimSpace(c.Tailnet.StateDir) == "" {
		return errors.New("v2: tailnet.state_dir is required")
	}
	if err := checkTailnetListen(c.Tailnet.ListenAddress); err != nil {
		return err
	}
	if c.Bridge.MaxConnections < 1 || c.Bridge.WhoIsTimeoutMs < 1 {
		return errors.New("v2: bridge connection cap and WhoIs timeout must be positive")
	}
	if c.Bridge.PerPeerLimit < 1 || c.Bridge.PerPeerLimit > c.Bridge.MaxConnections {
		return errors.New("v2: bridge per_peer_limit out of range")
	}
	if c.Bridge.IdleTimeoutMs < 0 {
		return errors.New("v2: bridge idle timeout must not be negative")
	}
	// PQ guards are mandatory in production mode.
	if c.Mode == "persistent" && !c.Security.AllowInsecure {
		if !c.Security.RequirePQWireGuardHandshake || !c.Security.RequirePQSSHKEX {
			return fmt.Errorf("%w: disable require_pq_* only with allow_insecure", ErrPQRequired)
		}
	}
	for _, kex := range c.Security.AllowedSSHKEX {
		if kex != "mlkem768x25519-sha256" && kex != "sntrup761x25519-sha512" {
			return fmt.Errorf("v2: non-PQ KEX %q not allowed", kex)
		}
	}
	if len(c.Security.AllowedSSHKEX) == 0 {
		return errors.New("v2: allowed_ssh_kex must not be empty")
	}
	seen := map[string]bool{}
	for _, p := range c.Peers {
		if strings.TrimSpace(p.StableID) == "" {
			return fmt.Errorf("%w: peer stable_id required", ErrBadPeer)
		}
		if seen[p.StableID] {
			return fmt.Errorf("%w: duplicate stable_id %q", ErrBadPeer, p.StableID)
		}
		seen[p.StableID] = true
	}
	return nil
}

func checkLoopback(addr string) error {
	const prefix = "127.0.0.1:"
	if len(addr) <= len(prefix) || addr[:len(prefix)] != prefix {
		return fmt.Errorf("%w: got %q", ErrLoopbackRequired, addr)
	}
	return checkPort(addr)
}

func checkPort(addr string) error {
	const prefix = "127.0.0.1:"
	part := addr
	if strings.HasPrefix(addr, prefix) {
		part = addr[len(prefix):]
	}
	n, err := strconv.Atoi(part)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: %q", ErrBadPort, addr)
	}
	return nil
}

// checkTailnetListen accepts only ":port" (tailnet listener, no host address).
func checkTailnetListen(addr string) error {
	if len(addr) < 2 || addr[0] != ':' {
		return fmt.Errorf("v2: tailnet listen must be \":<port>\", got %q", addr)
	}
	n, err := strconv.Atoi(addr[1:])
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: %q", ErrBadPort, addr)
	}
	return nil
}
