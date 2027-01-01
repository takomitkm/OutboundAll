// Package configv2 implements the OutboundAll v2 (tailnet/bridge) node
// configuration schema, identity types, and v1->v2 migration.
//
// v2 invariants (docs/01-V2-ARCHITECTURE.md §9):
//   - config_version is exactly 2; v1 schemas are never reinterpreted
//   - sshd endpoint must be a literal 127.0.0.1:<port> (loopback only)
//   - the tailnet listener is configured separately and is created only
//     through tsnet; it is not a host OS listener
//   - PQ requirements default to true in production mode
//   - no Headscale PreAuthKey or private SSH key is stored in config
//
// This package deliberately does not import or modify internal/config (v1).
package configv2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/takomitkm/outboundall/internal/platform"
)

// Version is the only config version this package understands.
const Version = 2

// Approved PQ SSH KEX algorithms (docs/01-V2-ARCHITECTURE.md §5.2).
// Classical-only KEX is never allowed in v2 configs.
var ApprovedSSHKEX = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
}

// Minimum tailnet client versions (P0 gates).
const (
	MinTailnetClientVersion = "1.106.0"
	MinHeadscaleVersion     = "0.29.8"
)

var (
	ErrBadVersion       = errors.New("config_version must be 2")
	ErrLoopbackRequired = errors.New("sshd address must be literal 127.0.0.1:<port>")
	ErrBadPort          = errors.New("invalid port")
	ErrStateDirEscape   = errors.New("state directory must stay inside the data directory")
	ErrKEXNotApproved   = errors.New("ssh kex algorithm not in approved PQ list")
	ErrEmptyKEX         = errors.New("at least one approved ssh kex algorithm is required")
	ErrBadVersionFloor  = errors.New("tailnet client version floor must be >= 1.106.0")
	ErrBridgePolicy     = errors.New("bridge policy values are invalid")
	ErrUDPForwardPolicy = errors.New("udp forward policy values are invalid")
)

// Tailnet configures the embedded tsnet provider.
type Tailnet struct {
	ControlURL   string   `json:"control_url"`
	StateDir     string   `json:"state_dir"`
	ListenAddr   string   `json:"listen_addr"` // e.g. ":2222" — tailnet listener only
	Hostname     string   `json:"hostname"`
	AuthKeyEnv   string   `json:"auth_key_env"` // env var name holding the short-lived key, never the key itself
	EnrollTags   []string `json:"enroll_tags"`
	RequireReady bool     `json:"require_ready"`

	// PeerRelayPort enables this node as a Tailscale Peer Relay server when
	// non-zero. Zero (the default) leaves the feature off. Tailscale still
	// selects direct P2P first; the relay is only a fallback path, and DERP
	// stays available. No custom packet forwarding is involved.
	PeerRelayPort uint16 `json:"peer_relay_port,omitempty"`
	// PeerRelayStaticEndpoints are advertised as extra relay candidates.
	PeerRelayStaticEndpoints []string `json:"peer_relay_static_endpoints,omitempty"`
}

// Address families a UDP forward may bind on the tailnet side. Loopback
// targets are always literal IPv4 (see UDPForward.Target), so the family only
// selects which of the Node's own tailnet IPs the listener binds.
const (
	UDPFamilyIPv4 = "ipv4"
	UDPFamilyIPv6 = "ipv6"
)

// maxUDPForwards bounds how many UDP mappings one Node may configure. The
// bound exists so a config typo cannot produce an unbounded number of tailnet
// listeners and per-listener worker goroutines.
const maxUDPForwards = 32

// UDPForward is one explicitly configured tailnet-to-loopback UDP mapping.
//
// Semantics: an authorized tailnet peer sends a datagram to this Node's
// tailnet IP and ListenPort; OutboundAll forwards that datagram to Target and
// returns replies to the originating peer. There is no arbitrary destination
// forwarding and no open UDP relay — Target must be a literal loopback
// address, and the local service always sees OutboundAll (not the remote peer)
// as its peer address. This is application-layer datagram forwarding, not
// source-preserving packet routing.
//
// The feature is off by default: an absent or empty node.udp_forwards list
// configures no UDP listener at all.
type UDPForward struct {
	// ListenPort is the port the Node listens on inside the tailnet.
	ListenPort int `json:"listen_port"`
	// Target is the local destination, literal "127.0.0.1:<port>".
	Target string `json:"target"`
	// Family selects which tailnet address ListenPort binds: "ipv4" (default
	// when empty) or "ipv6". It never selects a host interface.
	Family string `json:"family,omitempty"`
}

// UDPFamily returns the effective family for a forward, applying the default.
func (f UDPForward) UDPFamily() string {
	if f.Family == "" {
		return UDPFamilyIPv4
	}
	return f.Family
}

// SSHD is the loopback-only OpenSSH endpoint the bridge forwards to.
type SSHD struct {
	Listen         string   `json:"listen"` // literal 127.0.0.1:<port>
	OpenSSHDir     string   `json:"openssh_dir"`
	HostKey        string   `json:"host_key"`
	AuthorizedKeys string   `json:"authorized_keys"`
	Log            string   `json:"log"`
	PidFile        string   `json:"pid_file"`
	AllowedKEX     []string `json:"allowed_kex"` // must be subset of ApprovedSSHKEX
}

// BridgePolicy gates every accepted tailnet connection before the local sshd dial.
//
// Policy changes (allowlist/revoke/limits) are applied by restarting the Node;
// there is no hot-reload watcher in this build.
type BridgePolicy struct {
	MaxConnections        int  `json:"max_connections"`
	WhoIsTimeoutSeconds   int  `json:"whois_timeout_seconds"`
	RequireAuthorizedPeer bool `json:"require_authorized_peer"`
	MaxIdleSeconds        int  `json:"max_idle_seconds"`
	PerPeerLimit          int  `json:"per_peer_limit"`
}

// Security holds the P0 post-quantum gates.
type Security struct {
	RequireTailnetClientVersion string   `json:"require_tailnet_client_version"`
	RequirePQWireGuardHandshake bool     `json:"require_pq_wireguard_handshake"`
	RequirePQSSHKEX             bool     `json:"require_pq_ssh_kex"`
	AllowedSSHKEX               []string `json:"allowed_ssh_kex"`
}

// Transport configures the three-tier ladder. The delay machine is a role,
// not a hardcoded host: the current deployment may use Linux "102", but a
// different host is a config/credential change, not a code change.
type Transport struct {
	DelayAddr           string `json:"delay_addr"`           // host:port of the delay control service
	DelayIdentity       string `json:"delay_identity"`       // expected delay machine identity/public-key reference
	NodeIdentity        string `json:"node_identity"`        // canonical OutboundAll node identity used in path reports
	ReportTTLSeconds    int    `json:"report_ttl_seconds"`   // Node path report validity
	DecisionTTLSeconds  int    `json:"decision_ttl_seconds"` // delay path decision validity
	ProbeIntervalSecs   int    `json:"probe_interval_seconds"`
	RequirePathDecision bool   `json:"require_path_decision"` // fail closed when no valid decision exists
}

// Node is the v2 node configuration.
type Node struct {
	Name      string       `json:"name"`
	Tailnet   Tailnet      `json:"tailnet"`
	SSHD      SSHD         `json:"sshd"`
	Bridge    BridgePolicy `json:"bridge"`
	Security  Security     `json:"security"`
	Transport Transport    `json:"transport"`
	Mode      string       `json:"mode"` // persistent|temporary

	// UDPForwards configures optional tailnet-to-loopback UDP datagram
	// forwarding alongside the TCP SSH bridge. It is empty by default, which
	// means no UDP listener is created. Each entry is an explicit mapping;
	// there is no wildcard or remote-target form.
	UDPForwards []UDPForward `json:"udp_forwards,omitempty"`
}

// PeerRule is an application allowlist entry bound to stable peer identity.
type PeerRule struct {
	StableID  string   `json:"stable_id"`
	NodeKey   string   `json:"node_key,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	LoginName string   `json:"login_name,omitempty"`
	Enabled   bool     `json:"enabled"`
}

// Config is the top-level v2 config document.
type Config struct {
	ConfigVersion int        `json:"config_version"`
	DataDir       string     `json:"data_dir"` // platform data dir anchor for relative paths
	Node          Node       `json:"node"`
	Peers         []PeerRule `json:"peers,omitempty"`
}

// Defaults returns the production-safe v2 defaults.
func Defaults(dataDir string) *Config {
	return &Config{
		ConfigVersion: Version,
		DataDir:       dataDir,
		Node: Node{
			Name: "node",
			Tailnet: Tailnet{
				ControlURL:   "",
				StateDir:     filepath.Join(dataDir, "v2", "tsnet-state"),
				ListenAddr:   ":2222",
				Hostname:     "",
				AuthKeyEnv:   "OUTBOUNDALL_TAILNET_AUTHKEY",
				RequireReady: true,
			},
			SSHD: SSHD{
				Listen:         "127.0.0.1:19022",
				OpenSSHDir:     filepath.Join(dataDir, "openssh"),
				HostKey:        filepath.Join(dataDir, "keys", "host_ed25519"),
				AuthorizedKeys: filepath.Join(dataDir, "keys", "authorized_keys"),
				Log:            filepath.Join(dataDir, "logs", "sshd.log"),
				PidFile:        filepath.Join(dataDir, "state", "sshd.pid"),
				AllowedKEX:     append([]string(nil), ApprovedSSHKEX...),
			},
			Bridge: BridgePolicy{
				MaxConnections:        16,
				WhoIsTimeoutSeconds:   3,
				RequireAuthorizedPeer: true,
				MaxIdleSeconds:        300,
				PerPeerLimit:          4,
			},
			Security: Security{
				RequireTailnetClientVersion: MinTailnetClientVersion,
				RequirePQWireGuardHandshake: true,
				RequirePQSSHKEX:             true,
				AllowedSSHKEX:               append([]string(nil), ApprovedSSHKEX...),
			},
			Transport: Transport{
				ReportTTLSeconds:    30,
				DecisionTTLSeconds:  30,
				ProbeIntervalSecs:   5,
				RequirePathDecision: true,
			},
			Mode: "persistent",
		},
	}
}

// Load reads and validates a v2 config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("configv2 %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configv2 %s: %w", path, err)
	}
	return &cfg, nil
}

// Save writes atomically with restrictive permissions (v1 pattern reused).
func Save(path string, cfg *Config) error {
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

// Validate enforces the v2 invariants.
func (c *Config) Validate() error {
	if c.ConfigVersion != Version {
		return fmt.Errorf("%w: got %d", ErrBadVersion, c.ConfigVersion)
	}
	if c.Node.Mode != "persistent" && c.Node.Mode != "temporary" {
		return fmt.Errorf("mode must be persistent or temporary, got %q", c.Node.Mode)
	}

	// SSHD: literal loopback only.
	if err := checkLoopback(c.Node.SSHD.Listen, "sshd.listen"); err != nil {
		return err
	}

	// Tailnet listener: ":<port>" or "127.0.0.1:<port>"; never a public host addr.
	if err := checkTailnetListen(c.Node.Tailnet.ListenAddr); err != nil {
		return err
	}
	if c.Node.Tailnet.ControlURL == "" {
		return fmt.Errorf("tailnet.control_url is required")
	}
	for _, ep := range c.Node.Tailnet.PeerRelayStaticEndpoints {
		if _, err := netip.ParseAddrPort(ep); err != nil {
			return fmt.Errorf("tailnet.peer_relay_static_endpoints: %q: %w", ep, err)
		}
	}

	// P0 PQ gates: hybrid WireGuard + PQ-only SSH KEX are mandatory in
	// production (persistent) mode. Disabling them is not a supported config.
	if c.Node.Mode == "persistent" {
		if !c.Node.Security.RequirePQWireGuardHandshake {
			return fmt.Errorf("security.require_pq_wireguard_handshake must be true in production mode")
		}
		if !c.Node.Security.RequirePQSSHKEX {
			return fmt.Errorf("security.require_pq_ssh_kex must be true in production mode")
		}
	}

	// State directory must be resolvable and stay anchored (defence in depth;
	// the runtime also hardens ACLs). Reject obvious escapes.
	if err := checkStateDir(c.DataDir, c.Node.Tailnet.StateDir); err != nil {
		return err
	}

	// Bridge policy bounds.
	b := c.Node.Bridge
	if b.MaxConnections < 1 || b.MaxConnections > 1024 {
		return fmt.Errorf("%w: max_connections must be 1..1024", ErrBridgePolicy)
	}
	if b.WhoIsTimeoutSeconds < 1 || b.WhoIsTimeoutSeconds > 30 {
		return fmt.Errorf("%w: whois_timeout_seconds must be 1..30", ErrBridgePolicy)
	}
	if b.MaxIdleSeconds < 0 || b.MaxIdleSeconds > 86400 {
		return fmt.Errorf("%w: max_idle_seconds must be 0..86400", ErrBridgePolicy)
	}
	if !b.RequireAuthorizedPeer {
		// Explicit opt-out documented as non-production; still allowed for tests.
	}

	// Optional tailnet-to-loopback UDP forwarding. An empty list (the
	// default) is valid and leaves the feature off.
	if err := checkUDPForwards(c.Node.UDPForwards); err != nil {
		return err
	}

	// Transport: fail-closed path selection is mandatory in production mode.
	t := c.Node.Transport
	if c.Node.Mode == "persistent" {
		if !t.RequirePathDecision {
			return fmt.Errorf("transport.require_path_decision must be true in production mode")
		}
	}
	if t.ReportTTLSeconds < 1 || t.ReportTTLSeconds > 300 {
		return fmt.Errorf("transport.report_ttl_seconds must be 1..300")
	}
	if t.DecisionTTLSeconds < 1 || t.DecisionTTLSeconds > 300 {
		return fmt.Errorf("transport.decision_ttl_seconds must be 1..300")
	}
	if t.ProbeIntervalSecs < 1 || t.ProbeIntervalSecs > 300 {
		return fmt.Errorf("transport.probe_interval_seconds must be 1..300")
	}
	if t.ProbeIntervalSecs >= t.ReportTTLSeconds || t.ProbeIntervalSecs >= t.DecisionTTLSeconds {
		return fmt.Errorf("transport.probe_interval_seconds must be shorter than report and decision TTLs")
	}

	// KEX policy: non-empty, subset of approved, and production defaults true.
	s := c.Node.Security
	if len(s.AllowedSSHKEX) == 0 {
		return ErrEmptyKEX
	}
	approved := map[string]bool{}
	for _, k := range ApprovedSSHKEX {
		approved[k] = true
	}
	for _, k := range s.AllowedSSHKEX {
		if !approved[k] {
			return fmt.Errorf("%w: %q", ErrKEXNotApproved, k)
		}
	}
	same := len(s.AllowedSSHKEX) == len(ApprovedSSHKEX)
	for _, k := range ApprovedSSHKEX {
		found := false
		for _, a := range s.AllowedSSHKEX {
			if a == k {
				found = true
				break
			}
		}
		if !found {
			same = false
		}
	}
	if !same && s.RequirePQSSHKEX {
		return fmt.Errorf("%w: reduced kex list without RequirePQSSHKEX=false", ErrKEXNotApproved)
	}
	if s.RequireTailnetClientVersion != "" {
		if !versionAtLeast(s.RequireTailnetClientVersion, MinTailnetClientVersion) {
			return fmt.Errorf("%w: got %q", ErrBadVersionFloor, s.RequireTailnetClientVersion)
		}
	}
	if c.Node.SSHD.AllowedKEX != nil {
		for _, k := range c.Node.SSHD.AllowedKEX {
			if !approved[k] {
				return fmt.Errorf("%w (sshd): %q", ErrKEXNotApproved, k)
			}
		}
	}
	return nil
}

// checkLoopback requires a literal "127.0.0.1:<digits>" address.
func checkLoopback(addr, field string) error {
	const prefix = "127.0.0.1:"
	if len(addr) <= len(prefix) || addr[:len(prefix)] != prefix {
		return fmt.Errorf("%s: %w: got %q", field, ErrLoopbackRequired, addr)
	}
	port := addr[len(prefix):]
	if port == "" {
		return fmt.Errorf("%s: %w: missing port", field, ErrLoopbackRequired)
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return fmt.Errorf("%s: %w: bad port %q", field, ErrLoopbackRequired, addr)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%s: %w: port out of range", field, ErrBadPort)
	}
	return nil
}

// checkTailnetListen allows ":<port>" (tailnet wildcard) or loopback forms.
// Public, LAN or named-host addresses are rejected: the listener is created
// by tsnet inside the userspace stack, so a host address here is a misconfig.
func checkTailnetListen(addr string) error {
	if addr == "" {
		return fmt.Errorf("tailnet.listen_addr is required")
	}
	if strings.HasPrefix(addr, ":") {
		port := addr[1:]
		if port == "" {
			return fmt.Errorf("%w: tailnet.listen_addr missing port", ErrBadPort)
		}
		for _, r := range port {
			if r < '0' || r > '9' {
				return fmt.Errorf("%w: bad port in %q", ErrBadPort, addr)
			}
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("%w: port out of range in %q", ErrBadPort, addr)
		}
		return nil
	}
	// Strict: only ":<port>" is valid for the tailnet listener. Host binding
	// (including 127.0.0.1) would make it a host OS listener, contradicting
	// the architecture invariant.
	return fmt.Errorf("%w: tailnet.listen_addr must be :<port>, got %q", ErrBadPort, addr)
}

// ValidateUDPForwards checks a UDP forwarding mapping list on its own (same
// rules Config.Validate enforces through checkUDPForwards). The CLI uses it to
// reject bad --udp-forward values without requiring a full valid config.
func ValidateUDPForwards(forwards []UDPForward) error {
	return checkUDPForwards(forwards)
}

// checkUDPForwards validates the optional tailnet-to-loopback UDP mappings.
//
// Rules, all fail-closed:
//   - the listen port is a real port (1..65535);
//   - the target is a literal "127.0.0.1:<port>" — the same rule the SSH bridge
//     uses, so no mapping can address a remote or LAN host;
//   - the family is ipv4 or ipv6 (empty means ipv4);
//   - no two mappings bind the same port and family;
//   - the list length is bounded.
//
// Two mappings may share a target with different listen ports (fan-in to one
// local service is legitimate and not a conflict), and a UDP listen port may
// equal the tailnet TCP port because the two listeners are different protocols.
func checkUDPForwards(forwards []UDPForward) error {
	if len(forwards) == 0 {
		return nil
	}
	if len(forwards) > maxUDPForwards {
		return fmt.Errorf("%w: at most %d mappings, got %d", ErrUDPForwardPolicy, maxUDPForwards, len(forwards))
	}
	seen := map[string]bool{}
	for i, f := range forwards {
		field := fmt.Sprintf("node.udp_forwards[%d]", i)
		if f.ListenPort < 1 || f.ListenPort > 65535 {
			return fmt.Errorf("%w: %s listen_port must be 1..65535, got %d", ErrUDPForwardPolicy, field, f.ListenPort)
		}
		if err := checkLoopback(f.Target, field+".target"); err != nil {
			return err
		}
		switch f.Family {
		case "", UDPFamilyIPv4, UDPFamilyIPv6:
		default:
			return fmt.Errorf("%w: %s family must be %q or %q, got %q",
				ErrUDPForwardPolicy, field, UDPFamilyIPv4, UDPFamilyIPv6, f.Family)
		}
		key := fmt.Sprintf("%d/%s", f.ListenPort, f.UDPFamily())
		if seen[key] {
			return fmt.Errorf("%w: duplicate listen_port %d for family %s",
				ErrUDPForwardPolicy, f.ListenPort, f.UDPFamily())
		}
		seen[key] = true
	}
	return nil
}

// checkStateDir ensures the state dir is anchored under the data dir after
// cleaning. Symlink escapes are caught at runtime by the provider (which
// refuses symlinks on state paths); here we only canonicalize lexically.
func checkStateDir(dataDir, stateDir string) error {
	if dataDir == "" {
		return nil // defaulting path; runtime anchors it
	}
	rel, err := filepath.Rel(dataDir, stateDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStateDirEscape, err)
	}
	if strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: %q escapes data dir %q", ErrStateDirEscape, stateDir, dataDir)
	}
	return nil
}

// versionAtLeast compares dotted version strings (numeric components).
func versionAtLeast(got, want string) bool {
	g := strings.Split(got, ".")
	w := strings.Split(want, ".")
	for i := 0; i < len(w); i++ {
		if i >= len(g) {
			return false
		}
		var gi, wi int
		fmt.Sscanf(g[i], "%d", &gi)
		fmt.Sscanf(w[i], "%d", &wi)
		if gi > wi {
			return true
		}
		if gi < wi {
			return false
		}
	}
	return true
}
