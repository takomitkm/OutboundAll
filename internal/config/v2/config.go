// Package v2 is a compatibility adapter for the canonical v2 config schema.
//
// The canonical schema and validator live in internal/configv2 (which also
// owns v1->v2 migration). This package keeps the field names used by the
// earlier bridge/provider prototypes and converts to/from the canonical
// type. New code should import internal/configv2 directly.
package v2

import (
	canonical "github.com/takomitkm/outboundall/internal/configv2"
)

const Version = canonical.Version

type Tailnet struct {
	ControlURL               string   `json:"control_url"`
	StateDir                 string   `json:"state_dir"`
	ListenAddress            string   `json:"listen_address"`
	Hostname                 string   `json:"hostname"`
	Tags                     []string `json:"tags,omitempty"`
	PeerRelayPort            uint16   `json:"peer_relay_port,omitempty"`
	PeerRelayStaticEndpoints []string `json:"peer_relay_static_endpoints,omitempty"`
}

type SSHD struct {
	Listen         string `json:"listen"`
	OpenSSHDir     string `json:"openssh_dir"`
	HostKey        string `json:"host_key"`
	AuthorizedKeys string `json:"authorized_keys"`
	Log            string `json:"log"`
	PidFile        string `json:"pid_file"`
}

type Bridge struct {
	MaxConnections        int  `json:"max_connections"`
	WhoIsTimeoutMs        int  `json:"whois_timeout_ms"`
	RequireAuthorizedPeer bool `json:"require_authorized_peer"`
	PerPeerLimit          int  `json:"per_peer_limit"`
	IdleTimeoutMs         int  `json:"idle_timeout_ms"`
}

type Security struct {
	RequireTailnetClientVersion string   `json:"require_tailnet_client_version"`
	RequirePQWireGuardHandshake bool     `json:"require_pq_wireguard_handshake"`
	RequirePQSSHKEX             bool     `json:"require_pq_ssh_kex"`
	AllowedSSHKEX               []string `json:"allowed_ssh_kex"`
	AllowInsecure               bool     `json:"allow_insecure,omitempty"`
}

type Transport struct {
	DelayAddr           string `json:"delay_addr"`
	DelayIdentity       string `json:"delay_identity"`
	NodeIdentity        string `json:"node_identity"`
	ReportTTLSeconds    int    `json:"report_ttl_seconds"`
	DecisionTTLSeconds  int    `json:"decision_ttl_seconds"`
	ProbeIntervalSecs   int    `json:"probe_interval_seconds"`
	RequirePathDecision bool   `json:"require_path_decision"`
}

// UDPForward is the adapter view of one canonical tailnet-to-loopback UDP
// mapping. The fields (and their JSON names) are identical to the canonical
// type, so this is an alias rather than a second definition to keep: the
// canonical validator in internal/configv2 is the single source of truth.
// An empty list means UDP forwarding is off.
type UDPForward = canonical.UDPForward

type PeerRule struct {
	StableID  string   `json:"stable_id"`
	NodeKey   string   `json:"node_key,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	LoginName string   `json:"login_name,omitempty"`
	Enabled   bool     `json:"enabled"`
}

type NodeConfig struct {
	ConfigVersion int        `json:"config_version"`
	Mode          string     `json:"mode"`
	Tailnet       Tailnet    `json:"tailnet"`
	SSHD          SSHD       `json:"sshd"`
	Bridge        Bridge     `json:"bridge"`
	Security      Security   `json:"security"`
	Transport     Transport  `json:"transport"`
	Peers         []PeerRule `json:"peers"`

	// UDPForwards mirrors canonical Node.UDPForwards. Empty (the default)
	// means no UDP listener is created.
	UDPForwards []UDPForward `json:"udp_forwards,omitempty"`
}

// ToCanonical converts the adapter shape into the canonical config.
func (c *NodeConfig) ToCanonical() *canonical.Config {
	return &canonical.Config{
		ConfigVersion: c.ConfigVersion,
		DataDir:       c.Tailnet.StateDir,
		Peers:         toCanonicalPeers(c.Peers),
		Node: canonical.Node{
			Name: c.Tailnet.Hostname,
			Mode: c.Mode,
			Tailnet: canonical.Tailnet{
				ControlURL: c.Tailnet.ControlURL, StateDir: c.Tailnet.StateDir,
				ListenAddr: c.Tailnet.ListenAddress, Hostname: c.Tailnet.Hostname,
				EnrollTags: c.Tailnet.Tags, RequireReady: true,
				PeerRelayPort:            c.Tailnet.PeerRelayPort,
				PeerRelayStaticEndpoints: c.Tailnet.PeerRelayStaticEndpoints,
			},
			SSHD: canonical.SSHD{
				Listen: c.SSHD.Listen, OpenSSHDir: c.SSHD.OpenSSHDir,
				HostKey: c.SSHD.HostKey, AuthorizedKeys: c.SSHD.AuthorizedKeys,
				Log: c.SSHD.Log, PidFile: c.SSHD.PidFile, AllowedKEX: c.Security.AllowedSSHKEX,
			},
			Bridge: canonical.BridgePolicy{
				MaxConnections:        c.Bridge.MaxConnections,
				WhoIsTimeoutSeconds:   c.Bridge.WhoIsTimeoutMs / 1000,
				RequireAuthorizedPeer: c.Bridge.RequireAuthorizedPeer,
				MaxIdleSeconds:        c.Bridge.IdleTimeoutMs / 1000,
				PerPeerLimit:          c.Bridge.PerPeerLimit,
			},
			Security: canonical.Security{
				RequireTailnetClientVersion: c.Security.RequireTailnetClientVersion,
				RequirePQWireGuardHandshake: c.Security.RequirePQWireGuardHandshake,
				RequirePQSSHKEX:             c.Security.RequirePQSSHKEX,
				AllowedSSHKEX:               c.Security.AllowedSSHKEX,
			},
			Transport: canonical.Transport{
				DelayAddr:           c.Transport.DelayAddr,
				DelayIdentity:       c.Transport.DelayIdentity,
				NodeIdentity:        c.Transport.NodeIdentity,
				ReportTTLSeconds:    c.Transport.ReportTTLSeconds,
				DecisionTTLSeconds:  c.Transport.DecisionTTLSeconds,
				ProbeIntervalSecs:   c.Transport.ProbeIntervalSecs,
				RequirePathDecision: c.Transport.RequirePathDecision,
			},
			UDPForwards: copyUDPForwards(c.UDPForwards),
		},
	}
}

// FromCanonical converts a canonical config into the adapter shape.
func FromCanonical(c *canonical.Config) *NodeConfig {
	return &NodeConfig{
		ConfigVersion: c.ConfigVersion,
		Mode:          c.Node.Mode,
		Peers:         fromCanonicalPeers(c.Peers),
		Tailnet: Tailnet{
			ControlURL: c.Node.Tailnet.ControlURL, StateDir: c.Node.Tailnet.StateDir,
			ListenAddress: c.Node.Tailnet.ListenAddr, Hostname: c.Node.Tailnet.Hostname,
			Tags:                     c.Node.Tailnet.EnrollTags,
			PeerRelayPort:            c.Node.Tailnet.PeerRelayPort,
			PeerRelayStaticEndpoints: c.Node.Tailnet.PeerRelayStaticEndpoints,
		},
		SSHD: SSHD{
			Listen: c.Node.SSHD.Listen, OpenSSHDir: c.Node.SSHD.OpenSSHDir,
			HostKey: c.Node.SSHD.HostKey, AuthorizedKeys: c.Node.SSHD.AuthorizedKeys,
			Log: c.Node.SSHD.Log, PidFile: c.Node.SSHD.PidFile,
		},
		Bridge: Bridge{
			MaxConnections:        c.Node.Bridge.MaxConnections,
			WhoIsTimeoutMs:        c.Node.Bridge.WhoIsTimeoutSeconds * 1000,
			RequireAuthorizedPeer: c.Node.Bridge.RequireAuthorizedPeer,
			PerPeerLimit:          c.Node.Bridge.PerPeerLimit,
			IdleTimeoutMs:         c.Node.Bridge.MaxIdleSeconds * 1000,
		},
		Security: Security{
			RequireTailnetClientVersion: c.Node.Security.RequireTailnetClientVersion,
			RequirePQWireGuardHandshake: c.Node.Security.RequirePQWireGuardHandshake,
			RequirePQSSHKEX:             c.Node.Security.RequirePQSSHKEX,
			AllowedSSHKEX:               c.Node.Security.AllowedSSHKEX,
		},
		Transport: Transport{
			DelayAddr:           c.Node.Transport.DelayAddr,
			DelayIdentity:       c.Node.Transport.DelayIdentity,
			NodeIdentity:        c.Node.Transport.NodeIdentity,
			ReportTTLSeconds:    c.Node.Transport.ReportTTLSeconds,
			DecisionTTLSeconds:  c.Node.Transport.DecisionTTLSeconds,
			ProbeIntervalSecs:   c.Node.Transport.ProbeIntervalSecs,
			RequirePathDecision: c.Node.Transport.RequirePathDecision,
		},
		UDPForwards: copyUDPForwards(c.Node.UDPForwards),
	}
}

// copyUDPForwards copies the mapping list so the adapter and canonical views
// never alias the same backing array (the runtime may normalize entries).
func copyUDPForwards(in []UDPForward) []UDPForward {
	if len(in) == 0 {
		return nil
	}
	return append(make([]UDPForward, 0, len(in)), in...)
}

func Defaults() *NodeConfig {
	c := canonical.Defaults("")
	c.Node.Tailnet.ControlURL = "https://headscale.example.invalid"
	c.Node.Tailnet.Hostname = "outboundall-node"
	return FromCanonical(c)
}

func Load(path string) (*NodeConfig, error) {
	c, err := canonical.Load(path)
	if err != nil {
		return nil, err
	}
	return FromCanonical(c), nil
}

func Save(path string, cfg *NodeConfig) error {
	return canonical.Save(path, cfg.ToCanonical())
}

func (c *NodeConfig) Validate() error {
	return c.ToCanonical().Validate()
}

func toCanonicalPeers(in []PeerRule) []canonical.PeerRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]canonical.PeerRule, 0, len(in))
	for _, p := range in {
		out = append(out, canonical.PeerRule{
			StableID: p.StableID, NodeKey: p.NodeKey, Hostname: p.Hostname,
			Tags: p.Tags, LoginName: p.LoginName, Enabled: p.Enabled,
		})
	}
	return out
}

func fromCanonicalPeers(in []canonical.PeerRule) []PeerRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]PeerRule, 0, len(in))
	for _, p := range in {
		out = append(out, PeerRule{
			StableID: p.StableID, NodeKey: p.NodeKey, Hostname: p.Hostname,
			Tags: p.Tags, LoginName: p.LoginName, Enabled: p.Enabled,
		})
	}
	return out
}
