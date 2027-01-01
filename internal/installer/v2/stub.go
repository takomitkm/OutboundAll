package installer

import (
	"errors"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

var (
	ErrNotImplemented = errors.New("installer: not implemented")
	ErrBadBootstrap   = errors.New("installer: bootstrap hash mismatch")
)

type Bootstrap struct {
	URL    string
	SHA256 string
}

type Plan struct {
	DataDir           string
	Port              int
	NodeName          string
	TokenHash         string
	Command           string
	Autostart         bool
	ReuseState        bool
	Exe               string
	AuthKeyEnv        string // name of the env var carrying the key, never the key itself
	TailnetControlURL string // tsnet control URL written into config-v2.json
	SSHDExe           string // optional portable OpenSSH sshd (system sshd may lack PQ KEX)

	// PeerRelayPort enables the native Tailscale Peer Relay server when
	// nonzero (0 = disabled, the default). PeerRelayStaticEndpoints are
	// optional extra relay endpoints advertised to peers.
	PeerRelayPort            uint16
	PeerRelayStaticEndpoints []string

	// UDPForwards are optional explicit tailnet-to-loopback UDP mappings
	// persisted into config-v2.json at install time. Empty means off.
	UDPForwards []configv2.UDPForward
}

type Result struct {
	Ready      bool
	RolledBack bool
}

type Installer struct{}
