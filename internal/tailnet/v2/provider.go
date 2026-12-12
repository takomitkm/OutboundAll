// Package v2 provides the tsnet.Server lifecycle for the OutboundAll v2 Node.
//
// One Node process owns one tsnet.Server. The provider keeps Tailscale
// identity material in an isolated, protected state directory and exposes
// only the minimum status needed by the bridge. It does not configure system
// networking (no TUN, routes, DNS, or system services). By default it opens no
// host listeners either; the sole exception is the opt-in native Peer Relay
// server (peer_relay_port), which binds a host UDP socket so peers can reach
// it. The SSH service is never exposed by that socket: the relay forwards
// end-to-end-encrypted WireGuard packets, and the bridge still authorizes
// every tailnet connection before dialing the loopback sshd.
package v2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	cfgv2 "github.com/takomitkm/outboundall/internal/config/v2"
	identityv2 "github.com/takomitkm/outboundall/internal/identity/v2"
	"github.com/takomitkm/outboundall/internal/platform"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	_ "tailscale.com/feature/relayserver" // register Tailscale's native UDP Peer Relay server extension
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	relaystatus "tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

var (
	ErrNotStarted       = errors.New("tailnet: provider not started")
	ErrStateDirPath     = errors.New("tailnet: unsafe state dir")
	ErrIdentityMismatch = errors.New("tailnet: node identity mismatch")
)

// Provider owns one tsnet.Server instance.
type Provider struct {
	mu       sync.Mutex
	server   *tsnet.Server
	cfg      *cfgv2.NodeConfig
	stateDir string
	started  bool
	closed   bool
	logf     func(string, ...any)
}

// New creates a provider. It does not start the tailnet node.
func New(cfg *cfgv2.NodeConfig) (*Provider, error) {
	if cfg == nil {
		return nil, errors.New("tailnet: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("tailnet: config: %w", err)
	}
	dir := cfg.Tailnet.StateDir
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%w: must be absolute: %q", ErrStateDirPath, dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tailnet: mkdir state: %w", err)
	}
	// Restrictive ACL on the state directory itself (not just its files).
	if err := platform.HardenFile(dir); err != nil {
		return nil, fmt.Errorf("tailnet: harden state dir: %w", err)
	}
	return &Provider{cfg: cfg, stateDir: dir}, nil
}

// NewWithLogf is like New but routes tsnet logs to logf instead of discarding
// them. Used by acceptance tests to capture hybrid-handshake evidence.
func NewWithLogf(cfg *cfgv2.NodeConfig, logf func(string, ...any)) (*Provider, error) {
	p, err := New(cfg)
	if err != nil {
		return nil, err
	}
	p.logf = logf
	return p, nil
}

// Start initializes and brings up the tsnet node. It is idempotent.
// The enrollment secret (if any) is supplied by the caller via s.AuthKey from
// a short-lived environment/pipe; the provider never logs or stores it.
func (p *Provider) Start(ctx context.Context, authKey string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("tailnet: provider closed")
	}
	if p.started {
		return nil
	}
	s := &tsnet.Server{
		Hostname:   p.cfg.Tailnet.Hostname,
		ControlURL: p.cfg.Tailnet.ControlURL,
		Dir:        p.stateDir,
		AuthKey:    authKey, // short-lived; never retained by the provider
		Logf:       p.logfOrNoop(),
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("tailnet: start: %w", err)
	}
	status, err := s.Up(ctx)
	if err != nil {
		s.Close()
		return fmt.Errorf("tailnet: up: %w", err)
	}
	if len(status.TailscaleIPs) == 0 {
		s.Close()
		return errors.New("tailnet: up returned no tailnet IP")
	}
	if err := configurePeerRelay(ctx, s, &p.cfg.Tailnet); err != nil {
		s.Close()
		return err
	}
	p.server = s
	p.started = true
	return nil
}

// configurePeerRelay makes the node's Peer Relay server state match the
// config. It only sets ipn.Prefs; Tailscale handles endpoint advertisement,
// discovery, capability checks, relaying, and path selection. Direct UDP and
// DERP stay enabled and keep their native priority.
//
// Config is authoritative: a zero port always clears a previously persisted
// relay preference (tsnet state survives restarts), so disabling the relay in
// config actually disables it rather than leaving a stale pref enabled.
func configurePeerRelay(ctx context.Context, s *tsnet.Server, tn *cfgv2.Tailnet) error {
	lc, err := s.LocalClient()
	if err != nil {
		return fmt.Errorf("tailnet: peer relay local client: %w", err)
	}
	mp := &ipn.MaskedPrefs{RelayServerPortSet: true}
	if tn.PeerRelayPort != 0 {
		port := tn.PeerRelayPort
		mp.Prefs.RelayServerPort = &port
	} // else RelayServerPort stays nil: RelayServerPortSet clears any stored pref.
	// Static endpoints are always set from config: an empty list clears any
	// persisted endpoints, whether the relay is enabled or disabled.
	mp.RelayServerStaticEndpointsSet = true
	if len(tn.PeerRelayStaticEndpoints) > 0 {
		eps := make([]netip.AddrPort, 0, len(tn.PeerRelayStaticEndpoints))
		for _, raw := range tn.PeerRelayStaticEndpoints {
			ap, err := netip.ParseAddrPort(raw)
			if err != nil {
				return fmt.Errorf("tailnet: peer relay endpoint %q: %w", raw, err)
			}
			eps = append(eps, ap)
		}
		mp.Prefs.RelayServerStaticEndpoints = eps
	}
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return fmt.Errorf("tailnet: configure peer relay: %w", err)
	}
	return nil
}

func (p *Provider) logfOrNoop() func(string, ...any) {
	if p.logf != nil {
		return p.logf
	}
	return func(string, ...any) {}
}

// Listen creates a tailnet-only listener. It must not be a host OS listener.
func (p *Provider) Listen(network, addr string) (net.Listener, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.server == nil {
		return nil, ErrNotStarted
	}
	if network != "tcp" {
		return nil, fmt.Errorf("tailnet: unsupported network %q", network)
	}
	return p.server.Listen(network, addr)
}

// Status returns the minimal tailnet identity/address facts needed by the app.
func (p *Provider) Status(ctx context.Context) (Status, error) {
	p.mu.Lock()
	s := p.server
	p.mu.Unlock()
	if s == nil {
		return Status{}, ErrNotStarted
	}
	st, err := s.Up(ctx) // cheap once running
	if err != nil {
		return Status{}, fmt.Errorf("tailnet: status: %w", err)
	}
	out := Status{
		BackendState: string(st.BackendState),
		IPs:          make([]string, 0, len(st.TailscaleIPs)),
	}
	for _, ip := range st.TailscaleIPs {
		out.IPs = append(out.IPs, ip.String())
	}
	if st.Self != nil {
		out.Hostname = st.Self.HostName
		// Self status exposes the node public key but no stable ID. Keep the
		// semantics explicit: NodeKey is the key; StableID stays empty here
		// rather than pretending the key is a stable ID.
		out.NodeKey = st.Self.PublicKey.String()
	}
	return out, nil
}

// LocalClient returns the public tsnet local client for WhoIs. Callers must
// not use it to modify node state.
func (p *Provider) LocalClient() (*local.Client, error) {
	p.mu.Lock()
	s := p.server
	p.mu.Unlock()
	if s == nil {
		return nil, ErrNotStarted
	}
	return s.LocalClient()
}

// PathType is the transport class Tailscale is actually using for a peer.
// Values are reported from runtime state, never inferred from ping success.
type PathType string

const (
	PathDirect    PathType = "direct"
	PathPeerRelay PathType = "peer-relay"
	PathDERP      PathType = "derp"
	PathNone      PathType = "none"
)

// PathState is the observed state of one peer's transport path.
type PathState struct {
	Type      PathType
	Endpoint  string // direct address, relay ip:port:vni, or DERP region code
	PeerRelay string // raw ipnstate PeerStatus.PeerRelay value, when set
	Relay     string // raw DERP region code, when set
}

// PeerPaths reads Tailscale's own per-peer connection state. Selection order is
// direct > peer-relay > DERP, mirroring magicsock: CurAddr means a direct
// endpoint was established; PeerRelay means a Geneve-encapsulated UDP relay
// path; Relay alone means DERP. A node serving as a relay for traffic bound to
// itself is reported as peer-relay like any other relay path.
func (p *Provider) PeerPaths(ctx context.Context) (map[string]PathState, error) {
	lc, err := p.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("tailnet: status: %w", err)
	}
	out := make(map[string]PathState, len(st.Peer))
	for nodeKey, ps := range st.Peer {
		out[nodeKey.String()] = classifyPeerPath(ps)
	}
	return out, nil
}

// classifyPeerPath maps a single ipnstate peer status to the observed path.
// Direct wins over relay, which wins over DERP, matching magicsock's
// bestAddr/bestDERP selection rather than assuming ping success implies direct.
func classifyPeerPath(ps *ipnstate.PeerStatus) PathState {
	state := PathState{Type: PathNone}
	if ps == nil {
		return state
	}
	state.PeerRelay, state.Relay = ps.PeerRelay, ps.Relay
	switch {
	case ps.CurAddr != "":
		state.Type, state.Endpoint = PathDirect, ps.CurAddr
	case ps.PeerRelay != "":
		state.Type, state.Endpoint = PathPeerRelay, ps.PeerRelay
	case ps.Relay != "":
		state.Type, state.Endpoint = PathDERP, ps.Relay
	}
	return state
}

// RelayPrefsState is the effective Peer Relay preference state as reported by
// Tailscale's LocalAPI. Used for config-authoritative transition tests.
type RelayPrefsState struct {
	Port      uint16
	Endpoints []netip.AddrPort
}

// RelayPrefs reads the effective Peer Relay preferences from LocalAPI.
func (p *Provider) RelayPrefs(ctx context.Context) (RelayPrefsState, error) {
	lc, err := p.LocalClient()
	if err != nil {
		return RelayPrefsState{}, err
	}
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return RelayPrefsState{}, fmt.Errorf("tailnet: get prefs: %w", err)
	}
	out := RelayPrefsState{Endpoints: append([]netip.AddrPort(nil), prefs.RelayServerStaticEndpoints...)}
	if prefs.RelayServerPort != nil {
		out.Port = *prefs.RelayServerPort
	}
	return out, nil
}

// RelayServerSessions reports the native Tailscale peer relay server status.
// It returns an error if the relay-server feature was not linked into the build.
func (p *Provider) RelayServerSessions(ctx context.Context) (*relaystatus.ServerStatus, error) {
	lc, err := p.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.DebugPeerRelaySessions(ctx)
	if err != nil {
		return nil, fmt.Errorf("tailnet: peer relay sessions: %w", err)
	}
	return st, nil
}

// Close stops the provider and releases all tailnet resources.
func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.server == nil {
		return nil
	}
	err := p.server.Close()
	p.server = nil
	p.started = false
	return err
}

// Status is the minimal public status view.
type Status struct {
	BackendState string
	Hostname     string
	StableID     string // canonical Tailscale stable/node ID (NOT the node key)
	NodeKey      string // node public key, kept separate from StableID
	IPs          []string
}

// VerifyIdentity checks that the resolved node identity matches the expected
// application node identity recorded during enrollment.
func VerifyIdentity(actual Status, expected identityv2.OutboundAllNodeIdentity) error {
	// Prefer stable ID when both sides have it; otherwise compare node key so
	// the two identity domains are never confused.
	actualID := actual.StableID
	if actualID == "" {
		actualID = actual.NodeKey
	}
	if actualID == "" || actualID != expected.ID {
		return fmt.Errorf("%w: actual=%q expected=%q", ErrIdentityMismatch, actualID, expected.ID)
	}
	return nil
}

// ResolvePeer resolves a remote tailnet address to a typed peer identity.
// It fails closed on any incomplete result.
func ResolvePeer(ctx context.Context, lc *local.Client, remoteAddr string) (identityv2.TailnetPeerIdentity, error) {
	resp, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return identityv2.TailnetPeerIdentity{}, fmt.Errorf("tailnet: whois: %w", err)
	}
	return identityFromWhoIs(resp)
}

// identityFromWhoIs converts a WhoIs response into the typed identity used by
// the bridge. Missing node or stable ID is a hard failure.
func identityFromWhoIs(resp *apitype.WhoIsResponse) (identityv2.TailnetPeerIdentity, error) {
	if resp == nil || resp.Node == nil {
		return identityv2.TailnetPeerIdentity{}, errors.New("tailnet: whois returned no node")
	}
	node := resp.Node
	stable, err := identityv2.CanonicalNodeID(string(node.StableID), uint64(node.ID))
	if err != nil {
		return identityv2.TailnetPeerIdentity{}, fmt.Errorf("tailnet: whois: %w", err)
	}
	if node.Key.String() == "" {
		return identityv2.TailnetPeerIdentity{}, errors.New("tailnet: whois returned no node key")
	}
	login := ""
	userID := ""
	if resp.UserProfile != nil {
		login = resp.UserProfile.LoginName
		userID = fmt.Sprintf("%d", int64(resp.UserProfile.ID))
	}
	return identityv2.TailnetPeerIdentity{
		StableID:   stable,
		NodeKey:    node.Key.String(),
		UserID:     userID,
		Login:      login,
		CapVersion: int(node.Cap),
	}, nil
}

// tailcfg import used to keep the Node view explicit in docs/tests.
var _ tailcfg.Node
