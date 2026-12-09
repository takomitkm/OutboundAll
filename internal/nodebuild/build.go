// Package nodebuild wires the v2 Node's transport control loop from config and
// protected inputs (environment / key files). It never reads a private key
// from config JSON.
package nodebuild

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
	"github.com/takomitkm/outboundall/internal/openssh"
	"github.com/takomitkm/outboundall/internal/platform"
	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
	controlv2 "github.com/takomitkm/outboundall/internal/transport/v2/control"
	"github.com/takomitkm/outboundall/internal/transport/v2/probes"
	"github.com/takomitkm/outboundall/internal/transport/v2/tier2"
)

var (
	ErrNoReportKey = errors.New("nodebuild: report key is required")
	ErrNoDelayKey  = errors.New("nodebuild: delay identity is required")
)

// Inputs holds the protected inputs that must not live in config JSON.
type Inputs struct {
	ReportKeyB64 string // standard-base64 ed25519 private key (env or file)
	DelayKeyB64  string // standard-base64 ed25519 public key of the delay machine
	SSHExe       string // pinned portable ssh.exe path (not PATH)
	IdentityKey  string // path to the Node's SSH report identity key
	KnownHosts   string // dedicated known_hosts with strict host key pinning
	HybridSink   *probes.HybridEvidenceSink

	// Tier2, when non-nil, is started as a warm standby reverse tunnel and its
	// prober is added to the Runner.
	Tier2 *tier2.Spec

	// Tier3RelayAddr, when set, enables the delay-machine application relay
	// prober. It requires the Tier2 tunnel to have a PQPass verdict.
	Tier3RelayAddr string
}

// LoadInputs reads keys from environment variables named in the config. The
// values themselves are never logged or persisted.
func LoadInputs(cfg *canonical.Config) (Inputs, error) {
	in := Inputs{
		ReportKeyB64:   os.Getenv("OUTBOUNDALL_PATH_REPORT_KEY"),
		DelayKeyB64:    cfg.Node.Transport.DelayIdentity,
		SSHExe:         os.Getenv("OUTBOUNDALL_PQ_SSH"),
		IdentityKey:    os.Getenv("OUTBOUNDALL_PATH_SSH_KEY"),
		KnownHosts:     os.Getenv("OUTBOUNDALL_PATH_KNOWN_HOSTS"),
		HybridSink:     probes.NewHybridEvidenceSink(0),
		Tier3RelayAddr: os.Getenv("OUTBOUNDALL_TIER3_RELAY_ADDR"),
	}
	if spec := loadTier2Spec(in); spec != nil {
		in.Tier2 = spec
	}
	return in, nil
}

// loadTier2Spec reads the optional Tier 2 reverse-tunnel settings. It is
// enabled only when both the remote bind and local target are present; partial
// configuration is ignored rather than half-started.
func loadTier2Spec(in Inputs) *tier2.Spec {
	remote := os.Getenv("OUTBOUNDALL_TIER2_REMOTE_BIND")
	local := os.Getenv("OUTBOUNDALL_TIER2_LOCAL_TARGET")
	target := os.Getenv("OUTBOUNDALL_TIER2_TARGET")
	if remote == "" || local == "" || target == "" {
		return nil
	}
	return &tier2.Spec{
		SSHExe:        in.SSHExe,
		IdentityKey:   in.IdentityKey,
		KnownHosts:    in.KnownHosts,
		Target:        target,
		Port:          os.Getenv("OUTBOUNDALL_TIER2_PORT"),
		RemoteBind:    remote,
		LocalTarget:   local,
		KexAlgorithms: openssh.ApprovedPQKEXAlgorithms,
	}
}

// StartTier2 starts the optional Tier 2 reverse tunnel.
func StartTier2(spec *tier2.Spec) (*tier2.Tunnel, error) {
	if spec == nil {
		return nil, nil
	}
	t, err := tier2.New(*spec)
	if err != nil {
		return nil, err
	}
	if err := t.Start(context.Background()); err != nil {
		return nil, err
	}
	return t, nil
}

// BuildRunner constructs the Node transport Runner. Environment variables take
// precedence; delay identity comes from config. Extra probers (for example a
// started Tier 2 tunnel) are added after the Tier 1 prober.
func BuildRunner(cfg *canonical.Config, in Inputs, extra ...tv2.Prober) (*tv2.Runner, error) {
	return buildRunner(cfg, in, openssh.CheckClientPQKEX, extra...)
}

// buildRunner accepts an injected capability check so the PQ gate is testable
// on Windows without shell script shims.
func buildRunner(cfg *canonical.Config, in Inputs, checkKEX func(string) ([]string, error), extra ...tv2.Prober) (*tv2.Runner, error) {
	if cfg == nil {
		return nil, errors.New("nodebuild: nil config")
	}
	reportPriv, err := decodePriv(in.ReportKeyB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoReportKey, err)
	}
	delayPub, err := decodePub(in.DelayKeyB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoDelayKey, err)
	}
	if in.SSHExe == "" || in.IdentityKey == "" || in.KnownHosts == "" {
		return nil, errors.New("nodebuild: OUTBOUNDALL_PQ_SSH, OUTBOUNDALL_PATH_SSH_KEY and OUTBOUNDALL_PATH_KNOWN_HOSTS are required")
	}
	// Capability check: never trust a PATH ssh without PQ KEX.
	if _, err := checkKEX(in.SSHExe); err != nil {
		return nil, err
	}
	manager, err := tv2.NewManager(cfg.Node.Transport.NodeIdentity, delayPub)
	if err != nil {
		return nil, err
	}

	host, port, err := splitDelayAddr(cfg.Node.Transport.DelayAddr)
	if err != nil {
		return nil, err
	}
	channel := &controlv2.SshChannel{
		SSHExe:        in.SSHExe,
		IdentityKey:   in.IdentityKey,
		KnownHosts:    in.KnownHosts,
		Target:        host,
		Port:          port,
		KexAlgorithms: openssh.ApprovedPQKEXAlgorithms,
		DelayPub:      delayPub,
	}
	sink := in.HybridSink
	if sink == nil {
		sink = probes.NewHybridEvidenceSink(0)
	}
	tailnetProbe := probes.NewTailnetProber(
		func(ctx context.Context) (bool, error) { return true, nil },
		sink,
		nil,
	)

	probers := []tv2.Prober{tailnetProbe}
	probers = append(probers, extra...)
	runner, err := tv2.NewRunner(tv2.RunnerConfig{
		NodeID:    cfg.Node.Transport.NodeIdentity,
		ReportKey: reportPriv,
		Probes:    probers,
		Channel:   channel,
		Manager:   manager,
		ReportTTL: time.Duration(cfg.Node.Transport.ReportTTLSeconds) * time.Second,
		Interval:  time.Duration(cfg.Node.Transport.ProbeIntervalSecs) * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return runner, nil
}

func decodePriv(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

func decodePub(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// splitDelayAddr splits "user@host:port" into "user@host" and "port".
func splitDelayAddr(addr string) (string, string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", errors.New("nodebuild: transport.delay_addr is required")
	}
	if i := strings.LastIndex(addr, ":"); i > 0 {
		host, port := addr[:i], addr[i+1:]
		if port == "" {
			return "", "", errors.New("nodebuild: delay_addr has empty port")
		}
		return host, port, nil
	}
	return addr, "22", nil
}

var _ = platform.HardenFile
