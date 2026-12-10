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

	// Tier3RelayAddr, when set, enables the delay-machine application relay
	// prober. Its PQ evidence is the Node's tailnet hybrid handshake with the
	// delay machine; the relay itself is a TCP middlebox.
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
	return in, nil
}

// BuildRunner constructs the Node transport Runner. Environment variables take
// precedence; delay identity comes from config. Extra probers are added after
// the built-in Tier 1 prober.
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
	if in.Tier3RelayAddr != "" {
		probers = append(probers, &probes.Tier3Prober{
			RelayAddr: in.Tier3RelayAddr,
			PQSource:  func(context.Context) tv2.PQVerdict { return sinkVerdict(sink) },
		})
	}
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

func sinkVerdict(s *probes.HybridEvidenceSink) tv2.PQVerdict {
	if s == nil {
		return tv2.PQVerdict{Status: tv2.PQUnverified}
	}
	both, evidence, last := s.Snapshot()
	if both && evidence != "" {
		return tv2.PQVerdict{Status: tv2.PQPass, Evidence: evidence, CheckedAt: last.UTC().Format(time.RFC3339)}
	}
	return tv2.PQVerdict{Status: tv2.PQUnverified}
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
