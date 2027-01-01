package installer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

const (
	PortStart = 19022
	PortEnd   = 19122
)

// VerifyBootstrap enforces the one-line installer's hash gate before any
// remote script is executed.
func VerifyBootstrap(b Bootstrap, payload []byte) error {
	if b.SHA256 == "" {
		return errors.New("installer: bootstrap SHA-256 is required")
	}
	sum := sha256.Sum256(payload)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, b.SHA256) {
		return fmt.Errorf("%w: got %s want %s", ErrBadBootstrap, got, b.SHA256)
	}
	return nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// AllocatePort reserves the first free port in [19022,19122] using both
// in-use sockets (best effort via config files) and cross-user reservations.
// It writes a reservation file; use peekPort for a read-only preview.
func AllocatePort(dataDir string, otherUsers []int) (int, error) {
	if dataDir == "" {
		return 0, errors.New("installer: data dir required")
	}
	resDir := filepath.Join(dataDir, "state", "port-reservations")
	if err := os.MkdirAll(resDir, 0o700); err != nil {
		return 0, err
	}
	port, err := peekPort(dataDir, otherUsers)
	if err != nil {
		return 0, err
	}
	if port == 0 {
		return 0, errors.New("installer: no free SSHD port in range")
	}
	res := filepath.Join(resDir, fmt.Sprintf("%d.res", port))
	if err := os.WriteFile(res, []byte("reserved\n"), 0o600); err != nil {
		return 0, err
	}
	return port, nil
}

// peekPort picks the first port whose reservation file is absent, without
// writing anything (read-only preview). Returns 0 when the range is exhausted.
func peekPort(dataDir string, otherUsers []int) (int, error) {
	if dataDir == "" {
		return 0, errors.New("installer: data dir required")
	}
	used := map[int]bool{}
	for _, p := range otherUsers {
		used[p] = true
	}
	resDir := filepath.Join(dataDir, "state", "port-reservations")
	entries, err := os.ReadDir(resDir)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	for _, e := range entries {
		if n, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".res")); err == nil {
			used[n] = true
		}
	}
	for p := PortStart; p <= PortEnd; p++ {
		if used[p] {
			continue
		}
		return p, nil
	}
	return 0, nil
}

// BuildPlan resolves an idempotent installation plan and reserves the port.
// Raw enrollment tokens are hashed immediately; the only secret shown to the
// user is the one-time token itself during invite creation.
func BuildPlan(dataDir, token string, reuse bool) (Plan, error) {
	return buildPlan(dataDir, token, reuse, true)
}

// BuildPlanPreview resolves the same plan without writing anything: dry-run
// must not reserve ports or create directories. The preview may race with a
// concurrent installer for the same port; real installs re-reserve in
// AllocatePort.
func BuildPlanPreview(dataDir, token string, reuse bool) (Plan, error) {
	return buildPlan(dataDir, token, reuse, false)
}

func buildPlan(dataDir, token string, reuse, reserve bool) (Plan, error) {
	if dataDir == "" || token == "" {
		return Plan{}, errors.New("installer: data dir and token required")
	}
	statePath := filepath.Join(dataDir, "v2", "tsnet-state")
	_, statErr := os.Stat(statePath)
	reuseState := reuse && statErr == nil
	var port int
	var err error
	if reserve {
		port, err = AllocatePort(dataDir, nil)
	} else {
		port, err = peekPort(dataDir, nil)
	}
	if err != nil {
		return Plan{}, err
	}
	if port == 0 {
		return Plan{}, errors.New("installer: no free SSHD port in range")
	}
	exe, _ := os.Executable()
	configPath := filepath.Join(dataDir, "config-v2.json")
	registryPath := filepath.Join(dataDir, "enroll-v2.json")
	p := Plan{
		DataDir: dataDir, Port: port,
		NodeName:  fmt.Sprintf("A-%s", filepath.Base(dataDir)),
		TokenHash: tokenHash(token),
		Command:   BuildAutostartCommandWithSSHD(exe, configPath, registryPath, "").Command,
		Autostart: true, ReuseState: reuseState, Exe: exe,
	}
	return p, nil
}

// ApplyOptions injects runtime verification and autostart installation.
type ApplyOptions struct {
	Verify    func() error
	Autostart AutostartSetter
}

// Apply writes the local installation artifacts. A fully verified READY is
// only returned after the runtime verification hook succeeds.
func Apply(p Plan) (Result, error) {
	return ApplyWithOptions(p, ApplyOptions{})
}

func ApplyWithOptions(p Plan, opts ApplyOptions) (Result, error) {
	paths := []string{
		filepath.Join(p.DataDir, "v2", "tsnet-state"),
		filepath.Join(p.DataDir, "keys"),
		filepath.Join(p.DataDir, "logs"),
		filepath.Join(p.DataDir, "state"),
	}
	for _, dir := range paths {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Result{}, err
		}
	}
	cfg := configv2.Defaults(p.DataDir)
	cfg.Node.Name = p.NodeName
	cfg.Node.Mode = "temporary"
	cfg.Node.Tailnet.ControlURL = p.TailnetControlURL
	cfg.Node.Tailnet.Hostname = p.NodeName
	cfg.Node.Tailnet.PeerRelayPort = p.PeerRelayPort
	cfg.Node.Tailnet.PeerRelayStaticEndpoints = append([]string(nil), p.PeerRelayStaticEndpoints...)
	cfg.Node.UDPForwards = append([]configv2.UDPForward(nil), p.UDPForwards...)
	cfg.Node.SSHD.Listen = fmt.Sprintf("127.0.0.1:%d", p.Port)
	cfg.Node.Transport.NodeIdentity = p.NodeName
	cfg.Node.Transport.RequirePathDecision = false
	if err := configv2.Save(filepath.Join(p.DataDir, "config-v2.json"), cfg); err != nil {
		return Result{}, fmt.Errorf("installer: write config: %w", err)
	}
	enrollPath := filepath.Join(p.DataDir, "enroll-v2.json")
	enrollBody := []byte(`{"config_version":2,"min_peer_capability_version":152,"nodes":{},"peers":{}}`)
	if err := writeInstallerFile(enrollPath, enrollBody); err != nil {
		return Result{}, err
	}
	if err := ensureSSHArtifacts(p.DataDir); err != nil {
		return Result{}, err
	}
	if err := os.WriteFile(filepath.Join(p.DataDir, "enroll.token.sha256"), []byte(p.TokenHash+"\n"), 0o600); err != nil {
		return Result{}, err
	}
	if opts.Verify == nil {
		return Result{Ready: false}, errors.New("installer: runtime verification hook not configured")
	}
	if err := opts.Verify(); err != nil {
		return Result{Ready: false}, fmt.Errorf("installer: runtime verification failed: %w", err)
	}
	if p.Autostart {
		setter := opts.Autostart
		if setter == nil {
			var err error
			setter, err = PlatformAutostartSetter()
			if err != nil {
				return Result{Ready: false}, err
			}
		}
		spec := BuildAutostartCommandWithSSHD(p.Exe, filepath.Join(p.DataDir, "config-v2.json"), filepath.Join(p.DataDir, "enroll-v2.json"), p.SSHDExe)
		if err := InstallAutostart(spec, setter); err != nil {
			return Result{Ready: false}, err
		}
	}
	return Result{Ready: true}, nil
}

// ensureSSHArtifacts creates the Node host key and an empty authorized_keys
// file when absent. Reinstall preserves existing identity and user keys.
func ensureSSHArtifacts(dataDir string) error {
	keysDir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return fmt.Errorf("installer: keys dir: %w", err)
	}
	hostKey := filepath.Join(keysDir, "host_ed25519")
	if _, err := os.Stat(hostKey); errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return fmt.Errorf("installer: generate host key: %w", gerr)
		}
		block, merr := ssh.MarshalPrivateKey(priv, "")
		if merr != nil {
			return fmt.Errorf("installer: marshal host key: %w", merr)
		}
		if err := writeInstallerFile(hostKey, pem.EncodeToMemory(block)); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("installer: stat host key: %w", err)
	}
	authKeys := filepath.Join(keysDir, "authorized_keys")
	if _, err := os.Stat(authKeys); errors.Is(err, os.ErrNotExist) {
		if err := writeInstallerFile(authKeys, []byte{}); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("installer: stat authorized_keys: %w", err)
	}
	return nil
}

func writeInstallerFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".installer-*")
	if err != nil {
		return fmt.Errorf("installer: temp %s: %w", path, err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("installer: chmod %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("installer: close %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("installer: install %s: %w", path, err)
	}
	return nil
}

// Rollback removes only the artifacts created by this plan. It never deletes
// tsnet state or host keys unless explicitly marked for reset.
func Rollback(p Plan) error {
	// Remove the reservation this plan created; leave identity/config intact
	// so reinstall can reuse them.
	res := filepath.Join(p.DataDir, "state", "port-reservations", fmt.Sprintf("%d.res", p.Port))
	if err := os.Remove(res); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
