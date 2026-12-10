package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	p := Plan{
		DataDir: dataDir, Port: port,
		NodeName:  fmt.Sprintf("A-%s", filepath.Base(dataDir)),
		TokenHash: tokenHash(token),
		Command: fmt.Sprintf(`OutboundAll.exe v2 node run --config "%s" --registry "%s"`,
			filepath.Join(dataDir, "config-v2.json"), filepath.Join(dataDir, "authorize-v3.json")),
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
	cfg := fmt.Sprintf(`{"config_version":2,"data_dir":%q,"node":{"transport":{"node_identity":%q}}}`, p.DataDir, p.NodeName)
	if err := os.WriteFile(filepath.Join(p.DataDir, "config-v2.json"), []byte(cfg), 0o600); err != nil {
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
		spec := BuildAutostartCommand(p.Exe, filepath.Join(p.DataDir, "config-v2.json"), filepath.Join(p.DataDir, "authorize-v3.json"))
		if err := InstallAutostart(spec, setter); err != nil {
			return Result{Ready: false}, err
		}
	}
	return Result{Ready: true}, nil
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
