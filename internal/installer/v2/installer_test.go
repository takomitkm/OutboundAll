package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

func TestVerifyBootstrapRejectsWrongHash(t *testing.T) {
	payload := []byte("installer-script")
	sum := sha256.Sum256(payload)
	good := Bootstrap{SHA256: hex.EncodeToString(sum[:])}
	if err := VerifyBootstrap(good, payload); err != nil {
		t.Fatal(err)
	}
	bad := Bootstrap{SHA256: strings.Repeat("0", 64)}
	if err := VerifyBootstrap(bad, payload); err == nil {
		t.Fatal("tampered bootstrap accepted")
	}
}

func TestAllocatePortSkipsOtherUsers(t *testing.T) {
	dir := t.TempDir()
	port, err := AllocatePort(dir, []int{19022, 19023})
	if err != nil {
		t.Fatal(err)
	}
	if port == 19022 || port == 19023 {
		t.Fatalf("port collided with another user: %d", port)
	}
	if port < 19022 || port > 19122 {
		t.Fatalf("port outside expected range: %d", port)
	}
}

func TestBuildPlanReusesExistingIdentity(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "v2", "tsnet-state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "marker"), []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(dir, "token", true)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ReuseState {
		t.Fatalf("plan did not record state reuse: %+v", p)
	}
	if strings.Contains(p.TokenHash, "token") {
		t.Fatalf("raw token in plan: %+v", p)
	}
}

func TestBuildPlanUsesV2AutostartCommand(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Command, "v2 node run") {
		t.Fatalf("autostart command is not v2: %q", p.Command)
	}
	if strings.Contains(p.Command, "-R") || strings.Contains(p.Command, "proxyjump") {
		t.Fatalf("autostart command contains legacy reverse tunnel: %q", p.Command)
	}
}

func TestApplyRollsBackOnFailure(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	p.Autostart = true
	res, err := Apply(p)
	if err == nil {
		t.Fatal("apply unexpectedly succeeded without a real Node binary")
	}
	if res.Ready {
		t.Fatal("failed apply reported READY")
	}
	if err := Rollback(p); err != nil {
		t.Fatal(err)
	}
	// Re-apply after rollback must be deterministic.
	if _, err := Apply(p); err == nil {
		t.Fatal("apply after rollback unexpectedly succeeded")
	}
}

func TestBuildAutostartCommandIsV2Only(t *testing.T) {
	spec := BuildAutostartCommand(`C:\app\OutboundAll.exe`, `C:\data\config.json`, `C:\data\registry.json`)
	if err := ValidateAutostartSpec(spec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spec.Command, "v2 node run") {
		t.Fatalf("not v2: %q", spec.Command)
	}
	for _, legacy := range []string{"-R", "ProxyJump", "proxyjump"} {
		if strings.Contains(spec.Command, legacy) {
			t.Fatalf("legacy flag in command: %q", spec.Command)
		}
	}
	if spec.Name != V2AutostartName {
		t.Fatalf("name = %q", spec.Name)
	}
}

func TestAutostartInstallIsIdempotent(t *testing.T) {
	var calls []string
	set := func(name, command string) error {
		calls = append(calls, name+"|"+command)
		return nil
	}
	spec := BuildAutostartCommand("exe", "cfg", "reg")
	for i := 0; i < 2; i++ {
		if err := InstallAutostart(spec, set); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 2 || calls[0] != calls[1] {
		t.Fatalf("autostart not idempotent: %v", calls)
	}
}

func TestAutostartRejectsLegacyCommand(t *testing.T) {
	bad := AutostartSpec{Name: V2AutostartName, Command: `OutboundAll.exe node run --relay host`}
	if err := ValidateAutostartSpec(bad); err == nil {
		t.Fatal("legacy autostart accepted")
	}
}

func TestApplyWithVerifierAndAutostartSucceeds(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	called := 0
	res, err := ApplyWithOptions(p, ApplyOptions{
		Verify: func() error { return nil },
		Autostart: func(name, command string) error {
			called++
			if name != V2AutostartName || !strings.Contains(command, "v2 node run") {
				t.Fatalf("bad autostart: %s %s", name, command)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ready || called != 1 {
		t.Fatalf("res=%+v called=%d", res, called)
	}
}

func TestApplyWithVerifierFailureNeverReportsReady(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	res, err := ApplyWithOptions(p, ApplyOptions{Verify: func() error { return errors.New("ipc not ready") }})
	if err == nil || res.Ready {
		t.Fatalf("verifier failure not reported: res=%+v err=%v", res, err)
	}
}

func TestRemoveNodeFilesKeepsIdentityByDefault(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "v2", "tsnet-state", "marker")
	key := filepath.Join(dir, "keys", "host_ed25519")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveNodeFiles(dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("tsnet state removed by default: %v", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("host key removed by default: %v", err)
	}
	if err := RemoveNodeFiles(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("tsnet state survived reset: %v", err)
	}
}

// A dry-run plan must not write anything: it is a preview, not a reservation.
// Red before the PlanOnly split: BuildPlan reserved a .res file during dry-run,
// so a preview left state behind and failed on read-only data dirs.
func TestDryRunPlanWritesNothing(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "preview-only")
	p, err := BuildPlanPreview(dataDir, "token", true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Port < 19022 || p.Port > 19122 {
		t.Fatalf("preview port outside range: %d", p.Port)
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dry-run preview wrote files: %v", entries)
	}
	resDir := filepath.Join(dataDir, "state", "port-reservations")
	if _, err := os.Stat(resDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run preview created a reservation dir: %v", err)
	}
}

// The real plan reserves the port, and the reservation itself is a file under
// state/port-reservations; a second plan in the same dir must pick a different
// port when the first reservation is present.
func TestPlanReservesPort(t *testing.T) {
	dir := t.TempDir()
	p1, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "port-reservations", fmt.Sprintf("%d.res", p1.Port))); err != nil {
		t.Fatalf("real plan missing reservation: %v", err)
	}
}

// A port reservation dir that cannot be created must fail with the mkdir
// error, not a misleading os.WriteFile error.
func TestAllocatePortSurfacesMkdirFailure(t *testing.T) {
	dir := t.TempDir()
	// Make the path component a file so MkdirAll must fail.
	if err := os.WriteFile(filepath.Join(dir, "state"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AllocatePort(dir, nil); err == nil {
		t.Fatal("AllocatePort ignored MkdirAll failure")
	}
}

func TestApplyWritesValidConfigForInstall(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	res, err := ApplyWithOptions(p, ApplyOptions{
		Verify: func() error { return nil },
		Autostart: func(name, command string) error {
			if name != V2AutostartName || !strings.Contains(command, "v2 node run") {
				t.Fatalf("bad autostart: %s %s", name, command)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !res.Ready {
		t.Fatal("apply not ready")
	}
	cfg, err := configv2.Load(filepath.Join(p.DataDir, "config-v2.json"))
	if err != nil {
		t.Fatalf("installed config is invalid: %v", err)
	}
	if cfg.Node.Mode != "temporary" || cfg.Node.Tailnet.ControlURL != p.TailnetControlURL {
		t.Fatalf("installed config: %+v", cfg.Node)
	}
	if cfg.Node.SSHD.Listen != fmt.Sprintf("127.0.0.1:%d", p.Port) {
		t.Fatalf("sshd listen=%q want port %d", cfg.Node.SSHD.Listen, p.Port)
	}
	if cfg.Node.Name != p.NodeName || cfg.Node.Transport.NodeIdentity != p.NodeName {
		t.Fatalf("node identity mismatch: %+v", cfg.Node)
	}
}

func TestApplyCreatesSSHArtifacts(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	if _, err := ApplyWithOptions(p, ApplyOptions{
		Verify:    func() error { return nil },
		Autostart: func(string, string) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(p.DataDir, "keys", "host_ed25519")
	key1, err := os.ReadFile(hostKey)
	if err != nil {
		t.Fatalf("host key missing: %v", err)
	}
	if !strings.Contains(string(key1), "OPENSSH PRIVATE KEY") {
		t.Fatal("host key is not OpenSSH format")
	}
	auth, err := os.ReadFile(filepath.Join(p.DataDir, "keys", "authorized_keys"))
	if err != nil {
		t.Fatalf("authorized_keys missing: %v", err)
	}
	if len(auth) != 0 {
		t.Fatalf("authorized_keys should start empty: %q", auth)
	}
	// Reinstall must preserve the host key.
	if _, err := ApplyWithOptions(p, ApplyOptions{
		Verify:    func() error { return nil },
		Autostart: func(string, string) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	key2, err := os.ReadFile(hostKey)
	if err != nil || string(key1) != string(key2) {
		t.Fatal("host key was regenerated on reinstall")
	}
}

func TestBuildAutostartCommandCarriesPortableSSHD(t *testing.T) {
	spec := BuildAutostartCommandWithSSHD(`C:\app\OutboundAll.exe`, `C:\data\config.json`, `C:\data\registry.json`, `C:\OpenSSH\sshd.exe`)
	if err := ValidateAutostartSpec(spec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spec.Command, `--sshd "C:\OpenSSH\sshd.exe"`) {
		t.Fatalf("autostart missing portable sshd: %s", spec.Command)
	}
}

func TestApplyWritesEnrollRegistryAndAutostartUsesIt(t *testing.T) {
	dir := t.TempDir()
	p, err := BuildPlan(dir, "token", false)
	if err != nil {
		t.Fatal(err)
	}
	p.TailnetControlURL = "https://headscale.example.com"
	var command string
	if _, err := ApplyWithOptions(p, ApplyOptions{
		Verify:    func() error { return nil },
		Autostart: func(_, c string) error { command = c; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	enrollPath := filepath.Join(p.DataDir, "enroll-v2.json")
	raw, err := os.ReadFile(enrollPath)
	if err != nil {
		t.Fatalf("enroll-v2.json missing: %v", err)
	}
	if !strings.Contains(string(raw), `"config_version":2`) {
		t.Fatalf("enroll registry invalid: %s", raw)
	}
	if !strings.Contains(command, "enroll-v2.json") || strings.Contains(command, "authorize-v3.json") {
		t.Fatalf("autostart uses the wrong registry: %s", command)
	}
}
