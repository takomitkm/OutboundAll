package runtime

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
	v2tailnet "github.com/takomitkm/outboundall/internal/tailnet/v2"
)

// sshdBin locates a real OpenSSH server usable for lifecycle tests. On
// Windows it copies the complete pinned Win32-OpenSSH package into a
// C:-drive temp dir first: sshd.exe needs its sibling sshd-session.exe and
// must run from a normal directory to bind as a standard user. Elsewhere the
// system sshd is used.
func sshdBin(t *testing.T) (string, string) {
	t.Helper()
	var sshdPath, keygenPath string
	if runtime.GOOS == "windows" {
		src := `S:\apps\llm\agentwork\.tmp\win32-ssh-check\OpenSSH-Win64`
		if _, err := os.Stat(filepath.Join(src, "sshd.exe")); err != nil {
			t.Skipf("portable sshd package not available at %s", src)
		}
		dst := filepath.Join(t.TempDir(), "OpenSSH-Win64")
		if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
			t.Fatalf("copy portable OpenSSH package: %v", err)
		}
		sshdPath = filepath.Join(dst, "sshd.exe")
		keygenPath = `C:\Windows\System32\OpenSSH\ssh-keygen.exe`
	} else {
		sshdPath = "/usr/sbin/sshd"
		keygenPath = "/usr/bin/ssh-keygen"
	}
	if _, err := os.Stat(sshdPath); err != nil {
		t.Skipf("sshd not available at %s", sshdPath)
	}
	if _, err := os.Stat(keygenPath); err != nil {
		t.Skipf("ssh-keygen not available at %s", keygenPath)
	}
	return sshdPath, keygenPath
}

func testConfig(t *testing.T) (*canonical.Config, string) {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	c := canonical.Defaults(dataDir)
	c.Node.Tailnet.ControlURL = "https://hs.example.invalid"
	c.Node.Tailnet.Hostname = "test-node"
	c.Node.Mode = "persistent"
	return c, dataDir
}

func genHostKey(t *testing.T, keygen, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
}

// TestStartFailsClosedOnBadHostKey: a missing host key must fail the sshd
// config test and leave the runtime Failed with no leaked child process.
func TestStartFailsClosedOnBadHostKey(t *testing.T) {
	sshd, _ := sshdBin(t)
	c, _ := testConfig(t)
	c.Node.SSHD.HostKey = filepath.Join(c.DataDir, "keys", "absent_host_key")
	r := &Runtime{cfg: Config{Config: c, SSHdExe: sshd}}
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("start succeeded with a missing host key")
	}
	if got := r.State(); got != StateFailed {
		t.Fatalf("state=%s want failed", got)
	}
	r.mu.Lock()
	child := r.sshd
	r.mu.Unlock()
	if child != nil {
		t.Fatal("sshd child leaked after config failure")
	}
}

// TestSSHDConfigIsPQOnlyAndShellScoped verifies the generated config passes
// `sshd -t`, pins PQ-only KEX, and exposes neither SFTP nor forwarding.
func TestSSHDConfigIsPQOnlyAndShellScoped(t *testing.T) {
	sshd, keygen := sshdBin(t)
	c, dataDir := testConfig(t)
	genHostKey(t, keygen, filepath.Join(dataDir, "keys", "host_ed25519"))
	c.Node.SSHD.HostKey = filepath.Join(dataDir, "keys", "host_ed25519")
	c.Node.SSHD.AuthorizedKeys = filepath.Join(dataDir, "keys", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(c.Node.SSHD.AuthorizedKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Node.SSHD.AuthorizedKeys, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Runtime{cfg: Config{Config: c, SSHdExe: sshd}}
	if err := r.setupDirs(); err != nil {
		t.Fatal(err)
	}
	if err := r.generateAndTestSSHDConfig(); err != nil {
		t.Fatalf("generated config rejected by sshd -t: %v", err)
	}
	raw, err := os.ReadFile(r.sshdConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{
		"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512",
		"ListenAddress 127.0.0.1",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin no",
		"PermitUserRC no",
		"PermitUserEnvironment no",
		"PermitTunnel no",
		"GatewayPorts no",
		"AllowTcpForwarding no",
		"AllowAgentForwarding no",
		"X11Forwarding no",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("generated config missing %q", want)
		}
	}
	for _, forbidden := range []string{"Subsystem sftp", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("generated config must not contain %q", forbidden)
		}
	}
}

// TestRollbackOnTailnetFailure: when the tailnet step fails, the sshd child
// must be terminated and the runtime must end Failed.
func TestRollbackOnTailnetFailure(t *testing.T) {
	sshd, keygen := sshdBin(t)
	c, dataDir := testConfig(t)
	genHostKey(t, keygen, filepath.Join(dataDir, "keys", "host_ed25519"))
	c.Node.SSHD.HostKey = filepath.Join(dataDir, "keys", "host_ed25519")
	c.Node.SSHD.AuthorizedKeys = filepath.Join(dataDir, "keys", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(c.Node.SSHD.AuthorizedKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Node.SSHD.AuthorizedKeys, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	configTested := false
	tailnetCalled := false
	r := &Runtime{cfg: Config{
		Config:              c,
		SSHdExe:             sshd,
		AfterSSHDConfigTest: func() { configTested = true },
		ProviderFactory: func(*canonical.Config, func(string, ...any)) (*v2tailnet.Provider, error) {
			tailnetCalled = true
			return nil, errors.New("injected tailnet failure")
		},
	}}
	if err := r.Start(context.Background()); err == nil {
		t.Fatal("start succeeded despite injected tailnet failure")
	}
	if !configTested {
		t.Fatal("sshd config test did not pass; rollback test did not reach the tailnet step")
	}
	if !tailnetCalled {
		t.Fatal("provider factory not called; rollback test did not exercise the tailnet step")
	}
	if got := r.State(); got != StateFailed {
		t.Fatalf("state=%s want failed", got)
	}
	r.mu.Lock()
	child := r.sshd
	provider := r.provider
	r.mu.Unlock()
	if child != nil {
		t.Fatal("sshd child leaked after tailnet rollback")
	}
	if provider != nil {
		t.Fatal("tailnet provider leaked after rollback")
	}
}

// TestStopIsIdempotent: Stop must converge to Stopped and be safe to repeat.
func TestStopIsIdempotent(t *testing.T) {
	c, _ := testConfig(t)
	r := &Runtime{cfg: Config{Config: c}}
	if err := r.Stop(); err != nil {
		t.Fatalf("first stop: %v", err)
	}
	if err := r.Stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	if got := r.State(); got != StateStopped {
		t.Fatalf("state=%s want stopped", got)
	}
}

// TestSetupDirsAnchoredToDataDir: state dirs are created under the data dir.
func TestSetupDirsAnchoredToDataDir(t *testing.T) {
	c, _ := testConfig(t)
	r := &Runtime{cfg: Config{Config: c}}
	if err := r.setupDirs(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{
		filepath.Join(c.DataDir, "keys"),
		filepath.Join(c.DataDir, "state"),
		filepath.Join(c.DataDir, "logs"),
		c.Node.Tailnet.StateDir,
	} {
		info, err := os.Stat(d)
		if err != nil {
			t.Fatalf("missing dir %s: %v", d, err)
		}
		if !info.IsDir() {
			t.Fatalf("not a directory: %s", d)
		}
	}
	if !strings.HasPrefix(c.Node.Tailnet.StateDir, c.DataDir) {
		t.Fatal("tailnet state dir escapes the data dir")
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// TestStartStopReapsSSHD drives the real sshd child through start -> ready ->
// Stop and asserts Stop succeeds (an intentional kill must not be reported as
// a failure) and the port is closed afterwards.
func TestStartStopReapsSSHD(t *testing.T) {
	sshd, keygen := sshdBin(t)
	c, dataDir := testConfig(t)
	c.Node.SSHD.Listen = freeLoopbackAddr(t)
	genHostKey(t, keygen, filepath.Join(dataDir, "keys", "host_ed25519"))
	c.Node.SSHD.HostKey = filepath.Join(dataDir, "keys", "host_ed25519")
	c.Node.SSHD.AuthorizedKeys = filepath.Join(dataDir, "keys", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(c.Node.SSHD.AuthorizedKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Node.SSHD.AuthorizedKeys, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Runtime{cfg: Config{Config: c, SSHdExe: sshd}}
	if err := r.setupDirs(); err != nil {
		t.Fatal(err)
	}
	if err := r.generateAndTestSSHDConfig(); err != nil {
		t.Fatal(err)
	}
	if err := r.startSSHD(); err != nil {
		t.Fatal(err)
	}
	if !r.waitSSHDReady() {
		t.Fatal("sshd did not become ready")
	}
	r.setState(StateReady)
	if err := r.Stop(); err != nil {
		t.Fatalf("Stop after intentional kill: %v", err)
	}
	if c2, err := net.DialTimeout("tcp", c.Node.SSHD.Listen, 300*time.Millisecond); err == nil {
		c2.Close()
		t.Fatalf("sshd still listening on %s after Stop", c.Node.SSHD.Listen)
	}
}
