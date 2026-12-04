package v2

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/takomitkm/outboundall/internal/platform"
	sshpolicy "github.com/takomitkm/outboundall/internal/sshpolicy/v2"
)

// TestControllerExecEndToEnd is a real local acceptance: it starts a
// Win32-OpenSSH (or system) sshd on 127.0.0.1 with a generated host key and a
// generated client key, pins the host key in a dedicated known_hosts file, and
// runs Session.Exec through the strict PQ-only argv. No tailnet is involved:
// this proves the Controller shell/exec path itself.
func TestControllerExecEndToEnd(t *testing.T) {
	sshdPath, keygen := e2eSSHD(t)
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh client not found")
	}
	if _, err := PreflightClientFull(sshPath); err != nil {
		t.Skipf("local ssh client lacks PQ KEX: %v", err)
	}
	user := os.Getenv("USERNAME")
	if user == "" {
		user = os.Getenv("USER")
	}
	if user == "" {
		t.Skip("cannot determine current user")
	}

	dir := t.TempDir()
	for _, d := range []string{"keys", "state", "logs"} {
		p := filepath.Join(dir, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := platform.HardenDir(p); err != nil {
			t.Fatal(err)
		}
	}
	hostKey := filepath.Join(dir, "keys", "host_ed25519")
	userKey := filepath.Join(dir, "keys", "client_ed25519")
	genKey(t, keygen, hostKey)
	genKey(t, keygen, userKey)

	pub, err := exec.Command(keygen, "-y", "-f", userKey).Output()
	if err != nil {
		t.Fatalf("ssh-keygen -y: %v", err)
	}
	authKeys := filepath.Join(dir, "keys", "authorized_keys")
	if err := os.WriteFile(authKeys, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := platform.HardenFile(authKeys); err != nil {
		t.Fatal(err)
	}

	port := freePort(t)
	cfgPath := filepath.Join(dir, "sshd_config")
	cfg := sshpolicy.GenerateSSHDConfig(sshpolicy.SSHDConfigParams{
		Port:           fmt.Sprint(port),
		HostKey:        hostKey,
		AuthorizedKeys: authKeys,
		PidFile:        filepath.Join(dir, "state", "sshd.pid"),
		AllowUsers:     user,
	})
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sshdPath, "-t", "-f", cfgPath).CombinedOutput(); err != nil {
		t.Fatalf("sshd -t: %v: %s", err, out)
	}
	logPath := filepath.Join(dir, "logs", "sshd.log")
	sshdArgs := []string{"-f", cfgPath, "-E", logPath}
	if runtime.GOOS != "windows" {
		sshdArgs = append([]string{"-D"}, sshdArgs...)
	}
	cmd := exec.Command(sshdPath, sshdArgs...)
	var sshdOut bytes.Buffer
	cmd.Stdout = &sshdOut
	cmd.Stderr = &sshdOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	waitPort(t, "127.0.0.1", port, logPath, &sshdOut)

	hostPub, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(hostPub))
	if len(fields) < 2 {
		t.Fatalf("bad host pub: %q", hostPub)
	}
	fp, err := FingerprintFromKeyBlob(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(dir, "known_hosts-v2")
	line, err := KnownHostsLine("e2e-node", fields[0], fields[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	a := Anchor{
		NodeID: "e2e-node", TailnetTarget: "127.0.0.1", TailnetPort: port,
		OSUser: user, IdentityFile: userKey, HostKeyFP: fp, ExpectedPeerID: "e2e-peer",
		AllowedKEX: append([]string(nil), sshpolicy.AllowedKEX...),
	}
	var stdout, stderr bytes.Buffer
	s := &Session{SSHPath: sshPath, KnownHostsPath: knownHosts, Stdin: nil, Stdout: &stdout, Stderr: &stderr}
	if err := s.Exec(context.Background(), a, "echo V2_CLI_E2E_OK"); err != nil {
		log, _ := os.ReadFile(logPath)
		t.Fatalf("exec failed: %v\nstderr: %s\nsshd log: %s", err, stderr.String(), log)
	}
	if !strings.Contains(stdout.String(), "V2_CLI_E2E_OK") {
		t.Fatalf("missing marker; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Interactive Shell path: force a PTY and feed a command on stdin. This
	// exercises the same strict argv with -t; a real terminal would attach
	// os.Stdin/os.Stdout, here a pipe stands in for CI.
	var shellOut, shellErr bytes.Buffer
	sh := &Session{
		SSHPath: sshPath, KnownHostsPath: knownHosts,
		Stdin:  strings.NewReader("echo V2_CLI_SHELL_E2E_OK\nexit\n"),
		Stdout: &shellOut, Stderr: &shellErr,
	}
	if err := sh.Shell(context.Background(), a); err != nil {
		log, _ := os.ReadFile(logPath)
		t.Fatalf("shell failed: %v\nstderr: %s\nsshd log: %s", err, shellErr.String(), log)
	}
	if !strings.Contains(shellOut.String(), "V2_CLI_SHELL_E2E_OK") {
		t.Fatalf("missing shell marker; stdout=%q stderr=%q", shellOut.String(), shellErr.String())
	}
}

func e2eSSHD(t *testing.T) (sshdPath, keygen string) {
	t.Helper()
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
		keygen = `C:\Windows\System32\OpenSSH\ssh-keygen.exe`
	} else {
		sshdPath = "/usr/sbin/sshd"
		keygen = "/usr/bin/ssh-keygen"
	}
	if _, err := os.Stat(sshdPath); err != nil {
		t.Skipf("sshd not available at %s", sshdPath)
	}
	if _, err := os.Stat(keygen); err != nil {
		t.Skipf("ssh-keygen not available at %s", keygen)
	}
	return sshdPath, keygen
}

func genKey(t *testing.T, keygen, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(keygen, "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitPort(t *testing.T, host string, port int, logPath string, procOut *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 300*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	log, _ := os.ReadFile(logPath)
	out := procOut.String()
	// Win32-OpenSSH's sshd refuses to bind as an ordinary desktop user and may
	// also be blocked by integrity-label ACLs; this is an OS/package limitation
	// of the local test host, not a Controller-path defect. Run this acceptance
	// on a host where sshd can bind (Linux, or an elevated/service context) for
	// the real end-to-end evidence.
	if strings.Contains(out, "Permission denied") &&
		(strings.Contains(out, "Bind to port") || strings.Contains(out, "Couldn't open logfile")) {
		t.Skipf("local sshd cannot run under this desktop user: %s", strings.TrimSpace(out))
	}
	t.Fatalf("sshd did not listen on %s:%d; log=%s proc=%s", host, port, log, out)
}
