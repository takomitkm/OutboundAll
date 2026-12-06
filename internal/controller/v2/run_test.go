package v2

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifySSHResultCategories(t *testing.T) {
	cases := []struct {
		stderr string
		want   ErrorCategory
	}{
		{"Host key verification failed.\r\n", CategoryHostKey},
		{"@@@@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@@@@@", CategoryHostKey},
		{"Unable to negotiate with 100.64.0.12 port 2222: no matching key exchange method found. Their offer: diffie-hellman-group14-sha256", CategoryPQKEX},
		{"Unable to negotiate with 100.64.0.12 port 2222: no matching key exchange method found.", CategoryPQKEX},
		{"user@host: Permission denied (publickey).", CategorySSHAuth},
		{"Received disconnect from 100.64.0.12 port 2222:2: Too many authentication failures", CategorySSHAuth},
		{"kex_exchange_identification: Connection closed by remote host\r\nConnection closed by 100.64.0.12 port 2222", CategoryBridge},
		{"Connection reset by peer", CategoryBridge},
		{"Access denied by tailnet policy", CategoryTailnetPolicy},
		{"ssh: connect to host 100.64.0.12 port 2222: Connection timed out", CategoryNetwork},
		{"ssh: Could not resolve hostname node.tspoc.local: Name or service not known", CategoryNetwork},
		{"some unknown failure", CategoryUnknown},
	}
	for _, tc := range cases {
		err := ClassifySSHResult(tc.stderr, 255, errors.New("exit status 255"))
		var re *RunError
		if !errors.As(err, &re) {
			t.Fatalf("not a RunError: %v", err)
		}
		if re.Category != tc.want {
			t.Errorf("stderr %q => %s, want %s", tc.stderr, re.Category, tc.want)
		}
	}
}

func TestRunErrorExitCodes(t *testing.T) {
	cases := map[ErrorCategory]int{
		CategoryUsage:         2,
		CategoryHostKey:       14,
		CategorySSHAuth:       15,
		CategoryLocal:         21,
		CategoryPreflight:     21,
		CategoryNetwork:       22,
		CategoryTailnetPolicy: 23,
		CategoryBridge:        24,
		CategoryPQKEX:         25,
		CategoryUnknown:       1,
	}
	for cat, want := range cases {
		e := &RunError{Category: cat}
		if got := e.ExitCode(); got != want {
			t.Errorf("%s ExitCode=%d want %d", cat, got, want)
		}
	}
}

func TestBuildSSHArgsOpts(t *testing.T) {
	a := goodAnchor()
	args, err := BuildSSHArgsOpts(a, "/tmp/known_hosts_v2", "node-1", []string{"true"}, BuildOptions{
		ForcePTY:       true,
		ConnectTimeout: 5 * time.Second,
		IdentityFile:   "/keys/controller",
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-t", "-i /keys/controller", "IdentitiesOnly=yes", "ConnectTimeout=5",
		"-o KexAlgorithms=mlkem768x25519-sha256", "-o StrictHostKeyChecking=yes",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, args)
		}
	}
	// ssh takes the port via -p; the destination must be the bare host (not
	// scp-style host:port, which ssh treats as a DNS name).
	if args[len(args)-2] != "node.tspoc.local" {
		t.Fatalf("destination=%q want bare host node.tspoc.local", args[len(args)-2])
	}
	if strings.Contains(joined, "node.tspoc.local:2222") {
		t.Fatalf("argv leaked host:port destination: %v", args)
	}
	// Base argv must not silently gain PTY/timeout behaviour.
	base, err := BuildSSHArgs(a, "/tmp/known_hosts_v2", "node-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(base, " "), "-t") || strings.Contains(strings.Join(base, " "), "ConnectTimeout") {
		t.Errorf("BuildSSHArgs gained options: %v", base)
	}
	// HostKeyAlias defaults to NodeID and falls back to ExpectedPeerID.
	if a.HostKeyAlias() != "node-1" {
		t.Fatalf("alias=%q", a.HostKeyAlias())
	}
	a.NodeID = ""
	if a.HostKeyAlias() != "42" {
		t.Fatalf("fallback alias=%q", a.HostKeyAlias())
	}
}

func TestVerifyKnownHostsPin(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	fp, err := FingerprintFromKeyBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts-v2")
	content := "# pinned by enrollment\nnode-1 ssh-ed25519 " + blob + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyKnownHostsPin(path, "node-1", fp); err != nil {
		t.Fatalf("valid pin rejected: %v", err)
	}
	if err := VerifyKnownHostsPin(path, "node-1", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !errors.Is(err, ErrHostKeyPinMismatch) {
		t.Fatalf("mismatch err=%v", err)
	}
	if err := VerifyKnownHostsPin(path, "other-node", fp); !errors.Is(err, ErrNoHostKeyEntry) {
		t.Fatalf("missing entry err=%v", err)
	}
	if err := VerifyKnownHostsPin(filepath.Join(dir, "absent"), "node-1", fp); !errors.Is(err, ErrNoHostKeyEntry) {
		t.Fatalf("missing file err=%v", err)
	}
}

func TestSessionExecPassesRemoteCommandVerbatim(t *testing.T) {
	a := goodAnchor()
	var got []string
	s := &Session{
		SSHPath:        "/fake/ssh",
		KnownHostsPath: "/tmp/kh",
		RunHook: func(_ context.Context, args []string) error {
			got = append([]string(nil), args...)
			return nil
		},
	}
	remote := "echo hi && whoami | grep -v root"
	if err := s.Exec(context.Background(), a, remote); err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1] != remote {
		t.Fatalf("remote command not passed verbatim: %q", got[len(got)-1])
	}
	// The command must be exactly one argv element after the target; no local
	// shell wrapper tokens.
	if strings.Contains(strings.Join(got, " "), "cmd.exe") || strings.Contains(strings.Join(got, " "), "/bin/sh -c") {
		t.Fatalf("local shell wrapper leaked into argv: %v", got)
	}
}

func TestSessionShellForcesPTY(t *testing.T) {
	a := goodAnchor()
	var got []string
	s := &Session{
		SSHPath:        "/fake/ssh",
		KnownHostsPath: "/tmp/kh",
		RunHook: func(_ context.Context, args []string) error {
			got = append([]string(nil), args...)
			return nil
		},
	}
	if err := s.Shell(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0] != "-t" {
		t.Fatalf("shell argv lacks leading -t: %v", got)
	}
	if got[len(got)-1] != "node.tspoc.local" {
		t.Fatalf("shell target=%q", got[len(got)-1])
	}
}

func TestCheckVersionFloor(t *testing.T) {
	if err := CheckVersionFloor("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2", "9.6"); err == nil {
		t.Fatal("9.5 accepted for floor 9.6")
	}
	if err := CheckVersionFloor("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2", "9.5"); err != nil {
		t.Fatalf("9.5 rejected for floor 9.5: %v", err)
	}
	if err := CheckVersionFloor("OpenSSH_10.3p1, OpenSSL 3.5.0", "9.6"); err != nil {
		t.Fatalf("10.3 rejected for floor 9.6: %v", err)
	}
	if err := CheckVersionFloor("OpenSSH_10.3p1, OpenSSL 3.5.0", ""); err != nil {
		t.Fatalf("empty floor rejected: %v", err)
	}
}

// TestPreflightClientFullRealSSH exercises the real local client. Skips when
// the available ssh lacks an approved PQ KEX (older system clients).
func TestPreflightClientFullRealSSH(t *testing.T) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not found")
	}
	info, err := PreflightClientFull(path)
	if err != nil {
		t.Skipf("local ssh lacks PQ KEX: %v", err)
	}
	if !strings.Contains(info.Version, "OpenSSH") {
		t.Fatalf("version line=%q", info.Version)
	}
	t.Logf("ssh=%s version=%s", info.Path, info.Version)
}

// TestCheckEffectiveClientConfigRealSSH runs `ssh -G` only (no connection).
func TestCheckEffectiveClientConfigRealSSH(t *testing.T) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not found")
	}
	if _, err := PreflightClientFull(path); err != nil {
		t.Skipf("local ssh lacks PQ KEX: %v", err)
	}
	a := goodAnchor()
	kh := filepath.Join(t.TempDir(), "known_hosts-v2")
	if err := os.WriteFile(kh, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckEffectiveClientConfig(path, a, kh); err != nil {
		t.Fatalf("ssh -G rejected strict argv: %v", err)
	}
}

func TestEnsureKnownHostsPinAndPublicKeyLine(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	line := "ssh-ed25519 " + blob + " node@example"
	kt, b64, fp, err := ParsePublicKeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	if kt != "ssh-ed25519" || b64 != blob {
		t.Fatalf("parse: kt=%q b64=%q", kt, b64)
	}
	path := filepath.Join(t.TempDir(), "known_hosts-v2")
	if err := EnsureKnownHostsPin(path, "node-x", kt, b64, fp); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if err := VerifyKnownHostsPin(path, "node-x", fp); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Idempotent.
	if err := EnsureKnownHostsPin(path, "node-x", kt, b64, fp); err != nil {
		t.Fatalf("ensure twice: %v", err)
	}
	// Wrong fingerprint must be refused and must not write a second entry.
	if err := EnsureKnownHostsPin(path, "node-y", kt, b64, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !errors.Is(err, ErrHostKeyPinMismatch) {
		t.Fatalf("wrong fp err=%v", err)
	}
}

func TestRegistryRejectsHostKeyPublicMismatch(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	_, _, fp, _ := ParsePublicKeyLine("ssh-ed25519 " + blob)
	r := &Registry{ConfigVersion: RegistryVersion, Machines: map[string]Machine{
		"n1": {Anchors: []Anchor{{
			NodeID: "id1", TailnetTarget: "node.tspoc.local", TailnetPort: 2222,
			OSUser: "outboundall", HostKeyFP: "SHA256:wrong", HostKeyPublic: "ssh-ed25519 " + blob,
			ExpectedPeerID: "42", AllowedKEX: []string{"mlkem768x25519-sha256"},
		}}},
	}}
	if err := r.Validate(); err == nil {
		t.Fatalf("accepted mismatched host key public (fp=%s)", fp)
	}
	// Matching public key is accepted.
	r.Machines["n1"] = Machine{Anchors: []Anchor{{
		NodeID: "id1", TailnetTarget: "node.tspoc.local", TailnetPort: 2222,
		OSUser: "outboundall", HostKeyFP: fp, HostKeyPublic: "ssh-ed25519 " + blob,
		AllowedKEX: []string{"mlkem768x25519-sha256"},
	}}}
	if err := r.Validate(); err != nil {
		t.Fatalf("matching key rejected: %v", err)
	}
}
