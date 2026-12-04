package v2

import (
	"os/exec"
	"strings"
	"testing"
)

func goodAnchor() Anchor {
	return Anchor{
		NodeID: "node-1", TailnetTarget: "node.tspoc.local", TailnetPort: 2222,
		OSUser: "outboundall", HostKeyFP: "SHA256:abc123", ExpectedPeerID: "42",
		AllowedKEX: []string{"mlkem768x25519-sha256"},
	}
}

func TestBuildSSHArgsForcesPQAndPin(t *testing.T) {
	a := goodAnchor()
	args, err := BuildSSHArgs(a, "/tmp/known_hosts_v2", "node-1", []string{"uname", "-a"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-o KexAlgorithms=mlkem768x25519-sha256",
		"-o StrictHostKeyChecking=yes",
		"-o UserKnownHostsFile=/tmp/known_hosts_v2",
		"-o HostKeyAlias=node-1",
		"-o UpdateHostKeys=no",
		"-o ClearAllForwardings=yes",
		"-o ForwardAgent=no",
		"-o ForwardX11=no",
		"-o ControlMaster=no",
		"-p 2222",
		"-l outboundall",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in argv: %s", want, joined)
		}
	}
	// No classical KEX anywhere in argv.
	for _, bad := range []string{"curve25519-sha256", "ecdh-sha2", "diffie-hellman"} {
		if strings.Contains(joined, bad) {
			t.Errorf("classical KEX %q leaked into argv", bad)
		}
	}
	// Remote command appended verbatim, no shell quoting.
	if args[len(args)-2] != "uname" || args[len(args)-1] != "-a" {
		t.Errorf("remote cmd not appended: %v", args[len(args)-2:])
	}
}

func TestBuildSSHArgsRejects(t *testing.T) {
	cases := map[string]func(*Anchor){
		"no kex":        func(a *Anchor) { a.AllowedKEX = nil },
		"classical kex": func(a *Anchor) { a.AllowedKEX = []string{"curve25519-sha256"} },
		"no pin":        func(a *Anchor) { a.HostKeyFP = "" },
		"bad target":    func(a *Anchor) { a.TailnetTarget = "-oProxyCommand=evil" },
		"space target":  func(a *Anchor) { a.TailnetTarget = "host with space" },
		"bad user":      func(a *Anchor) { a.OSUser = "root;rm -rf /" },
		"bad port":      func(a *Anchor) { a.TailnetPort = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := goodAnchor()
			mutate(&a)
			if _, err := BuildSSHArgs(a, "/tmp/kh", "alias", nil); err == nil {
				t.Fatalf("accepted invalid anchor (%s)", name)
			}
		})
	}
}

func TestSSHTargetIPv6(t *testing.T) {
	a := goodAnchor()
	a.TailnetTarget = "fd7a:115c:a1e0::1"
	got, err := a.SSHTarget()
	if err != nil {
		t.Fatal(err)
	}
	if got != "[fd7a:115c:a1e0::1]:2222" {
		t.Fatalf("ipv6 target=%q", got)
	}
}

func TestKnownHostsLine(t *testing.T) {
	line, err := KnownHostsLine("node-1", "ssh-ed25519", "AAAAC3Nza")
	if err != nil {
		t.Fatal(err)
	}
	if line != "node-1 ssh-ed25519 AAAAC3Nza\n" {
		t.Fatalf("line=%q", line)
	}
	for _, bad := range [][3]string{{"", "ssh-ed25519", "k"}, {"alias", "", "k"}, {"alias", "ssh-ed25519", ""}, {"a b", "t", "k"}} {
		if _, err := KnownHostsLine(bad[0], bad[1], bad[2]); err == nil {
			t.Fatalf("accepted bad known_hosts input %v", bad)
		}
	}
}

func TestPreflightClientRejectsBadBinary(t *testing.T) {
	if err := PreflightClient("/nonexistent/ssh-binary"); err == nil {
		t.Fatal("preflight accepted missing binary")
	}
}

// TestPreflightRealSSH uses the local ssh if present; skips otherwise.
func TestPreflightRealSSH(t *testing.T) {
	path, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not found")
	}
	err = PreflightClient(path)
	if err != nil {
		t.Skipf("local ssh lacks PQ KEX (acceptable on old clients): %v", err)
	}
	t.Logf("ssh %s advertises an approved PQ KEX", path)
}
