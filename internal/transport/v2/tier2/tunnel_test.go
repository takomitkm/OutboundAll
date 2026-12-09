package tier2

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

func TestArgsEnforcePQAndStrictHostKey(t *testing.T) {
	s := Spec{
		SSHExe: "ssh", IdentityKey: "/k", KnownHosts: "/kh",
		Target: "relay@delay", Port: "2222",
		RemoteBind: "127.0.0.1:13401", LocalTarget: "127.0.0.1:19022",
	}
	args, err := s.Args()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-N",
		"-R 127.0.0.1:13401:127.0.0.1:19022",
		"KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512",
		"StrictHostKeyChecking=yes",
		"UserKnownHostsFile=/kh",
		"ExitOnForwardFailure=yes",
		"relay@delay",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %v", want, args)
		}
	}
	if strings.Contains(joined, "accept-new") {
		t.Fatalf("accept-new must never appear: %v", args)
	}
}

func TestArgsRejectNonLoopbackForward(t *testing.T) {
	s := Spec{SSHExe: "ssh", IdentityKey: "/k", KnownHosts: "/kh",
		Target: "relay@delay", RemoteBind: "0.0.0.0:13401", LocalTarget: "127.0.0.1:19022"}
	if _, err := s.Args(); !errors.Is(err, ErrSpec) {
		t.Fatalf("expected ErrSpec, got %v", err)
	}
}

func TestParseKEXLine(t *testing.T) {
	k, ok := parseKEXLine("debug1: kex: algorithm: mlkem768x25519-sha256")
	if !ok || k != "mlkem768x25519-sha256" {
		t.Fatalf("got %q %v", k, ok)
	}
	if _, ok := parseKEXLine("debug1: kex: host key algorithm: ssh-ed25519"); ok {
		t.Fatal("must not treat host key line as KEX")
	}
}

// buildFakeSSH compiles a tiny helper binary that prints a fixed KEX line and
// sleeps, so the process lifecycle is testable on Windows too.
func buildFakeSSH(t *testing.T, kex string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not in PATH")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	prog := "package main\nimport (\"fmt\"; \"os\"; \"time\")\nfunc main() { fmt.Fprintln(os.Stderr, \"debug1: kex: algorithm: " + kex + "\"); time.Sleep(5 * time.Second) }\n"
	if err := os.WriteFile(src, []byte(prog), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "fakessh")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command(goBin, "build", "-o", out, src)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v: %s", err, b)
	}
	return out
}

func TestTunnelStartProbeStop(t *testing.T) {
	ssh := buildFakeSSH(t, "mlkem768x25519-sha256")
	spec := Spec{SSHExe: ssh, IdentityKey: "/k", KnownHosts: "/kh",
		Target: "relay@delay", RemoteBind: "127.0.0.1:13401", LocalTarget: "127.0.0.1:19022"}
	tun, err := New(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer tun.Stop()
	rep := tun.Probe(context.Background())
	if rep.Reachability != tv2.ReachUp {
		t.Fatalf("reachability = %v", rep.Reachability)
	}
	if rep.PQ.Status != tv2.PQPass || rep.PQ.Evidence == "" {
		t.Fatalf("PQ = %+v", rep.PQ)
	}
}

func TestTunnelRejectsClassicalKEX(t *testing.T) {
	ssh := buildFakeSSH(t, "curve25519-sha256")
	spec := Spec{SSHExe: ssh, IdentityKey: "/k", KnownHosts: "/kh",
		Target: "relay@delay", RemoteBind: "127.0.0.1:13401", LocalTarget: "127.0.0.1:19022"}
	tun, err := New(spec)
	if err != nil {
		t.Fatal(err)
	}
	err = tun.Start(context.Background())
	if !errors.Is(err, ErrNoPQKEX) {
		t.Fatalf("expected ErrNoPQKEX, got %v", err)
	}
	tun.Stop()
}

func TestTunnelProbeBeforeStart(t *testing.T) {
	spec := Spec{SSHExe: "ssh", IdentityKey: "/k", KnownHosts: "/kh",
		Target: "relay@delay", RemoteBind: "127.0.0.1:13401", LocalTarget: "127.0.0.1:19022"}
	tun, _ := New(spec)
	rep := tun.Probe(context.Background())
	if rep.Reachability != tv2.ReachDown || rep.ErrorCategory != "tunnel_not_started" {
		t.Fatalf("rep = %+v", rep)
	}
	_ = time.Now
}
