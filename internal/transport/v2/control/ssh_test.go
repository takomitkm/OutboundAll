package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tv2 "github.com/takomitkm/outboundall/internal/transport/v2"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	npub, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpub, dpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return npub, npriv, dpub, dpriv
}

func TestArgsEnforcePQKEXAndStrictHostKey(t *testing.T) {
	c := &SshChannel{
		SSHExe:      "ssh.exe",
		IdentityKey: "/keys/node_report_ed25519",
		KnownHosts:  "/keys/known_hosts",
		Target:      "relay@delay",
		Port:        "2222",
	}
	args, err := c.Args()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-T",
		"-p 2222",
		"KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512",
		"StrictHostKeyChecking=yes",
		"UserKnownHostsFile=/keys/known_hosts",
		"BatchMode=yes",
		"PasswordAuthentication=no",
		"relay@delay",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args missing %q: %v", want, args)
		}
	}
	if strings.Contains(joined, "accept-new") {
		t.Fatalf("accept-new must never appear: %v", args)
	}
	for _, bad := range []string{"curve25519", "ecdh-sha2-nistp256", "diffie-hellman"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("classical KEX %q present: %v", bad, args)
		}
	}
}

func TestArgsRequireConfig(t *testing.T) {
	c := &SshChannel{}
	if _, err := c.Args(); !errors.Is(err, ErrChannelConfig) {
		t.Fatalf("expected ErrChannelConfig, got %v", err)
	}
}

func signedReport(t *testing.T, nodePub ed25519.PublicKey, nodePriv ed25519.PrivateKey, seq uint64, tier tv2.Tier, pq tv2.PQStatus) tv2.PathReport {
	t.Helper()
	now := time.Now().UTC()
	r, err := tv2.NewReport("node-1", seq, now, time.Minute, []tv2.TierReport{
		{Tier: tier, Reachability: tv2.ReachUp, PQ: tv2.PQVerdict{Status: pq, Evidence: "kex: algorithm: mlkem768x25519-sha256"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(nodePriv); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHandlerRoundTrip(t *testing.T) {
	npub, npriv, _, dpriv := keys(t)
	dm, err := tv2.NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Delay: dm, TTL: time.Minute}

	report := signedReport(t, npub, npriv, 1, tv2.TierTailnet, tv2.PQPass)
	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.HandleLine(line)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != "" {
		t.Fatalf("handler error: %s", resp.Error)
	}
	if resp.Decision == nil {
		t.Fatal("nil decision")
	}
	if resp.Decision.Selected != tv2.TierTailnet {
		t.Fatalf("selected %v", resp.Decision.Selected)
	}
	if resp.Decision.PQ.Status != tv2.PQPass {
		t.Fatalf("decision PQ = %v", resp.Decision.PQ.Status)
	}
}

func TestHandlerRejectsUnregisteredNode(t *testing.T) {
	_, npriv, _, dpriv := keys(t)
	dm, err := tv2.NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Delay: dm, TTL: time.Minute}
	report := signedReport(t, nil, npriv, 1, tv2.TierTailnet, tv2.PQPass)
	line, _ := json.Marshal(report)
	out, err := h.HandleLine(line)
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error == "" {
		t.Fatal("expected rejection for unregistered node")
	}
	if resp.Decision != nil {
		t.Fatal("must not return a decision")
	}
}

func TestHandlerRejectsForgedReport(t *testing.T) {
	npub, _, _, dpriv := keys(t)
	_, otherPriv, _, _ := keys(t)
	dm, err := tv2.NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Delay: dm, TTL: time.Minute}
	report := signedReport(t, npub, otherPriv, 1, tv2.TierTailnet, tv2.PQPass)
	line, _ := json.Marshal(report)
	out, _ := h.HandleLine(line)
	var resp Response
	_ = json.Unmarshal(out, &resp)
	if resp.Error == "" {
		t.Fatal("forged signature must be rejected")
	}
}

func TestServeFramesMultipleReports(t *testing.T) {
	npub, npriv, _, dpriv := keys(t)
	dm, err := tv2.NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Delay: dm, TTL: time.Minute}
	var in bytes.Buffer
	for seq := uint64(1); seq <= 3; seq++ {
		line, _ := json.Marshal(signedReport(t, npub, npriv, seq, tv2.TierTailnet, tv2.PQPass))
		in.Write(line)
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	if err := h.Serve(&in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d responses, want 3", len(lines))
	}
	for _, l := range lines {
		var resp Response
		if err := json.Unmarshal([]byte(l), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Decision == nil || resp.Error != "" {
			t.Fatalf("bad response: %s", l)
		}
	}
}

func TestSubmitVerifiesDecisionSignature(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake ssh stub uses a POSIX shell script")
	}
	_, _, dpub, dpriv := keys(t)
	otherPub, _, _, _ := keys(t)

	d := tv2.PathDecision{
		NodeID: "node-1", Seq: 1, ReportSeq: 1, Selected: tv2.TierTailnet,
		PQ:         tv2.PQVerdict{Status: tv2.PQPass, Evidence: "kex: algorithm: mlkem768x25519-sha256"},
		DecisionID: "dec-1",
		ExpiresAt:  time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}
	if err := d.Sign(dpriv); err != nil {
		t.Fatal(err)
	}
	respBytes, err := json.Marshal(Response{Decision: &d})
	if err != nil {
		t.Fatal(err)
	}
	stub := writeStubSSH(t, string(respBytes))

	ch := &SshChannel{
		SSHExe: stub, IdentityKey: "/k", KnownHosts: "/kh", Target: "relay@delay",
		DelayPub: dpub,
	}
	report := signedReport(t, nil, mustPriv(t, dpub), 1, tv2.TierTailnet, tv2.PQPass)
	got, err := ch.Submit(context.Background(), report)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got.Selected != tv2.TierTailnet {
		t.Fatalf("selected %v", got.Selected)
	}

	// A decision signed by a key the channel does not trust must be rejected.
	chBad := &SshChannel{
		SSHExe: stub, IdentityKey: "/k", KnownHosts: "/kh", Target: "relay@delay",
		DelayPub: otherPub,
	}
	if _, err := chBad.Submit(context.Background(), report); err == nil {
		t.Fatal("expected signature rejection for untrusted decision")
	}
}

// writeStubSSH writes a fake ssh that ignores its arguments and prints the
// given stdout payload.
func writeStubSSH(t *testing.T, stdout string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fakessh")
	script := "#!/bin/sh\ncat >/dev/null\ncat <<'PAYLOAD'\n" + stdout + "\nPAYLOAD\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustPriv(t *testing.T, pub ed25519.PublicKey) ed25519.PrivateKey {
	t.Helper()
	_, priv, _, _ := keys(t)
	_ = pub
	return priv
}

var _ = context.Background
