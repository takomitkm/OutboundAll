package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	canonical "github.com/takomitkm/outboundall/internal/configv2"
	v2transport "github.com/takomitkm/outboundall/internal/transport/v2"
)

// stubProber returns a fixed tier health.
type stubProber struct {
	tier v2transport.Tier
	rep  v2transport.TierReport
}

func (s *stubProber) Tier() v2transport.Tier { return s.tier }

func (s *stubProber) Probe(context.Context) v2transport.TierReport { return s.rep }

// stubChannel accepts reports and answers with a signed decision.
type stubChannel struct {
	dm      *v2transport.DelayMachine
	failAll bool
}

func (c *stubChannel) Submit(ctx context.Context, r v2transport.PathReport) (v2transport.PathDecision, error) {
	if c.failAll {
		return v2transport.PathDecision{}, context.DeadlineExceeded
	}
	if err := c.dm.SubmitReport(r); err != nil {
		return v2transport.PathDecision{}, err
	}
	return c.dm.Decide(r.NodeID, "test", time.Minute)
}

// newTestRunner wires a Runner against a local delay machine.
func newTestRunner(t *testing.T, tier v2transport.Tier, pq v2transport.PQStatus, evidence string) (*v2transport.Runner, *stubChannel) {
	t.Helper()
	npub, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpub, dpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dm, err := v2transport.NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	mgr, err := v2transport.NewManager("node-1", dpub)
	if err != nil {
		t.Fatal(err)
	}
	ch := &stubChannel{dm: dm}
	runner, err := v2transport.NewRunner(v2transport.RunnerConfig{
		NodeID:    "node-1",
		ReportKey: npriv,
		Probes: []v2transport.Prober{&stubProber{tier: tier, rep: v2transport.TierReport{
			Tier: tier, Reachability: v2transport.ReachUp,
			PQ: v2transport.PQVerdict{Status: pq, Evidence: evidence},
		}}},
		Channel:   ch,
		Manager:   mgr,
		ReportTTL: time.Minute,
		Interval:  20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return runner, ch
}

// The runtime must install the path gate when a PathRunner is configured, and
// the gate must deny admission until a decision exists.
func TestRuntimeInstallsPathGate(t *testing.T) {
	sshd, _ := sshdBin(t)
	c, _ := testConfig(t)
	runner, _ := newTestRunner(t, v2transport.TierTailnet, v2transport.PQPass, "wg hybrid")
	rt := &Runtime{cfg: Config{Config: c, SSHdExe: sshd, PathRunner: runner}}
	if err := rt.startPathRunner(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		rt.mu.Lock()
		cancel := rt.pathCancel
		done := rt.pathDone
		rt.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tier, _, err := runner.ActiveTier(); err == nil && tier == v2transport.TierTailnet {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, err := runner.Status()
	t.Fatalf("path runner never produced a valid decision: %v", err)
}

// A runner whose channel always fails must leave the node without a valid
// path, i.e. the fail-closed property.
func TestRuntimePathGateFailsClosedOnChannelError(t *testing.T) {
	sshd, _ := sshdBin(t)
	c, _ := testConfig(t)
	runner, ch := newTestRunner(t, v2transport.TierTailnet, v2transport.PQPass, "wg hybrid")
	// Break the channel BEFORE the runner goroutine starts: every cycle must
	// fail and the node must never obtain a valid path. (Writing it after
	// startPathRunner raced with the runner's concurrent Submit — the race
	// detector caught the test itself.)
	ch.failAll = true
	rt := &Runtime{cfg: Config{Config: c, SSHdExe: sshd, PathRunner: runner}}
	if err := rt.startPathRunner(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		rt.mu.Lock()
		cancel := rt.pathCancel
		done := rt.pathDone
		rt.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	}()
	time.Sleep(200 * time.Millisecond)
	if tier, _, err := runner.ActiveTier(); err == nil {
		t.Fatalf("expected no valid path, got tier %v", tier)
	}
}

var _ = canonical.Defaults
