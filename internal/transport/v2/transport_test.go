package v2

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func fixedTime() time.Time {
	return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
}

func sampleTiers() []TierReport {
	return []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "kex: algorithm: mlkem768x25519-sha256"}},
		{Tier: TierSSHReverse, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}},
		{Tier: TierDelayRelay, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}},
	}
}

func TestTierParse(t *testing.T) {
	for _, s := range []string{"tailnet", "ssh-reverse", "delay-relay", "1", "2", "3"} {
		if _, err := ParseTier(s); err != nil {
			t.Fatalf("ParseTier(%q): %v", s, err)
		}
	}
	if _, err := ParseTier("bogus"); !errors.Is(err, ErrBadTier) {
		t.Fatalf("expected ErrBadTier, got %v", err)
	}
}

func TestPQVerdictRequiresEvidence(t *testing.T) {
	if err := (PQVerdict{Status: PQPass}).Validate(); !errors.Is(err, ErrPQEvidenceMissing) {
		t.Fatalf("expected evidence error, got %v", err)
	}
	if err := (PQVerdict{Status: PQPass, Evidence: "kex: algorithm: mlkem768x25519-sha256"}).Validate(); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if err := (PQVerdict{Status: PQUnverified}).Validate(); err != nil {
		t.Fatalf("unverified should be allowed structurally: %v", err)
	}
}

func TestReportSignVerifyAndTamper(t *testing.T) {
	pub, priv := testKey(t)
	now := fixedTime()
	r, err := NewReport("node-1", 7, now, time.Minute, sampleTiers())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(pub); err != nil {
		t.Fatal(err)
	}
	tampered := r
	tampered.Tiers = append([]TierReport(nil), r.Tiers...)
	tampered.Tiers[0].PQ.Status = PQFail
	if err := tampered.Verify(pub); !errors.Is(err, ErrReportSignature) {
		t.Fatalf("tamper not detected: %v", err)
	}
	if err := r.CheckFreshness(now.Add(30*time.Second), time.Minute, time.Minute); err != nil {
		t.Fatalf("freshness: %v", err)
	}
	if err := r.CheckFreshness(now.Add(2*time.Minute), time.Minute, time.Minute); !errors.Is(err, ErrReportExpired) {
		t.Fatalf("expected expired, got %v", err)
	}
}

func TestReportDuplicateTier(t *testing.T) {
	now := fixedTime()
	tiers := []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "e"}},
		{Tier: TierTailnet, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}},
	}
	if _, err := NewReport("n", 1, now, time.Minute, tiers); !errors.Is(err, ErrReportDuplicate) {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestSelectorPrefersLowestEligibleTier(t *testing.T) {
	pub, priv := testKey(t)
	now := fixedTime()
	tiers := []TierReport{
		{Tier: TierTailnet, Reachability: ReachDown, PQ: PQVerdict{Status: PQUnverified}},
		{Tier: TierSSHReverse, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh kex pq"}},
		{Tier: TierDelayRelay, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "relay kex pq"}},
	}
	r, err := NewReport("n", 1, now, time.Minute, tiers)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(pub); err != nil {
		t.Fatal(err)
	}
	got, err := Select(r)
	if err != nil {
		t.Fatal(err)
	}
	if got != TierSSHReverse {
		t.Fatalf("selected %v, want TierSSHReverse", got)
	}
}

func TestSelectorRejectsNoPQC(t *testing.T) {
	now := fixedTime()
	tiers := []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQFail, Evidence: "kex: algorithm: curve25519-sha256"}},
		{Tier: TierSSHReverse, Reachability: ReachUp, PQ: PQVerdict{Status: PQUnverified}},
	}
	r, err := NewReport("n", 1, now, time.Minute, tiers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Select(r); !errors.Is(err, ErrNoEligibleTier) {
		t.Fatalf("expected ErrNoEligibleTier, got %v", err)
	}
}

func TestDecisionSignVerifyAndChecks(t *testing.T) {
	pub, priv := testKey(t)
	now := fixedTime()
	d := PathDecision{
		NodeID: "n", Seq: 2, ReportSeq: 9, Selected: TierSSHReverse,
		PQ:         PQVerdict{Status: PQPass, Evidence: "ssh kex pq"},
		DecisionID: "dec-1",
		ExpiresAt:  now.Add(time.Minute).Format(time.RFC3339), Middlebox: false,
	}
	if err := d.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := d.Verify(pub); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckValid("n", 1, now); err != nil {
		t.Fatal(err)
	}
	if err := d.CheckValid("other", 1, now); !errors.Is(err, ErrDecisionNode) {
		t.Fatalf("expected node error, got %v", err)
	}
	if err := d.CheckValid("n", 2, now); !errors.Is(err, ErrDecisionReplay) {
		t.Fatalf("expected replay error, got %v", err)
	}
	if err := d.CheckValid("n", 1, now.Add(2*time.Minute)); !errors.Is(err, ErrDecisionStale) {
		t.Fatalf("expected stale error, got %v", err)
	}
	tampered := d
	tampered.Selected = TierDelayRelay
	tampered.Middlebox = true
	if err := tampered.Verify(pub); !errors.Is(err, ErrDecisionSignature) {
		t.Fatalf("tamper not detected: %v", err)
	}
}

func TestDecisionMiddleboxFlagInvariant(t *testing.T) {
	now := fixedTime()
	d := PathDecision{NodeID: "n", Seq: 1, ReportSeq: 9, Selected: TierDelayRelay,
		PQ:         PQVerdict{Status: PQPass, Evidence: "relay kex pq"},
		DecisionID: "x",
		ExpiresAt:  now.Add(time.Minute).Format(time.RFC3339), Middlebox: false}
	if err := d.Validate(); err == nil {
		t.Fatal("expected middlebox invariant error")
	}
}

func TestDelayMachineReportDecisionAndNodeManager(t *testing.T) {
	delayPub, delayPriv := testKey(t)
	nodePub, nodePriv := testKey(t)
	now := fixedTime()

	dm, err := NewDelayMachine(delayPriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	dm.SetNow(func() time.Time { return now })
	if err := dm.RegisterNode("node-1", nodePub); err != nil {
		t.Fatal(err)
	}
	r, err := NewReport("node-1", 4, now, time.Minute, []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "wg hybrid both ends"}},
		{Tier: TierSSHReverse, Reachability: ReachUp, PQ: PQVerdict{Status: PQPass, Evidence: "ssh kex pq"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(nodePriv); err != nil {
		t.Fatal(err)
	}
	if err := dm.SubmitReport(r); err != nil {
		t.Fatal(err)
	}
	// A classical-only report must not produce a decision.
	bad, err := NewReport("node-1", 5, now, time.Minute, []TierReport{
		{Tier: TierTailnet, Reachability: ReachUp, PQ: PQVerdict{Status: PQFail, Evidence: "curve25519"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Sign(nodePriv); err != nil {
		t.Fatal(err)
	}
	if err := dm.SubmitReport(bad); err != nil {
		t.Fatal(err)
	}
	if _, err := dm.Decide("node-1", "test", time.Minute); !errors.Is(err, ErrNoSwitchPath) {
		t.Fatalf("expected no eligible tier, got %v", err)
	}

	// Restore a good report with a newer sequence and decide.
	good, err := NewReport("node-1", 6, now, time.Minute, sampleTiers())
	if err != nil {
		t.Fatal(err)
	}
	if err := good.Sign(nodePriv); err != nil {
		t.Fatal(err)
	}
	if err := dm.SubmitReport(good); err != nil {
		t.Fatal(err)
	}
	decision, err := dm.Decide("node-1", "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Selected != TierTailnet || decision.PQ.Status != PQPass {
		t.Fatalf("unexpected decision: %+v", decision)
	}
	m, err := NewManager("node-1", delayPub)
	if err != nil {
		t.Fatal(err)
	}
	m.SetNow(func() time.Time { return now })
	if err := m.ApplyDecision(decision); err != nil {
		t.Fatal(err)
	}
	if tier, err := m.Admit(); err != nil || tier != TierTailnet {
		t.Fatalf("admit: tier=%v err=%v", tier, err)
	}
}

func TestManagerAdmitAndReplay(t *testing.T) {
	pub, priv := testKey(t)
	m, err := NewManager("n", pub)
	if err != nil {
		t.Fatal(err)
	}
	now := fixedTime()
	m.SetNow(func() time.Time { return now })
	if _, err := m.Admit(); !errors.Is(err, ErrNoPath) {
		t.Fatalf("expected ErrNoPath, got %v", err)
	}
	mk := func(seq uint64, tier Tier, exp time.Time) PathDecision {
		d := PathDecision{NodeID: "n", Seq: seq, ReportSeq: 9, Selected: tier,
			PQ:         PQVerdict{Status: PQPass, Evidence: "pq evidence"},
			DecisionID: "d",
			ExpiresAt:  exp.Format(time.RFC3339), Middlebox: tier == TierDelayRelay}
		if err := d.Sign(priv); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d1 := mk(1, TierTailnet, now.Add(time.Minute))
	if err := m.ApplyDecision(d1); err != nil {
		t.Fatal(err)
	}
	if tier, err := m.Admit(); err != nil || tier != TierTailnet {
		t.Fatalf("admit: tier=%v err=%v", tier, err)
	}
	if err := m.ApplyDecision(d1); !errors.Is(err, ErrDecisionReplay) {
		t.Fatalf("expected replay, got %v", err)
	}
	d2 := mk(2, TierSSHReverse, now.Add(time.Minute))
	if err := m.ApplyDecision(d2); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := m.Admit(); !errors.Is(err, ErrNoPath) {
		t.Fatalf("expected expired ErrNoPath, got %v", err)
	}
}

func TestDelayMachineStateSurvivesRestart(t *testing.T) {
	npub, npriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, dpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dm, err := NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r1, err := NewReport("node-1", 1, now, time.Minute, sampleTiers())
	if err != nil {
		t.Fatal(err)
	}
	if err := r1.Sign(npriv); err != nil {
		t.Fatal(err)
	}
	if err := dm.SubmitReport(r1); err != nil {
		t.Fatal(err)
	}
	d1, err := dm.Decide("node-1", "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := dm.ExportState()

	// Simulate process restart.
	dm2, err := NewDelayMachine(dpriv, time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dm2.RegisterNode("node-1", npub); err != nil {
		t.Fatal(err)
	}
	if err := dm2.ImportState(state); err != nil {
		t.Fatal(err)
	}
	// A fresh process needs a fresh report from the Node before it can decide.
	r2, err := NewReport("node-1", 2, now, time.Minute, sampleTiers())
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.Sign(npriv); err != nil {
		t.Fatal(err)
	}
	if err := dm2.SubmitReport(r2); err != nil {
		t.Fatal(err)
	}
	d2, err := dm2.Decide("node-1", "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Seq <= d1.Seq {
		t.Fatalf("decision seq did not advance across restart: %d -> %d", d1.Seq, d2.Seq)
	}

	// An old report seq must be rejected after restart.
	if err := dm2.SubmitReport(r1); !errors.Is(err, ErrDecisionReplay) {
		t.Fatalf("expected replay rejection after restart, got %v", err)
	}
}
