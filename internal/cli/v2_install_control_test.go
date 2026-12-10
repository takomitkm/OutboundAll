package cli

import (
	"errors"
	"strings"
	"testing"
)

// Automatic enrollment must fail closed: a rejected invite aborts the install
// before any apply/start, and the raw key never lands in the plan.
func TestInstallEnrollFailureAbortsBeforeApply(t *testing.T) {
	applied := false
	enc := enrollFunc(func(controlURL, token, user string) (string, string, error) {
		// Partial success: usable-looking data together with an error. The
		// installer must treat the error as authoritative and not apply.
		return "A-node", "hskey-must-not-be-used", errors.New("invite rejected")
	})
	err := runInstallWithEnrollment(installDeps{
		enroll: enc,
		apply:  func(planKey string) error { applied = true; return nil },
	}, "https://102.example.com", "one-time-token", "u-alice", "C:/d", 19022)
	if err == nil {
		t.Fatal("enrollment failure was ignored")
	}
	if applied {
		t.Fatal("install applied after enrollment failure")
	}
}

// A successful enrollment passes the key only through the env seam.
func TestInstallEnrollSuccessUsesEnvSeam(t *testing.T) {
	var seenEnv, seenKey string
	enc := enrollFunc(func(controlURL, token, user string) (string, string, error) {
		return "A-alice-node", "hskey-EPHEMERAL", nil
	})
	err := runInstallWithEnrollment(installDeps{
		enroll: enc,
		apply: func(planKey string) error {
			seenEnv = planKey
			seenKey = enrollmentKeys["C:/d"]
			return nil
		},
	}, "https://102.example.com", "one-time-token", "u-alice", "C:/d", 19022)
	if err != nil {
		t.Fatal(err)
	}
	if seenKey != "hskey-EPHEMERAL" {
		t.Fatalf("key not held in memory: %q", seenKey)
	}
	if seenEnv != "OUTBOUNDALL_TAILNET_AUTHKEY" {
		t.Fatalf("plan seam received %q, want the env NAME", seenEnv)
	}
	if strings.Contains(seenEnv, "hskey") {
		t.Fatalf("plan seam carried key material: %q", seenEnv)
	}
}

type enrollFunc func(controlURL, token, user string) (string, string, error)

func (f enrollFunc) Enroll(controlURL, token, user string) (string, string, error) {
	return f(controlURL, token, user)
}

// The enrollment path must set plan.AuthKeyEnv to the fixed env NAME, not a
// key, and the in-memory key must reach the detached start seam.
func TestInstallEnrollSetsPlanEnvNameNotKey(t *testing.T) {
	seenEnvName := ""
	enc := enrollFunc(func(controlURL, token, user string) (string, string, error) {
		return "A-1", "hskey-INMEMORY", nil
	})
	if err := runInstallWithEnrollment(installDeps{
		enroll: enc,
		apply:  func(planKey string) error { seenEnvName = planKey; return nil },
	}, "https://102.example.com", "tok", "u-alice", "C:/d2", 19022); err != nil {
		t.Fatal(err)
	}
	if seenEnvName != "OUTBOUNDALL_TAILNET_AUTHKEY" {
		t.Fatalf("apply seam received %q, want the env NAME", seenEnvName)
	}
	if enrollmentKeys["C:/d2"] != "hskey-INMEMORY" {
		t.Fatal("in-memory key missing for detached start")
	}
	if enrollmentKeys["C:/d2"] == seenEnvName {
		t.Fatal("key leaked through the plan seam")
	}
}
