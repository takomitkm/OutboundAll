package installer

import (
	"encoding/json"
	"strings"
	"testing"
)

// The installer must never write the short-lived PreAuthKey into the plan,
// config, or any artifact. It stays in memory and is handed to tsnet via the
// process environment. STUB: PrepareEnrollment writes the key into the plan.
func TestPreparedEnrollmentNeverPersistsKey(t *testing.T) {
	dir := t.TempDir()
	key := "hskey-DO-NOT-WRITE-12345"
	plan, err := PrepareEnrollment(dir, key, 19022)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) {
		t.Fatalf("plan contains the preauth key: %s", raw)
	}
	if strings.Contains(plan.Command, key) {
		t.Fatalf("autostart command contains the key: %s", plan.Command)
	}
	if plan.AuthKeyEnv != "OUTBOUNDALL_TAILNET_AUTHKEY" {
		t.Fatalf("plan does not reference the env-only key: %+v", plan)
	}
}
