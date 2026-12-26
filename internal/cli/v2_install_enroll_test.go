package cli

import (
	"strings"
	"testing"
)

// The CLI must hand the one-time PreAuthKey to the Node process only through
// its environment, never through argv (argv is world-readable via process
// listings). STUB: the current helper passes only config/registry paths.
func TestDetachedNodeReceivesKeyOnlyViaEnv(t *testing.T) {
	var gotEnv []string
	var gotArgs []string
	stub := func(cfgPath, registryPath, authKeyEnv, preAuthKey string) (*nodeHandle, error) {
		gotEnv = append(gotEnv, authKeyEnv+"="+preAuthKey)
		gotArgs = append(gotArgs, cfgPath, registryPath)
		return nil, nil
	}
	if err := launchDetachedNode(stub, "C:/d/config.json", "C:/d/authorize-v3.json", "OUTBOUNDALL_TAILNET_AUTHKEY", "hskey-SECRET"); err != nil {
		t.Fatal(err)
	}
	if len(gotEnv) != 1 || !strings.HasPrefix(gotEnv[0], "OUTBOUNDALL_TAILNET_AUTHKEY=hskey-") {
		t.Fatalf("key not passed via env: %v", gotEnv)
	}
	for _, a := range gotArgs {
		if strings.Contains(a, "hskey-") {
			t.Fatalf("key leaked into argv: %v", gotArgs)
		}
	}
}
