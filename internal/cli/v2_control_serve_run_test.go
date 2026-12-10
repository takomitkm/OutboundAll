package cli

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
)

type stubKeyIssuer struct{}

func (stubKeyIssuer) IssuePreAuthKey(userID string) (string, error) {
	return "hskey-integration-" + userID, nil
}

// The installer's HTTP enroller and the 102 enrollment handler must agree on
// the wire contract: GET /enroll?token=... with X-Verified-User, JSON reply.
func TestEnrollerHandlerIntegration(t *testing.T) {
	svc := controlv2.NewService()
	inv, err := svc.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(controlv2.NewEnrollHandler(svc, stubKeyIssuer{}, controlv2.EnrollOptions{}))
	defer srv.Close()
	e := &HTTPEnroller{Client: srv.Client(), AllowPlainHTTP: true}
	node, key, err := e.Enroll(srv.URL, inv.Token, "u-alice")
	if err != nil {
		t.Fatalf("installer client vs 102 handler mismatch: %v", err)
	}
	if node != inv.NodeName || !strings.HasPrefix(key, "hskey-integration-") {
		t.Fatalf("bad exchange: node=%q key=%q", node, key)
	}
	// Replay must fail for the installer too.
	if _, _, err := e.Enroll(srv.URL, inv.Token, "u-alice"); err == nil {
		t.Fatal("installer client accepted a replay")
	}
}

// control serve must refuse incomplete configuration before binding a socket.
func TestControlServeRejectsIncompleteConfig(t *testing.T) {
	if err := runV2ControlServe([]string{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

// Admin invite creation must be authenticated by a bearer token read from the
// environment; a configured env name with an empty value refuses to start.
func TestControlServeRejectsEmptyAdminTokenEnv(t *testing.T) {
	os.Setenv("OUTBOUNDALL_TEST_API_KEY", "dummy-api-key")
	os.Unsetenv("OUTBOUNDALL_TEST_ADMIN_TOKEN")
	err := runV2ControlServe([]string{
		"--listen", "127.0.0.1:18443",
		"--store", "/tmp/does-not-matter/control.json",
		"--headscale-url", "https://hs.example.com",
		"--api-key-env", "OUTBOUNDALL_TEST_API_KEY",
		"--tls-cert", "/tmp/none.pem",
		"--tls-key", "/tmp/none.key",
		"--admin-token-env", "OUTBOUNDALL_TEST_ADMIN_TOKEN",
	})
	if err == nil || !strings.Contains(err.Error(), "admin token") {
		t.Fatalf("empty admin token env accepted: %v", err)
	}
}
