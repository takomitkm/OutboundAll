package cli

import (
	"net/http/httptest"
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
