package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
)

// TestEnrollerControlHeadscaleIssuerIntegration is the composition test for
// the 102-side automation: the installer's HTTPEnroller talks to the real
// Control /enroll handler, which uses the real HeadscaleIssuer against an
// HTTP(S) Headscale API. It must not fall back to a stub issuer.
func TestEnrollerControlHeadscaleIssuerIntegration(t *testing.T) {
	var calls int
	var body map[string]any
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/preauthkey" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer api-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"preAuthKey":{"key":"hskey-compose-1"}}`)
	}))
	defer hs.Close()

	svc := controlv2.NewService()
	inv, err := svc.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	issuer := &controlv2.HeadscaleIssuer{BaseURL: hs.URL, APIKey: "api-secret", Client: hs.Client()}
	ctl := httptest.NewServer(controlv2.NewEnrollHandler(svc, issuer, controlv2.EnrollOptions{}))
	defer ctl.Close()
	e := &HTTPEnroller{Client: ctl.Client(), AllowPlainHTTP: true}

	node, key, err := e.Enroll(ctl.URL, inv.Token, "u-alice")
	if err != nil {
		t.Fatalf("installer -> control -> Headscale composition failed: %v", err)
	}
	if node != inv.NodeName || key != "hskey-compose-1" {
		t.Fatalf("bad composition result: node=%q key=%q", node, key)
	}
	if calls != 1 {
		t.Fatalf("Headscale API calls=%d want 1", calls)
	}
	if got := body["user"]; got != "u-alice" {
		t.Fatalf("Headscale user=%v want u-alice; body=%v", got, body)
	}
	if body["reusable"] != false || body["ephemeral"] != false {
		t.Fatalf("Headscale key request must be single-use/non-ephemeral: %v", body)
	}
	exp, ok := body["expiration"].(string)
	if !ok {
		t.Fatalf("missing expiration: %v", body)
	}
	when, err := time.Parse(time.RFC3339, exp)
	if err != nil || time.Until(when) > 31*time.Minute || time.Until(when) < 0 {
		t.Fatalf("expiration must be short and future: %q err=%v", exp, err)
	}

	// Replay must fail at the invite layer and must not call Headscale again.
	if _, _, err := e.Enroll(ctl.URL, inv.Token, "u-alice"); err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("installer client accepted a replay or wrong status: %v", err)
	}
	if calls != 1 {
		t.Fatalf("replay reached Headscale: calls=%d", calls)
	}

	// A verified-user mismatch must be rejected before the issuer is called.
	inv2, err := svc.CreateInvite("u-bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Enroll(ctl.URL, inv2.Token, "u-alice"); err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Fatalf("verified-user mismatch was accepted or wrong status: %v", err)
	}
	if calls != 1 {
		t.Fatalf("header mismatch reached Headscale: calls=%d", calls)
	}
}

// TestEnrollerControlRejectsMalformedHeadscaleKey proves the composition
// fails closed when the API returns 200 but no key; the client must never
// receive an empty credential as success.
func TestEnrollerControlRejectsMalformedHeadscaleKey(t *testing.T) {
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"preAuthKey":{}}`)
	}))
	defer hs.Close()

	svc := controlv2.NewService()
	inv, err := svc.CreateInvite("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	issuer := &controlv2.HeadscaleIssuer{BaseURL: hs.URL, APIKey: "api-secret", Client: hs.Client()}
	ctl := httptest.NewServer(controlv2.NewEnrollHandler(svc, issuer, controlv2.EnrollOptions{}))
	defer ctl.Close()
	e := &HTTPEnroller{Client: ctl.Client(), AllowPlainHTTP: true}

	node, key, err := e.Enroll(ctl.URL, inv.Token, "u-alice")
	if err == nil {
		t.Fatalf("malformed Headscale response accepted: node=%q key=%q", node, key)
	}
	if strings.Contains(err.Error(), "hskey") {
		t.Fatalf("error leaked key material: %v", err)
	}
}
