package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestHeadscaleIssuerCreatesShortLivedKey(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"preAuthKey": map[string]any{"key": "hskey-real-1", "id": "7"},
		})
	}))
	defer srv.Close()
	iss := &HeadscaleIssuer{BaseURL: srv.URL, APIKey: "api-secret", Client: srv.Client(), AllowPlainHTTP: true}
	key, err := iss.IssuePreAuthKey("1")
	if err != nil {
		t.Fatal(err)
	}
	if key != "hskey-real-1" {
		t.Fatalf("wrong key: %q", key)
	}
	if gotPath != "/api/v1/preauthkey" || gotAuth != "Bearer api-secret" {
		t.Fatalf("request shape wrong: path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["reusable"] != false || gotBody["ephemeral"] != false {
		t.Fatalf("key must be single-use and non-ephemeral: %v", gotBody)
	}
	if gotBody["user"] != "1" {
		t.Fatalf("key not bound to user: %v", gotBody)
	}
	if _, ok := gotBody["expiration"]; !ok {
		t.Fatalf("key has no expiration: %v", gotBody)
	}
}

func TestHeadscaleIssuerFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"bad api key"}`},
		{"malformed", http.StatusOK, `nope`},
		{"missing-key", http.StatusOK, `{"preAuthKey":{"id":"1"}}`},
		{"server-error", http.StatusInternalServerError, `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			iss := &HeadscaleIssuer{BaseURL: srv.URL, APIKey: "k", Client: srv.Client(), AllowPlainHTTP: true}
			_, err := iss.IssuePreAuthKey("1")
			if err == nil {
				t.Fatal("bad headscale response accepted")
			}
			if strings.Contains(err.Error(), "hskey") || strings.Contains(err.Error(), "api-secret") {
				t.Fatalf("error leaked secret material: %v", err)
			}
		})
	}
}

func TestHeadscaleIssuerRequiresHTTPSInProduction(t *testing.T) {
	iss := &HeadscaleIssuer{BaseURL: "http://102.example.com", APIKey: "k"}
	if _, err := iss.IssuePreAuthKey("1"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP headscale base accepted: %v", err)
	}
}

// Live integration against a real Headscale. Skipped unless the env vars are
// set; run it with SSL_CERT_FILE pointing at the Headscale CA.
func TestHeadscaleIssuerLive(t *testing.T) {
	base := os.Getenv("HEADSCALE_TEST_BASE")
	key := os.Getenv("HEADSCALE_TEST_APIKEY")
	user := os.Getenv("HEADSCALE_TEST_USER")
	if base == "" || key == "" || user == "" {
		t.Skip("live headscale not configured")
	}
	iss := &HeadscaleIssuer{BaseURL: base, APIKey: key}
	got, err := iss.IssuePreAuthKey(user)
	if err != nil {
		t.Fatalf("live issue: %v", err)
	}
	if !strings.HasPrefix(got, "hskey-") {
		t.Fatalf("unexpected key shape: %q", got)
	}
}
