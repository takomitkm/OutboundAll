package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPEnrollerExchangesTokenForKey(t *testing.T) {
	var gotPath, gotToken, gotUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotToken, gotUser = r.URL.Path, r.URL.Query().Get("token"), r.Header.Get("X-Verified-User")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"node_id": "A-alice-1", "pre_auth_key": "hskey-short-1",
		})
	}))
	defer srv.Close()
	e := &HTTPEnroller{Client: srv.Client(), AllowPlainHTTP: true}
	node, key, err := e.Enroll(srv.URL, "tok-1", "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if node != "A-alice-1" || key != "hskey-short-1" {
		t.Fatalf("bad exchange: %q %q", node, key)
	}
	if gotPath != "/enroll" || gotToken != "tok-1" || gotUser != "u-alice" {
		t.Fatalf("request shape wrong: path=%q token=%q user=%q", gotPath, gotToken, gotUser)
	}
}

func TestHTTPEnrollerFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"rejected", http.StatusForbidden, `{"error":"invalid token"}`},
		{"malformed", http.StatusOK, `not json`},
		{"missing-key", http.StatusOK, `{"node_id":"A-1"}`},
		{"server-error", http.StatusInternalServerError, `{"error":"boom"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			e := &HTTPEnroller{Client: srv.Client(), AllowPlainHTTP: true}
			_, _, err := e.Enroll(srv.URL, "tok", "u-alice")
			if err == nil {
				t.Fatal("bad control response accepted")
			}
		})
	}
}

func TestHTTPEnrollerRejectsPlainHTTP(t *testing.T) {
	e := &HTTPEnroller{Client: http.DefaultClient}
	_, _, err := e.Enroll("http://102.example.com", "tok", "u-alice")
	if err == nil {
		t.Fatal("plain HTTP control URL accepted")
	}
	// The rejection must come from the HTTPS policy itself, not from a later
	// network failure (that difference is what a revert of the policy shows).
	if !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP not rejected by the HTTPS policy: %v", err)
	}
	if strings.Contains(err.Error(), "hskey") {
		t.Fatalf("error leaked a key: %v", err)
	}
}
