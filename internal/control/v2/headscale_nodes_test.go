package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestHeadscaleNodeListerListsNodes(t *testing.T) {
	var gotPath, gotAuth, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotMethod = r.URL.Path, r.Header.Get("Authorization"), r.Method
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nodes": []map[string]any{
				{"id": "1", "nodeKey": "nodekey:a", "name": "b1", "user": map[string]any{"id": "1", "name": "e2e-alice"}},
			},
		})
	}))
	defer srv.Close()
	l := &HeadscaleNodeLister{BaseURL: srv.URL, APIKey: "api-secret", Client: srv.Client(), AllowPlainHTTP: true}
	nodes, err := l.ListNodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/node" || gotAuth != "Bearer api-secret" || gotMethod != http.MethodGet {
		t.Fatalf("request shape wrong: path=%q auth=%q method=%q", gotPath, gotAuth, gotMethod)
	}
	if len(nodes) != 1 || nodes[0].ID != "1" || nodes[0].NodeKey != "nodekey:a" || nodes[0].User.ID != "1" {
		t.Fatalf("bad nodes: %+v", nodes)
	}
}

func TestHeadscaleNodeListerFailsClosed(t *testing.T) {
	big := strings.Repeat("a", 4<<20+1)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"error":"bad api key"}`},
		{"malformed", http.StatusOK, `nope`},
		{"oversize", http.StatusOK, big},
		{"server-error", http.StatusInternalServerError, `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			l := &HeadscaleNodeLister{BaseURL: srv.URL, APIKey: "api-secret", Client: srv.Client(), AllowPlainHTTP: true}
			_, err := l.ListNodes(context.Background())
			if err == nil {
				t.Fatal("bad Headscale response accepted")
			}
			if strings.Contains(err.Error(), "api-secret") || strings.Contains(err.Error(), "hskey") {
				t.Fatalf("error leaked secret material: %v", err)
			}
		})
	}
}

func TestHeadscaleNodeListerRequiresHTTPSInProduction(t *testing.T) {
	l := &HeadscaleNodeLister{BaseURL: "http://102.example.com", APIKey: "k"}
	if _, err := l.ListNodes(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP Headscale base accepted: %v", err)
	}
}

// Live integration against a real Headscale; skipped unless env is set.
// Run with SSL_CERT_FILE pointing at the Headscale CA.
func TestHeadscaleNodeListerLive(t *testing.T) {
	base := os.Getenv("HEADSCALE_TEST_BASE")
	key := os.Getenv("HEADSCALE_TEST_APIKEY")
	if base == "" || key == "" {
		t.Skip("live headscale not configured")
	}
	l := &HeadscaleNodeLister{BaseURL: base, APIKey: key}
	nodes, err := l.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("live list nodes: %v", err)
	}
	for _, n := range nodes {
		if n.ID == "" || n.NodeKey == "" || n.User.ID == "" {
			t.Fatalf("live node missing fields: %+v", n)
		}
	}
}
