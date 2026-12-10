package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adminRequest(t *testing.T, url, token, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8192)
	n, _ := resp.Body.Read(buf)
	resp.Body.Close()
	return resp, buf[:n]
}

func TestAdminInviteRequiresBearerToken(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "control.json")
	svc := NewService()
	h := NewControlMux(svc, &countingIssuer{}, EnrollOptions{PersistPath: store},
		AdminOptions{Token: "admin-secret", PersistPath: store})
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "admin-wrong", http.StatusUnauthorized},
		{"prefix", "admin-secre", http.StatusUnauthorized},
	} {
		resp, body := adminRequest(t, srv.URL+"/admin/invite", tc.token, `{"user_id":"1"}`)
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d want %d (%s)", tc.name, resp.StatusCode, tc.want, body)
		}
		if strings.Contains(string(body), "hskey") || strings.Contains(string(body), "admin-secret") {
			t.Errorf("%s: body leaks secrets: %s", tc.name, body)
		}
	}
	// Disabled surface fails closed even with any token.
	off := httptest.NewServer(NewControlMux(NewService(), &countingIssuer{}, EnrollOptions{}, AdminOptions{}))
	defer off.Close()
	resp, _ := adminRequest(t, off.URL+"/admin/invite", "anything", `{"user_id":"1"}`)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled admin surface status %d", resp.StatusCode)
	}
}

func TestAdminInviteCreatesPersistedInvite(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "control.json")
	svc := NewService()
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{PersistPath: store},
		AdminOptions{Token: "admin-secret", PersistPath: store}))
	defer srv.Close()

	resp, body := adminRequest(t, srv.URL+"/admin/invite", "admin-secret", `{"user_id":"u-alice"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	var out struct {
		InviteID  string `json:"invite_id"`
		NodeName  string `json:"node_name"`
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
		OneLine   string `json:"one_line"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Token == "" || out.InviteID == "" || out.ExpiresAt == "" || out.NodeName == "" {
		t.Fatalf("incomplete invite response: %+v", out)
	}
	if !strings.Contains(out.OneLine, out.Token) {
		t.Fatalf("one-line command missing token: %q", out.OneLine)
	}
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatalf("store not written: %v", err)
	}
	if strings.Contains(string(raw), out.Token) {
		t.Fatal("raw invite token persisted to disk")
	}
	loaded, err := LoadService(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Redeem(out.Token, "u-alice"); err != nil {
		t.Fatalf("invite not redeemable after reload: %v", err)
	}
}

func TestAdminInviteRejectsBadRequests(t *testing.T) {
	store := filepath.Join(t.TempDir(), "control.json")
	srv := httptest.NewServer(NewControlMux(NewService(), &countingIssuer{}, EnrollOptions{PersistPath: store},
		AdminOptions{Token: "admin-secret", PersistPath: store}))
	defer srv.Close()

	// Wrong method -> 405 even with a valid token.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/invite", nil)
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status %d", resp.StatusCode)
	}
	// Missing user -> 400.
	resp2, body := adminRequest(t, srv.URL+"/admin/invite", "admin-secret", `{}`)
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty user status %d body %s", resp2.StatusCode, body)
	}
	// Malformed body -> 400.
	resp3, _ := adminRequest(t, srv.URL+"/admin/invite", "admin-secret", `not json`)
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed body status %d", resp3.StatusCode)
	}
}
