package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type countingIssuer struct {
	calls int
	fail  bool
}

func (c *countingIssuer) IssuePreAuthKey(userID string) (string, error) {
	c.calls++
	if c.fail {
		return "", ErrKeyIssue
	}
	return "hskey-handler-" + userID, nil
}

func newEnrollServer(t *testing.T, storePath string, issuer KeyIssuer) (*httptest.Server, *Service) {
	t.Helper()
	svc := NewService()
	h := NewEnrollHandler(svc, issuer, EnrollOptions{PersistPath: storePath})
	return httptest.NewServer(h), svc
}

func TestEnrollHandlerIssuesKeyOnce(t *testing.T) {
	svc := NewService()
	inv, _ := svc.CreateInvite("u-alice")
	issuer := &countingIssuer{}
	srv := httptest.NewServer(NewEnrollHandler(svc, issuer, EnrollOptions{}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/enroll?token=" + inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var out struct {
		NodeID     string `json:"node_id"`
		PreAuthKey string `json:"pre_auth_key"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.NodeID != inv.NodeName || !strings.HasPrefix(out.PreAuthKey, "hskey-handler-") || out.ExpiresAt == "" {
		t.Fatalf("bad enroll response: %+v", out)
	}
	if issuer.calls != 1 {
		t.Fatalf("issuer called %d times", issuer.calls)
	}
	// replay: no new key, non-2xx
	resp2, err := http.Get(srv.URL + "/enroll?token=" + inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == http.StatusOK {
		t.Fatal("replayed token accepted")
	}
	if issuer.calls != 1 {
		t.Fatalf("replay minted another key: %d", issuer.calls)
	}
}

func TestEnrollHandlerRejectsBadRequests(t *testing.T) {
	svc := NewService()
	issuer := &countingIssuer{}
	srv := httptest.NewServer(NewEnrollHandler(svc, issuer, EnrollOptions{}))
	defer srv.Close()

	cases := []struct {
		name   string
		method string
		url    string
		user   string
		want   int
	}{
		{"unknown-token", http.MethodGet, "/enroll?token=nope", "", http.StatusUnauthorized},
		{"missing-token", http.MethodGet, "/enroll", "", http.StatusBadRequest},
		{"wrong-method", http.MethodPost, "/enroll?token=x", "", http.StatusMethodNotAllowed},
		{"mismatched-user", http.MethodGet, "/enroll?token=@TOKEN@", "u-bob", http.StatusForbidden},
	}
	inv, _ := svc.CreateInvite("u-alice")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := strings.Replace(tc.url, "@TOKEN@", inv.Token, 1)
			req, _ := http.NewRequest(tc.method, srv.URL+u, nil)
			if tc.user != "" {
				req.Header.Set("X-Verified-User", tc.user)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d want %d", resp.StatusCode, tc.want)
			}
		})
	}
	if issuer.calls != 0 {
		t.Fatalf("bad requests minted keys: %d", issuer.calls)
	}
}

func TestEnrollHandlerPersistsUsedState(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "control.json")
	svc := NewService()
	inv, _ := svc.CreateInvite("u-alice")
	issuer := &countingIssuer{}
	srv := httptest.NewServer(NewEnrollHandler(svc, issuer, EnrollOptions{PersistPath: storePath}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/enroll?token=" + inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first enroll status %d", resp.StatusCode)
	}
	if _, err := os.Stat(storePath); err != nil {
		t.Fatalf("store not persisted: %v", err)
	}
	loaded, err := LoadService(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Redeem(inv.Token, "u-alice"); err == nil {
		t.Fatal("replay accepted after reload")
	}
}

func TestEnrollHandlerNeverEchoesSecrets(t *testing.T) {
	svc := NewService()
	issuer := &countingIssuer{fail: true}
	srv := httptest.NewServer(NewEnrollHandler(svc, issuer, EnrollOptions{}))
	defer srv.Close()
	inv, _ := svc.CreateInvite("u-alice")
	resp, err := http.Get(srv.URL + "/enroll?token=" + inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])
	if strings.Contains(body, inv.Token) || strings.Contains(body, "api") {
		t.Fatalf("error body leaks secret material: %q", body)
	}
	_ = time.Now
}

func TestEnrollHandlerRejectsExpiredInvite(t *testing.T) {
	svc := NewService()
	base := time.Now()
	svc.SetNow(func() time.Time { return base })
	inv, _ := svc.CreateInvite("u-alice")
	svc.SetNow(func() time.Time { return base.Add(2 * defaultInviteTTL) })
	issuer := &countingIssuer{}
	srv := httptest.NewServer(NewEnrollHandler(svc, issuer, EnrollOptions{}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/enroll?token=" + inv.Token)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired invite status %d", resp.StatusCode)
	}
	if issuer.calls != 0 {
		t.Fatalf("expired invite minted a key: %d", issuer.calls)
	}
}
