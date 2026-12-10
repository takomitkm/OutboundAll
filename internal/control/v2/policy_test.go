package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
)

func policySigner(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignedPolicyEndpoint(t *testing.T) {
	pub, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	if err := svc.RegisterPolicyDevice("u-alice", "A-alice", "dev-b2", "nodekey:b2"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RegisterPolicyDevice("u-alice", "A-alice", "dev-b3", "nodekey:b3"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{}, AdminOptions{Token: "admin-secret"}))
	defer srv.Close()

	var serials []uint64
	for i := 0; i < 2; i++ { // two fetches: serials must increase
		resp, err := http.Get(srv.URL + "/policy?user=u-alice&node=A-alice")
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 8192)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d body %s", resp.StatusCode, body[:n])
		}
		doc, err := authv3.VerifyPolicy(pub, body[:n], "A-alice", time.Now())
		if err != nil {
			t.Fatalf("signed policy does not verify: %v", err)
		}
		if doc.UserID != "u-alice" || doc.NodeID != "A-alice" || len(doc.Devices) != 2 || doc.Serial == 0 {
			t.Fatalf("bad doc: %+v", doc)
		}
		serials = append(serials, doc.Serial)
	}
	if serials[1] <= serials[0] {
		t.Fatalf("serials did not increase: %v", serials)
	}
	// disabled signer -> 503
	off := httptest.NewServer(NewControlMux(NewService(), &countingIssuer{}, EnrollOptions{}, AdminOptions{}))
	defer off.Close()
	if resp, err := http.Get(off.URL + "/policy?user=u&node=n"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled policy endpoint not 503: %v %v", resp, err)
	}
	// missing params -> 400
	resp, err := http.Get(srv.URL + "/policy")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing params status %d", resp.StatusCode)
	}
}

func TestAdminPolicyRegistrationRequiresBearer(t *testing.T) {
	pub, priv := policySigner(t)
	svc := NewService()
	svc.SetPolicySigner(priv, 5*time.Minute)
	srv := httptest.NewServer(NewControlMux(svc, &countingIssuer{}, EnrollOptions{}, AdminOptions{Token: "admin-secret"}))
	defer srv.Close()

	body := `{"user_id":"u-alice","node_id":"A-alice","stable_id":"dev-b2","node_key":"nodekey:b2"}`
	unauth, err := http.Post(srv.URL+"/admin/policy", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated registration status %d", unauth.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/policy", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("registration status %d", resp.StatusCode)
	}
	// the device now appears in the signed policy
	r2, err := http.Get(srv.URL + "/policy?user=u-alice&node=A-alice")
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	buf := make([]byte, 8192)
	n, _ := r2.Body.Read(buf)
	doc, err := authv3.VerifyPolicy(pub, buf[:n], "A-alice", time.Now())
	if err != nil || len(doc.Devices) != 1 || doc.Devices[0].StableID != "dev-b2" {
		t.Fatalf("policy missing registered device: %v %+v", err, doc)
	}
}

// Device grants must survive a Control restart: the store carries them, so a
// Node pulling after the restart still gets its policy.
func TestPolicyDevicesPersistAcrossReload(t *testing.T) {
	_, priv := policySigner(t)
	path := t.TempDir() + "/control.json"
	s := NewService()
	if err := s.RegisterPolicyDevice("u-alice", "A-alice", "dev-b2", "nodekey:b2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadService(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.SetPolicySigner(priv, 5*time.Minute)
	payload, err := reloaded.IssuePolicy("u-alice", "A-alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := authv3.VerifyPolicy(priv.Public().(ed25519.PublicKey), payload, "A-alice", time.Now())
	if err != nil || len(doc.Devices) != 1 || doc.Devices[0].StableID != "dev-b2" {
		t.Fatalf("policy device lost across reload: %v %+v", err, doc)
	}
}

// A fresh Control process must not issue serials below ones a Node already
// applied; otherwise the Node would reject every new document as stale.
func TestPolicySerialMonotonicAcrossRestart(t *testing.T) {
	_, priv := policySigner(t)
	base := time.Now()
	first := NewService()
	first.SetPolicySigner(priv, 5*time.Minute)
	p1, err := first.IssuePolicy("u-alice", "A-alice", base)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := authv3.VerifyPolicy(priv.Public().(ed25519.PublicKey), p1, "A-alice", base)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewService()
	restarted.SetPolicySigner(priv, 5*time.Minute)
	p2, err := restarted.IssuePolicy("u-alice", "A-alice", base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d2, err := authv3.VerifyPolicy(priv.Public().(ed25519.PublicKey), p2, "A-alice", base.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if d2.Serial <= d1.Serial {
		t.Fatalf("serial after restart %d <= before %d", d2.Serial, d1.Serial)
	}
}
