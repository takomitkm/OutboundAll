package runtime

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPPolicyPuller(t *testing.T) {
	var gotUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser = r.URL.Query().Get("user")
		_, _ = w.Write([]byte(`{"doc":{},"sig":"00"}`))
	}))
	defer srv.Close()
	p := &HTTPPolicyPuller{URL: srv.URL, Client: srv.Client(), AllowPlainHTTP: true}
	body, err := p.Pull(context.Background(), "u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if gotUser != "u-alice" || !strings.Contains(string(body), "doc") {
		t.Fatalf("pull shape wrong: user=%q body=%s", gotUser, body)
	}
	// non-200 fails
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer bad.Close()
	p2 := &HTTPPolicyPuller{URL: bad.URL, Client: bad.Client(), AllowPlainHTTP: true}
	if _, err := p2.Pull(context.Background(), "u-alice"); err == nil {
		t.Fatal("non-200 accepted")
	}
	// https-only default
	p3 := &HTTPPolicyPuller{URL: "http://102.example.com"}
	if _, err := p3.Pull(context.Background(), "u-alice"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP accepted: %v", err)
	}
	// oversized response is rejected
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxPolicyBytes+1))
	}))
	defer big.Close()
	p4 := &HTTPPolicyPuller{URL: big.URL, Client: big.Client(), AllowPlainHTTP: true}
	if _, err := p4.Pull(context.Background(), "u-alice"); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("oversized policy accepted: %v", err)
	}
}
