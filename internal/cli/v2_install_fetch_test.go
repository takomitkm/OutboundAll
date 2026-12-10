package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPSFetcherFailsClosed(t *testing.T) {
	e := &HTTPSFetcher{}
	if _, err := e.Fetch("http://example.com/install.ps1"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP fetch not rejected by policy: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()
	e.AllowPlainHTTP = true
	if _, err := e.Fetch(srv.URL); err == nil {
		t.Fatal("non-200 response accepted")
	}
}

func TestHTTPSFetcherCapsPayloadSize(t *testing.T) {
	e := &HTTPSFetcher{MaxBytes: 8, AllowPlainHTTP: true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", 64)))
	}))
	defer srv.Close()
	if _, err := e.Fetch(srv.URL); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("oversized payload not rejected: %v", err)
	}
}

func TestHTTPSFetcherReturnsPayload(t *testing.T) {
	body := []byte("payload-bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	e := &HTTPSFetcher{AllowPlainHTTP: true}
	got, err := e.Fetch(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("wrong payload: %q", got)
	}
}
