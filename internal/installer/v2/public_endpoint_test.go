package installer

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newTestPublicEndpoint serves an HTTPS endpoint with a certificate issued by
// a test root for "releases.example.com" and returns the root pool plus a
// dialer that ignores the requested address.
func newTestPublicEndpoint(t *testing.T, handler http.HandlerFunc) (*x509.CertPool, func(ctx context.Context, network, addr string) (net.Conn, error)) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "outboundall test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "releases.example.com"},
		DNSNames:     []string{"releases.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	addr := strings.TrimPrefix(srv.URL, "https://")
	dialer := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	return pool, dialer
}

func publicResolver(ip string) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(ip)}, nil
	}
}

func TestVerifyPublicReleaseEndpointAcceptsTrustedPublicEndpoint(t *testing.T) {
	payload := []byte("payload-bytes")
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	report, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver: publicResolver("93.184.216.34"),
		Dialer:   dialer,
		RootCAs:  pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Addresses) != 1 || report.Addresses[0] != "93.184.216.34" {
		t.Fatalf("addresses=%v", report.Addresses)
	}
	if report.PayloadSHA256 == "" || report.ManifestVerified {
		t.Fatalf("report=%+v", report)
	}
	if report.TLSIssuer == "" {
		t.Fatal("TLS issuer not reported")
	}
}

func TestVerifyPublicReleaseEndpointRejectsUntrustedCertificate(t *testing.T) {
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	_ = pool
	_, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver: publicResolver("93.184.216.34"),
		Dialer:   dialer,
		// no RootCAs: the system trust store must not accept the test root
	})
	if err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("private-CA certificate accepted: %v", err)
	}
}

func TestVerifyPublicReleaseEndpointRejectsNonHTTPS(t *testing.T) {
	_, err := VerifyPublicReleaseEndpoint(context.Background(), "http://releases.example.com/install.ps1", PublicEndpointOptions{})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP accepted: %v", err)
	}
}

func TestVerifyPublicReleaseEndpointRejectsNonPublicAddresses(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "100.64.0.1", "fc00::1", "169.254.1.1"} {
		_, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
			Resolver: publicResolver(ip),
		})
		if err == nil || !strings.Contains(err.Error(), "not publicly routable") {
			t.Errorf("%s: non-public address accepted: %v", ip, err)
		}
	}
}

func TestVerifyPublicReleaseEndpointVerifiesManifest(t *testing.T) {
	payload := []byte("payload-bytes")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const payloadURL = "https://releases.example.com/install.ps1"
	manifest, err := SignRelease(payloadURL, payload, priv, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	manifestBody, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(manifestBody)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	report, err := VerifyPublicReleaseEndpoint(context.Background(), payloadURL, PublicEndpointOptions{
		Resolver:       publicResolver("93.184.216.34"),
		Dialer:         dialer,
		RootCAs:        pool,
		ManifestURL:    "https://releases.example.com/manifest.json",
		TrustedSigners: []string{hex.EncodeToString(pub)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.ManifestVerified {
		t.Fatal("manifest not verified")
	}

	// a signer outside the trust set must fail closed
	_, otherPub, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyPublicReleaseEndpoint(context.Background(), payloadURL, PublicEndpointOptions{
		Resolver:       publicResolver("93.184.216.34"),
		Dialer:         dialer,
		RootCAs:        pool,
		ManifestURL:    "https://releases.example.com/manifest.json",
		TrustedSigners: []string{hex.EncodeToString(otherPub)},
	})
	if err == nil || !strings.Contains(err.Error(), "manifest verification failed") {
		t.Fatalf("untrusted signer accepted: %v", err)
	}
}

func TestVerifyPublicReleaseEndpointRejectsManifestMismatch(t *testing.T) {
	payload := []byte("payload-bytes")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := SignRelease("https://releases.example.com/other.ps1", payload, priv, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	manifestBody, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(manifestBody)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	_, err = VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver:       publicResolver("93.184.216.34"),
		Dialer:         dialer,
		RootCAs:        pool,
		ManifestURL:    "https://releases.example.com/manifest.json",
		TrustedSigners: []string{hex.EncodeToString(pub)},
	})
	if err == nil || !strings.Contains(err.Error(), "binds") {
		t.Fatalf("manifest for another URL accepted: %v", err)
	}
}

func TestVerifyPublicReleaseEndpointRejectsDigestMismatch(t *testing.T) {
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("payload-bytes"))
	})
	_, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver:     publicResolver("93.184.216.34"),
		Dialer:       dialer,
		RootCAs:      pool,
		ExpectSHA256: strings.Repeat("ab", 32),
	})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("digest mismatch accepted: %v", err)
	}
}

func TestVerifyPublicReleaseEndpointDoesNotFollowRedirects(t *testing.T) {
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})
	_, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver: publicResolver("93.184.216.34"),
		Dialer:   dialer,
		RootCAs:  pool,
	})
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("redirect accepted: %v", err)
	}
	if targetHits != 0 {
		t.Fatalf("redirect target fetched %d times", targetHits)
	}
}

func TestVerifyPublicReleaseEndpointRejectsNonOKStatus(t *testing.T) {
	pool, dialer := newTestPublicEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	_, err := VerifyPublicReleaseEndpoint(context.Background(), "https://releases.example.com/install.ps1", PublicEndpointOptions{
		Resolver: publicResolver("93.184.216.34"),
		Dialer:   dialer,
		RootCAs:  pool,
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("HTTP 404 accepted: %v", err)
	}
}
