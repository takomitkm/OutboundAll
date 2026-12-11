package installer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func deployFixture(t *testing.T, host string, notAfter time.Time, isCA bool) PublicDeployConfig {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "deploy test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host},
		DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: isCA, BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return PublicDeployConfig{
		URL: "https://" + host + "/install.ps1", DNSName: host,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		RootCAs: pool, RenewBefore: 7 * 24 * time.Hour, Now: now,
	}
}

func TestValidatePublicDeployAcceptsValidConfig(t *testing.T) {
	cfg := deployFixture(t, "releases.example.com", time.Now().Add(90*24*time.Hour), false)
	report, err := ValidatePublicDeploy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.Host != cfg.DNSName || report.Issuer == "" || len(report.DNSNames) == 0 {
		t.Fatalf("report=%+v", report)
	}
}

func TestValidatePublicDeployRejectsURLAndDNS(t *testing.T) {
	valid := deployFixture(t, "releases.example.com", time.Now().Add(90*24*time.Hour), false)
	cases := []struct {
		name   string
		mutate func(*PublicDeployConfig)
		want   string
	}{
		{"host mismatch", func(c *PublicDeployConfig) { c.DNSName = "other.example.com" }, "does not match"},
		{"http url", func(c *PublicDeployConfig) { c.URL = "http://releases.example.com/install.ps1" }, "HTTPS"},
		{"userinfo", func(c *PublicDeployConfig) { c.URL = "https://user:pass@releases.example.com/install.ps1" }, "credentials"},
		{"ip literal", func(c *PublicDeployConfig) { c.URL = "https://93.184.216.34/install.ps1"; c.DNSName = "93.184.216.34" }, "IP literal"},
		{"localhost", func(c *PublicDeployConfig) { c.URL = "https://localhost/install.ps1"; c.DNSName = "localhost" }, "private"},
		{"dot-local", func(c *PublicDeployConfig) {
			c.URL = "https://releases.local/install.ps1"
			c.DNSName = "releases.local"
		}, "private"},
		{"empty label", func(c *PublicDeployConfig) {
			c.URL = "https://a..example.com/install.ps1"
			c.DNSName = "a..example.com"
		}, "malformed DNS label"},
		{"numeric tld", func(c *PublicDeployConfig) {
			c.URL = "https://releases.example.123/install.ps1"
			c.DNSName = "releases.example.123"
		}, "numeric TLD"},
	}
	for _, tc := range cases {
		cfg := valid
		tc.mutate(&cfg)
		if _, err := ValidatePublicDeploy(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestValidatePublicDeployRejectsBadCertificate(t *testing.T) {
	valid := deployFixture(t, "releases.example.com", time.Now().Add(90*24*time.Hour), false)
	cases := []struct {
		name   string
		mutate func(*PublicDeployConfig)
		want   string
	}{
		{"missing key", func(c *PublicDeployConfig) { c.KeyPEM = nil }, "certificate and key are required"},
		{"key mismatch", func(c *PublicDeployConfig) {
			other := deployFixture(t, "other.example.com", time.Now().Add(90*24*time.Hour), false)
			c.KeyPEM = other.KeyPEM
		}, "certificate/key pair"},
		{"expiring soon", func(c *PublicDeployConfig) {
			short := deployFixture(t, "releases.example.com", time.Now().Add(24*time.Hour), false)
			c.CertPEM, c.KeyPEM = short.CertPEM, short.KeyPEM
		}, "expires in"},
		{"leaf is CA", func(c *PublicDeployConfig) {
			caLeaf := deployFixture(t, "releases.example.com", time.Now().Add(90*24*time.Hour), true)
			c.CertPEM, c.KeyPEM = caLeaf.CertPEM, caLeaf.KeyPEM
		}, "CA"},
		{"no trusted roots", func(c *PublicDeployConfig) { c.RootCAs = x509.NewCertPool() }, "does not chain"},
	}
	for _, tc := range cases {
		cfg := valid
		tc.mutate(&cfg)
		if _, err := ValidatePublicDeploy(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestValidatePublicDeployRejectsSANMismatch(t *testing.T) {
	// The certificate is issued for releases.example.com but the config asks
	// for a different public name (host equality with the URL still holds).
	certCfg := deployFixture(t, "releases.example.com", time.Now().Add(90*24*time.Hour), false)
	cfg := PublicDeployConfig{
		URL: "https://other.example.com/install.ps1", DNSName: "other.example.com",
		CertPEM: certCfg.CertPEM, KeyPEM: certCfg.KeyPEM, RootCAs: certCfg.RootCAs, Now: time.Now(), RenewBefore: 7 * 24 * time.Hour,
	}
	if _, err := ValidatePublicDeploy(cfg); err == nil || !strings.Contains(err.Error(), "SAN") {
		t.Fatalf("SAN mismatch accepted: %v", err)
	}
}

func TestValidatePublicDeployRejectsShortValidity(t *testing.T) {
	cfg := deployFixture(t, "releases.example.com", time.Now().Add(24*time.Hour), false)
	cfg.RenewBefore = 7 * 24 * time.Hour
	if _, err := ValidatePublicDeploy(cfg); err == nil || !strings.Contains(err.Error(), "expires in") {
		t.Fatalf("certificate about to expire accepted: %v", err)
	}
}
