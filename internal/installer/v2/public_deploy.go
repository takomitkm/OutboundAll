package installer

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// ErrPublicDeployConfig marks an invalid public-endpoint deployment config.
var ErrPublicDeployConfig = errors.New("installer: public deploy config invalid")

// PublicDeployConfig describes the DNS name and certificate material destined
// for a public release endpoint. Verification is entirely offline: no DNS or
// network request is made here.
type PublicDeployConfig struct {
	URL         string
	DNSName     string
	CertPEM     []byte
	KeyPEM      []byte
	RootCAs     *x509.CertPool
	RenewBefore time.Duration
	Now         time.Time
}

// PublicDeployReport describes the verified deployment artifacts.
type PublicDeployReport struct {
	Host      string
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
	Issuer    string
}

// ValidatePublicDeploy verifies that a configured DNS name and certificate can
// be deployed as a public release endpoint. It checks the URL/DNS contract,
// the certificate SAN, the trust chain, the key match and the validity window.
func ValidatePublicDeploy(cfg PublicDeployConfig) (PublicDeployReport, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: URL: %v", ErrPublicDeployConfig, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: URL must be HTTPS without credentials", ErrPublicDeployConfig)
	}
	if u.Hostname() == "" || !strings.EqualFold(u.Hostname(), cfg.DNSName) {
		return PublicDeployReport{}, fmt.Errorf("%w: URL host does not match the configured DNS name", ErrPublicDeployConfig)
	}
	if err := validatePublicDNSName(cfg.DNSName); err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: %v", ErrPublicDeployConfig, err)
	}
	if len(cfg.CertPEM) == 0 || len(cfg.KeyPEM) == 0 {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate and key are required", ErrPublicDeployConfig)
	}
	cert, err := tls.X509KeyPair(cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate/key pair: %v", ErrPublicDeployConfig, err)
	}
	if len(cert.Certificate) == 0 {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate chain is empty", ErrPublicDeployConfig)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: parse leaf certificate: %v", ErrPublicDeployConfig, err)
	}
	cert.Leaf = leaf
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		inter, err := x509.ParseCertificate(der)
		if err != nil {
			return PublicDeployReport{}, fmt.Errorf("%w: parse intermediate: %v", ErrPublicDeployConfig, err)
		}
		intermediates.AddCert(inter)
	}
	if leaf.IsCA {
		return PublicDeployReport{}, fmt.Errorf("%w: leaf certificate is a CA", ErrPublicDeployConfig)
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := leaf.VerifyHostname(cfg.DNSName); err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate SAN does not cover %s: %v", ErrPublicDeployConfig, cfg.DNSName, err)
	}
	if now.Before(leaf.NotBefore) {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate is not valid yet", ErrPublicDeployConfig)
	}
	renewBefore := cfg.RenewBefore
	if renewBefore <= 0 {
		renewBefore = 7 * 24 * time.Hour
	}
	if remaining := leaf.NotAfter.Sub(now); remaining < renewBefore {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate expires in %s, want at least %s", ErrPublicDeployConfig, remaining.Round(time.Hour), renewBefore)
	}
	roots := cfg.RootCAs
	if roots == nil {
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			return PublicDeployReport{}, fmt.Errorf("%w: load system trust store: %v", ErrPublicDeployConfig, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: cfg.DNSName, Roots: roots, Intermediates: intermediates, CurrentTime: now,
	}); err != nil {
		return PublicDeployReport{}, fmt.Errorf("%w: certificate does not chain to the trust store: %v", ErrPublicDeployConfig, err)
	}
	return PublicDeployReport{
		Host: cfg.DNSName, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		DNSNames: append([]string(nil), leaf.DNSNames...), Issuer: leaf.Issuer.CommonName,
	}, nil
}

// validatePublicDNSName rejects IP literals, private suffixes and malformed
// FQDNs. A public release endpoint must have a real DNS name.
func validatePublicDNSName(name string) error {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if host == "" || len(host) > 253 {
		return errors.New("DNS name is empty or too long")
	}
	if net.ParseIP(host) != nil {
		return errors.New("DNS name is an IP literal")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".home.arpa") {
		return errors.New("DNS name is a private/special-use name")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return errors.New("DNS name has no TLD")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("malformed DNS label %q", label)
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return fmt.Errorf("malformed DNS label %q", label)
		}
	}
	tld := labels[len(labels)-1]
	for _, r := range tld {
		if r >= '0' && r <= '9' {
			return errors.New("numeric TLD")
		}
	}
	return nil
}
