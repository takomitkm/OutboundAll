package installer

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrPublicEndpoint marks a rejected public release endpoint.
var ErrPublicEndpoint = errors.New("installer: public endpoint check failed")

// maxPublicEndpointBody caps how much of a remote endpoint is read.
const maxPublicEndpointBody = 1 << 20

// PublicEndpointOptions configures the public release endpoint check. The
// resolver and dialer are seams so the policy can be tested without a real
// public host; RootCAs defaults to the system trust store, i.e. a certificate
// from a private CA is not a public certificate.
type PublicEndpointOptions struct {
	Resolver func(ctx context.Context, host string) ([]net.IP, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs  *x509.CertPool
	Client   *http.Client
	Timeout  time.Duration

	// ManifestURL, when set, is fetched and its signature verified against
	// TrustedSigners; the manifest must bind the payload URL.
	ManifestURL    string
	TrustedSigners []string
	// ExpectSHA256, when set, must match the fetched payload digest.
	ExpectSHA256 string
}

// PublicEndpointReport describes a verified public release endpoint.
type PublicEndpointReport struct {
	URL              string
	Addresses        []string
	TLSIssuer        string
	TLSNotAfter      time.Time
	PayloadSHA256    string
	ManifestVerified bool
}

// VerifyPublicReleaseEndpoint checks that a release endpoint is really
// public: HTTPS only, a globally routable address (not loopback, RFC1918,
// CGNAT/tailnet or IPv6 ULA) and a certificate chain that verifies against
// the trust store in use. When a manifest URL is given, the manifest must
// verify against the out-of-band trusted signer set and bind the payload URL.
func VerifyPublicReleaseEndpoint(ctx context.Context, rawURL string, opts PublicEndpointOptions) (PublicEndpointReport, error) {
	var report PublicEndpointReport
	u, err := url.Parse(rawURL)
	if err != nil {
		return report, fmt.Errorf("%w: %v", ErrPublicEndpoint, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return report, fmt.Errorf("%w: release endpoint must be HTTPS", ErrPublicEndpoint)
	}
	if u.Host == "" {
		return report, fmt.Errorf("%w: release endpoint has no host", ErrPublicEndpoint)
	}
	if u.User != nil {
		return report, fmt.Errorf("%w: release endpoint must not carry credentials", ErrPublicEndpoint)
	}
	host := u.Hostname()
	addresses, err := resolvePublicAddresses(ctx, host, opts.Resolver)
	if err != nil {
		return report, err
	}
	for _, ip := range addresses {
		if !isPubliclyRoutable(ip) {
			return report, fmt.Errorf("%w: %s resolves to %s which is not publicly routable", ErrPublicEndpoint, host, ip)
		}
	}
	report.URL = rawURL
	for _, ip := range addresses {
		report.Addresses = append(report.Addresses, ip.String())
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	// Redirects are not followed: a public endpoint could otherwise redirect
	// the fetch to http:// or to a private address and bypass the address and
	// scheme policy. A 3xx is treated as a non-200 and rejected.
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var client *http.Client
	if opts.Client != nil {
		clone := *opts.Client
		clone.CheckRedirect = noRedirect
		client = &clone
	} else {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: opts.RootCAs, MinVersion: tls.VersionTLS12},
		}
		if opts.Dialer != nil {
			transport.DialContext = opts.Dialer
		}
		client = &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: noRedirect}
	}

	payload, tlsState, err := fetchPublicBody(ctx, client, rawURL)
	if err != nil {
		return report, err
	}
	if tlsState == nil || len(tlsState.VerifiedChains) == 0 || len(tlsState.PeerCertificates) == 0 {
		return report, fmt.Errorf("%w: %s did not present a verified certificate chain", ErrPublicEndpoint, rawURL)
	}
	report.TLSIssuer = tlsState.PeerCertificates[0].Issuer.CommonName
	report.TLSNotAfter = tlsState.PeerCertificates[0].NotAfter
	sum := sha256.Sum256(payload)
	report.PayloadSHA256 = hex.EncodeToString(sum[:])
	if opts.ExpectSHA256 != "" && !strings.EqualFold(opts.ExpectSHA256, report.PayloadSHA256) {
		return report, fmt.Errorf("%w: payload digest %s does not match the expected %s", ErrPublicEndpoint, report.PayloadSHA256, opts.ExpectSHA256)
	}

	if opts.ManifestURL != "" {
		if len(opts.TrustedSigners) == 0 {
			return report, fmt.Errorf("%w: a manifest URL requires at least one trusted signer", ErrPublicEndpoint)
		}
		manifestBody, _, err := fetchPublicBody(ctx, client, opts.ManifestURL)
		if err != nil {
			return report, err
		}
		var m ReleaseManifest
		if err := json.Unmarshal(manifestBody, &m); err != nil {
			return report, fmt.Errorf("%w: manifest is not valid JSON: %v", ErrPublicEndpoint, err)
		}
		if m.URL != rawURL {
			return report, fmt.Errorf("%w: manifest binds %s, not %s", ErrPublicEndpoint, m.URL, rawURL)
		}
		if err := VerifyReleaseManifest(m, opts.TrustedSigners, time.Now()); err != nil {
			return report, fmt.Errorf("%w: manifest verification failed: %v", ErrPublicEndpoint, err)
		}
		if !strings.EqualFold(m.SHA256, report.PayloadSHA256) {
			return report, fmt.Errorf("%w: manifest digest does not match the served payload", ErrPublicEndpoint)
		}
		report.ManifestVerified = true
	}
	return report, nil
}

// resolvePublicAddresses resolves the endpoint host to IP addresses.
func resolvePublicAddresses(ctx context.Context, host string, resolver func(context.Context, string) ([]net.IP, error)) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if resolver == nil {
		resolver = func(ctx context.Context, host string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			out := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP)
			}
			return out, nil
		}
	}
	ips, err := resolver(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %s: %v", ErrPublicEndpoint, host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: %s did not resolve to any address", ErrPublicEndpoint, host)
	}
	return ips, nil
}

// isPubliclyRoutable rejects addresses that only exist inside a private
// network: loopback, RFC1918, CGNAT/tailscale (100.64.0.0/10), IPv6 ULA and
// link-local space.
func isPubliclyRoutable(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10: CGNAT space, also used by Tailscale/Headscale.
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		return true
	}
	// fc00::/7 (unique local, includes the Headscale ULA prefix) and
	// fe80::/10 (link-local) are covered by IsPrivate/IsLinkLocalUnicast;
	// anything else in the IPv6 space is treated as public.
	return true
}

// fetchPublicBody performs a GET with a hard body cap and requires a 200.
func fetchPublicBody(ctx context.Context, client *http.Client, rawURL string) ([]byte, *tls.ConnectionState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPublicEndpoint, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: fetch %s: %v", ErrPublicEndpoint, rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%w: %s returned HTTP %d", ErrPublicEndpoint, rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicEndpointBody))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: read %s: %v", ErrPublicEndpoint, rawURL, err)
	}
	return body, resp.TLS, nil
}
