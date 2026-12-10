package cli

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const defaultMaxBootstrapBytes = 1 << 20 // 1 MiB: installer scripts are small

// HTTPSFetcher downloads the hosted installer payload with an HTTPS-only
// policy, a size cap, and a timeout. It is the only network path of the
// bootstrap gate.
type HTTPSFetcher struct {
	AllowPlainHTTP bool // test-only escape hatch; production must keep false
	MaxBytes       int64
	Client         *http.Client
}

var errBootstrapTooLarge = errors.New("cli: bootstrap payload exceeds size limit")

// Fetch implements BootstrapFetcher.
func (e *HTTPSFetcher) Fetch(rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, errBootstrapRejected
	}
	if u.Scheme != "https" && !(e.AllowPlainHTTP && u.Scheme == "http") {
		return nil, errors.New("cli: bootstrap URL must be HTTPS")
	}
	limit := e.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBootstrapBytes
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, fmt.Errorf("cli: bootstrap fetch failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cli: bootstrap fetch rejected with status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errors.New("cli: bootstrap fetch read failed")
	}
	if int64(len(body)) > limit {
		return nil, errBootstrapTooLarge
	}
	return body, nil
}
