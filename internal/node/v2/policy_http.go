package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxPolicyBytes = 64 << 10

// HTTPPolicyPuller fetches the signed policy from the Control API over HTTPS.
// The document is self-authenticating (ed25519), but transport confidentiality
// and integrity are still required: production rejects plain HTTP.
type HTTPPolicyPuller struct {
	URL            string
	Client         *http.Client
	AllowPlainHTTP bool // test-only escape hatch
}

func (p *HTTPPolicyPuller) Pull(ctx context.Context, userID string) ([]byte, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, errors.New("node-policy: user id required")
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("node-policy: invalid policy URL")
	}
	if u.Scheme != "https" && !(p.AllowPlainHTTP && u.Scheme == "http") {
		return nil, errors.New("node-policy: policy URL must be HTTPS")
	}
	q := u.Query()
	q.Set("user", userID)
	u.RawQuery = q.Encode()
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("node-policy: build request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("node-policy: fetch failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node-policy: fetch rejected with status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return nil, errors.New("node-policy: read response")
	}
	if len(body) > maxPolicyBytes {
		return nil, errors.New("node-policy: policy exceeds size limit")
	}
	return body, nil
}
