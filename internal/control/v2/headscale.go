package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultPreAuthTTL = 30 * time.Minute

// HeadscaleIssuer mints short-lived, single-use Headscale PreAuthKeys through
// the management HTTP API. It runs only on the protected control host; the
// API key never reaches a Node.
type HeadscaleIssuer struct {
	BaseURL        string
	APIKey         string
	Client         *http.Client
	AllowPlainHTTP bool // test-only escape hatch; production must be false
	TTL            time.Duration
}

type headscaleKeyResponse struct {
	PreAuthKey struct {
		Key string `json:"key"`
	} `json:"preAuthKey"`
	Error string `json:"error"`
}

// IssuePreAuthKey implements KeyIssuer. The request creates a non-reusable,
// non-ephemeral key bound to the given Headscale user id with a short expiry.
func (h *HeadscaleIssuer) IssuePreAuthKey(userID string) (string, error) {
	u, err := url.Parse(h.BaseURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: invalid headscale base URL", ErrKeyIssue)
	}
	if u.Scheme != "https" && !(h.AllowPlainHTTP && u.Scheme == "http") {
		return "", fmt.Errorf("%w: headscale base URL must be HTTPS", ErrKeyIssue)
	}
	if strings.TrimSpace(userID) == "" || h.APIKey == "" {
		return "", fmt.Errorf("%w: user id and api key are required", ErrKeyIssue)
	}
	ttl := h.TTL
	if ttl <= 0 {
		ttl = defaultPreAuthTTL
	}
	body, err := json.Marshal(map[string]any{
		"user":       userID,
		"reusable":   false,
		"ephemeral":  false,
		"expiration": time.Now().Add(ttl).UTC().Format(time.RFC3339),
	})
	if err != nil {
		return "", fmt.Errorf("%w: encode request", ErrKeyIssue)
	}
	endpoint := strings.TrimRight(h.BaseURL, "/") + "/api/v1/preauthkey"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("%w: build request", ErrKeyIssue)
	}
	req.Header.Set("Authorization", "Bearer "+h.APIKey)
	req.Header.Set("Content-Type", "application/json")
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: request failed", ErrKeyIssue)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("%w: read response", ErrKeyIssue)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: headscale rejected the request with status %d", ErrKeyIssue, resp.StatusCode)
	}
	var out headscaleKeyResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("%w: malformed response", ErrKeyIssue)
	}
	if out.Error != "" {
		return "", fmt.Errorf("%w: %s", ErrKeyIssue, out.Error)
	}
	if out.PreAuthKey.Key == "" {
		return "", errors.New("control: headscale response missing preauth key")
	}
	return out.PreAuthKey.Key, nil
}
