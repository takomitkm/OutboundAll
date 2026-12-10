package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPEnroller exchanges a one-time invite for a short-lived PreAuthKey via
// the 102 Control API. The management credential never leaves 102; this
// client only presents the invite token and the verified user identity.
type HTTPEnroller struct {
	Client *http.Client
	// AllowPlainHTTP is a test-only escape hatch. Production installs must
	// keep it false: the bootstrap and enrollment traffic is HTTPS-only.
	AllowPlainHTTP bool
}

type enrollResponse struct {
	NodeID     string `json:"node_id"`
	PreAuthKey string `json:"pre_auth_key"`
	Error      string `json:"error"`
}

// Enroll implements Enroller over HTTPS only. Any non-2xx status, malformed
// body, or missing field fails closed. The response body is never echoed in
// error text so a key can't leak into logs.
func (e *HTTPEnroller) Enroll(controlURL, token, verifiedUser string) (string, string, error) {
	u, err := url.Parse(controlURL)
	if err != nil || u.Host == "" {
		return "", "", errors.New("cli: control URL must have a host")
	}
	if u.Scheme != "https" && !(e.AllowPlainHTTP && u.Scheme == "http") {
		return "", "", errors.New("cli: control URL must be HTTPS with a host")
	}
	if token == "" || verifiedUser == "" {
		return "", "", errors.New("cli: invite token and verified user are required")
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	endpoint := strings.TrimRight(controlURL, "/") + "/enroll?token=" + url.QueryEscape(token)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", errors.New("cli: build enrollment request")
	}
	req.Header.Set("X-Verified-User", verifiedUser)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("cli: enrollment request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", "", errors.New("cli: read enrollment response")
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("cli: enrollment rejected with status %d", resp.StatusCode)
	}
	var out enrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", errors.New("cli: malformed enrollment response")
	}
	if out.Error != "" {
		return "", "", errors.New("cli: enrollment error: " + out.Error)
	}
	if out.NodeID == "" || out.PreAuthKey == "" {
		return "", "", errors.New("cli: enrollment response missing node id or key")
	}
	return out.NodeID, out.PreAuthKey, nil
}
