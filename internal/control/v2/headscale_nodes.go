package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNodeList is returned when Headscale's node list cannot be trusted.
var ErrNodeList = errors.New("control: headscale node list failed")

// HeadscaleNode is the subset of the Headscale node API needed for automatic
// policy-device discovery. The API returns string ids even though the CLI
// prints numeric ids.
type HeadscaleNode struct {
	ID      string `json:"id"`
	NodeKey string `json:"nodeKey"`
	Name    string `json:"name"`
	User    struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"user"`
}

// NodeLister lists all Headscale nodes. Implementations must use the
// management API; the API key never leaves the Control host.
type NodeLister interface {
	ListNodes(ctx context.Context) ([]HeadscaleNode, error)
}

// HeadscaleNodeLister fetches the node list from Headscale's management API.
type HeadscaleNodeLister struct {
	BaseURL        string
	APIKey         string
	Client         *http.Client
	AllowPlainHTTP bool // test-only escape hatch; production must be false
}

// ListNodes implements NodeLister. The management API key is sent only in the
// Authorization header, never in a URL; responses are size-capped and error
// messages never echo the key or body.
func (h *HeadscaleNodeLister) ListNodes(ctx context.Context) ([]HeadscaleNode, error) {
	u, err := url.Parse(h.BaseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid headscale base URL", ErrNodeList)
	}
	if u.Scheme != "https" && !(h.AllowPlainHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("%w: headscale base URL must be HTTPS", ErrNodeList)
	}
	if strings.TrimSpace(h.APIKey) == "" {
		return nil, fmt.Errorf("%w: api key required", ErrNodeList)
	}
	endpoint := strings.TrimRight(h.BaseURL, "/") + "/api/v1/node"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request", ErrNodeList)
	}
	req.Header.Set("Authorization", "Bearer "+h.APIKey)
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: request failed", ErrNodeList)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response", ErrNodeList)
	}
	if len(raw) > 4<<20 {
		return nil, fmt.Errorf("%w: response exceeds size limit", ErrNodeList)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrNodeList, resp.StatusCode)
	}
	var out struct {
		Nodes []HeadscaleNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%w: malformed response", ErrNodeList)
	}
	return out.Nodes, nil
}
