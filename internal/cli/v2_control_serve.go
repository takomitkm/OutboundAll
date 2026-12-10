package cli

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
)

// controlServeConfig configures the 102-side enrollment endpoint.
type controlServeConfig struct {
	Listen        string
	Store         string
	HeadscaleURL  string
	APIKeyEnv     string
	AdminTokenEnv string
	PolicyKeyEnv  string
	TLSCert       string
	TLSKey        string
}

// validateControlServeConfig enforces the deployment invariants: a listen
// address, a durable store, an HTTPS Headscale API, an API-key env var name
// (the key itself stays out of argv/files) and TLS termination.
func validateControlServeConfig(c controlServeConfig) error {
	if strings.TrimSpace(c.Listen) == "" {
		return errors.New("control serve: --listen is required")
	}
	if err := controlv2.ValidateListenAddress(c.Listen, nil); err != nil {
		return fmt.Errorf("control serve: %w", err)
	}
	if strings.TrimSpace(c.Store) == "" {
		return errors.New("control serve: --store is required (durable invite/catalog state)")
	}
	u, err := url.Parse(c.HeadscaleURL)
	if err != nil || u.Host == "" {
		return errors.New("control serve: --headscale-url must be a valid URL")
	}
	if u.Scheme != "https" {
		return errors.New("control serve: --headscale-url must be HTTPS")
	}
	if strings.TrimSpace(c.APIKeyEnv) == "" {
		return errors.New("control serve: --api-key-env is required (the key is read from the environment)")
	}
	if strings.TrimSpace(c.TLSCert) == "" || strings.TrimSpace(c.TLSKey) == "" {
		return errors.New("control serve: TLS cert and key are required (HTTPS only)")
	}
	return nil
}

var _ = fmt.Sprintf
