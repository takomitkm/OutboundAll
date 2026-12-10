package cli

import (
	"strings"
	"testing"
)

func TestControlServeConfigRequiresTLSAndSecrets(t *testing.T) {
	good := controlServeConfig{
		Listen: "127.0.0.1:18443", Store: "/d/control.json",
		HeadscaleURL: "https://hs.example.com", APIKeyEnv: "HEADSCALE_API_KEY",
		TLSCert: "/d/cert.pem", TLSKey: "/d/key.pem",
	}
	if err := validateControlServeConfig(good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mut  func(c controlServeConfig) controlServeConfig
		want string
	}{
		{"no-listen", func(c controlServeConfig) controlServeConfig { c.Listen = ""; return c }, "listen"},
		{"no-store", func(c controlServeConfig) controlServeConfig { c.Store = ""; return c }, "store"},
		{"plain-http-headscale", func(c controlServeConfig) controlServeConfig { c.HeadscaleURL = "http://hs.example.com"; return c }, "HTTPS"},
		{"no-api-key-env", func(c controlServeConfig) controlServeConfig { c.APIKeyEnv = ""; return c }, "api-key-env"},
		{"no-tls", func(c controlServeConfig) controlServeConfig { c.TLSCert, c.TLSKey = "", ""; return c }, "TLS"},
		{"public-listen", func(c controlServeConfig) controlServeConfig { c.Listen = "0.0.0.0:18443"; return c }, "listen"},
	} {
		c := tc.mut(good)
		err := validateControlServeConfig(c)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
		} else if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}
