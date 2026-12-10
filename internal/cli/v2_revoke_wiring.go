package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	authv3 "github.com/takomitkm/outboundall/internal/authorize/v3"
	canonical "github.com/takomitkm/outboundall/internal/configv2"
	noderuntime "github.com/takomitkm/outboundall/internal/node/v2"
)

const v3RegistryFileName = "authorize-v3.json"

func v3RegistryPath(cfg *canonical.Config) string {
	return filepath.Join(cfg.DataDir, v3RegistryFileName)
}

func loadOrCreateV3Registry(cfg *canonical.Config) *authv3.Registry {
	path := v3RegistryPath(cfg)
	if r, err := authv3.Load(path); err == nil {
		return r
	}
	r := authv3.NewRegistry()
	// Legacy peer-only registry migration is previewed by the Control API in a
	// later phase; it never silently grants user-level access here.
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = r.Save(path)
	return r
}

// caFilesFor resolves SSH User CA files from the conventional data-dir
// location (<dataDir>/ca/trusted_user_ca.pub + <dataDir>/ca/principals).
// Both absent means the legacy authorized_keys path. Exactly one present is a
// misconfiguration and must fail closed: a CA key without principals (or the
// reverse) would silently disable certificate auth.
func caFilesFor(cfg *canonical.Config) (noderuntime.CAFiles, error) {
	if cfg == nil || cfg.DataDir == "" {
		return noderuntime.CAFiles{}, nil
	}
	caPub := filepath.Join(cfg.DataDir, "ca", "trusted_user_ca.pub")
	principals := filepath.Join(cfg.DataDir, "ca", "principals")
	caOK := fileExists(caPub)
	pOK := fileExists(principals)
	switch {
	case !caOK && !pOK:
		return noderuntime.CAFiles{}, nil
	case caOK && pOK:
		return noderuntime.CAFiles{TrustedUserCAKeys: caPub, AuthorizedPrincipalsFile: principals}, nil
	case caOK:
		return noderuntime.CAFiles{}, fmt.Errorf("v2 node: CA key present but AuthorizedPrincipalsFile missing (%s); refusing to start with half-configured CA auth", principals)
	default:
		return noderuntime.CAFiles{}, errors.New("v2 node: AuthorizedPrincipalsFile present but TrustedUserCAKeys missing; refusing to start with half-configured CA auth")
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// runtimeSessionCloser adapts Runtime's bridge to revoke.SessionCloser
// without exposing a revoke dependency to the bridge package.
type runtimeSessionCloser struct{ rt *noderuntime.Runtime }

func (c runtimeSessionCloser) RevokePeer(stableID string) int { return c.rt.RevokePeer(stableID) }
func (c runtimeSessionCloser) RevokeAll() int                 { return c.rt.RevokeAll() }
