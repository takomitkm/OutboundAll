package cli

import (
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

// runtimeSessionCloser adapts Runtime's bridge to revoke.SessionCloser
// without exposing a revoke dependency to the bridge package.
type runtimeSessionCloser struct{ rt *noderuntime.Runtime }

func (c runtimeSessionCloser) RevokePeer(stableID string) int { return c.rt.RevokePeer(stableID) }
func (c runtimeSessionCloser) RevokeAll() int                 { return c.rt.RevokeAll() }
