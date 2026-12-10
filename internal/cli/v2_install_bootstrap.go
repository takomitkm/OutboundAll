package cli

import (
	"errors"
	"time"

	installer "github.com/takomitkm/outboundall/internal/installer/v2"
)

// BootstrapFetcher retrieves the hosted installer payload. Implementations
// must be HTTPS-only and size-limited.
type BootstrapFetcher interface {
	Fetch(url string) ([]byte, error)
}

type bootstrapDeps struct {
	fetch BootstrapFetcher
	// verify is injectable so tests can exercise the gate; production uses
	// installer.VerifyRelease.
	verify func(m installer.ReleaseManifest, payload []byte, now time.Time) error
	apply  func(payload []byte) error
}

var errBootstrapRejected = errors.New("cli: bootstrap release rejected")

// runBootstrapInstall is the hosted one-line install gate:
// validate manifest shape -> fetch -> verify signature+digest -> apply.
// No download happens for an invalid manifest, and no payload reaches apply
// unless the signature and digest both verify.
func runBootstrapInstall(deps bootstrapDeps, m installer.ReleaseManifest, now time.Time) error {
	if deps.fetch == nil || deps.apply == nil {
		return errEnrollmentDisabled
	}
	if err := installer.ValidateRelease(m, now); err != nil {
		return err
	}
	payload, err := deps.fetch.Fetch(m.URL)
	if err != nil {
		return err
	}
	verify := deps.verify
	if verify == nil {
		verify = installer.VerifyRelease
	}
	if err := verify(m, payload, now); err != nil {
		return err
	}
	return deps.apply(payload)
}
