package cli

import "errors"

// Enroller exchanges a one-time invite for a short-lived PreAuthKey through
// the 102 Control API. Implementations hold the management credential only
// on the control host; Nodes never see it.
type Enroller interface {
	Enroll(controlURL, token, verifiedUser string) (nodeID, preAuthKey string, err error)
}

type installDeps struct {
	enroll Enroller
	apply  func(planKey string) error
}

var errEnrollmentDisabled = errors.New("cli: enrollment is not configured")

// runInstallWithEnrollment performs automatic Control API enrollment before
// any local install step. On failure it aborts without applying anything.
// The issued key is held only in the in-memory enrollmentKeys map and is
// handed to tsnet through the environment by the detached-start seam.
func runInstallWithEnrollment(deps installDeps, controlURL, token, user, dataDir string, port int) error {
	if deps.enroll == nil || deps.apply == nil {
		return errEnrollmentDisabled
	}
	if controlURL == "" || token == "" || user == "" || dataDir == "" {
		return errors.New("cli: control url, token, user and data dir are required")
	}
	nodeID, key, err := deps.enroll.Enroll(controlURL, token, user)
	if err != nil {
		return err
	}
	if nodeID == "" || key == "" {
		return errEnrollmentDisabled
	}
	enrollmentKeys[dataDir] = key
	// The plan value passed to apply is the env var name, never the key.
	return deps.apply(planAuthKeyEnvName)
}

// planAuthKeyEnvName is the fixed environment variable tsnet reads. The plan
// seam receives this NAME, never the key value.
const planAuthKeyEnvName = "OUTBOUNDALL_TAILNET_AUTHKEY"
