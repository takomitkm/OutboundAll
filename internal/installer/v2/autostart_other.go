//go:build !windows && !linux

package installer

import "errors"

// platformAutostartSetter is unsupported outside Windows (HKCU Run) and
// Linux (systemd --user); installs must fail closed rather than pretend.
func platformAutostartSetter() (AutostartSetter, error) {
	return nil, errors.New("installer: autostart unsupported on this platform")
}
