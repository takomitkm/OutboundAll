//go:build !windows

package cli

import "os/exec"

func setDetachedNoWindow(cmd *exec.Cmd) {}
