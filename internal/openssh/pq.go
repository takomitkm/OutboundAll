package openssh

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

var (
	ErrNoPQKEX              = errors.New("openssh: no approved post-quantum KEX")
	ErrKEXProbeFailed       = errors.New("openssh: kex capability probe failed")
	ApprovedPQKEXAlgorithms = []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
	}
)

// CheckClientPQKEX runs "<sshPath> -Q kex" and requires at least one approved
// hybrid KEX algorithm. It is deliberately capability-based: version numbers
// alone do not prove PQ support (the Windows System32 9.5p2 build has none).
func CheckClientPQKEX(sshPath string) ([]string, error) {
	if sshPath == "" {
		return nil, fmt.Errorf("%w: empty ssh path", ErrKEXProbeFailed)
	}
	out, err := exec.Command(sshPath, "-Q", "kex").Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKEXProbeFailed, err)
	}
	have := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		have[strings.TrimSpace(line)] = true
	}
	var found []string
	for _, alg := range ApprovedPQKEXAlgorithms {
		if have[alg] {
			found = append(found, alg)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoPQKEX, strings.TrimSpace(string(out)))
	}
	return found, nil
}
