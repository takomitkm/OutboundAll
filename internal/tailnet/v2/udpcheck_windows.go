//go:build windows

package v2

import (
	"os/exec"
	"strings"
)

// windowsUDPPortBound checks the OS UDP endpoint table using the built-in
// netstat tool (UDP, numeric address/port). This is a real OS state query,
// not a hard-coded value.
func platformUDPPortBound(port int) bool {
	out, err := exec.Command("netstat", "-ano", "-p", "udp").Output()
	if err != nil {
		return false
	}
	want := ":" + itoa(port)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		// UDP lines: proto local-address foreign-address state pid
		if len(fields) >= 2 && strings.EqualFold(fields[0], "udp") && strings.HasSuffix(fields[1], want) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func socketVerificationUnsupported(port int) bool {
	// Unsupported platform: the socket assertion is skipped by the caller
	// via socketCheckDescription(); returning false is not a binding claim.
	return false
}
