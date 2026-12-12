//go:build linux

package v2

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// platformUDPPortBound verifies a listening UDP socket from Linux /proc/net/udp.
func platformUDPPortBound(port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 || !strings.HasSuffix(fields[1], want) {
				continue
			}
			if _, err := strconv.ParseUint(fields[1][strings.LastIndex(fields[1], ":")+1:], 16, 32); err == nil {
				fh.Close()
				return true
			}
		}
		fh.Close()
	}
	return false
}
