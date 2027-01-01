package cli

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	configv2 "github.com/takomitkm/outboundall/internal/configv2"
)

// parseUDPForward parses one "--udp-forward <listen_port>:<target>" value into
// a canonical mapping, where <target> is a literal loopback host:port.
//
// The family is inferred from the listen port's position in the list's family
// (default ipv4) and can be overridden with ":<family>". Supported forms:
//
//	9000:127.0.0.1:9001
//	9000:127.0.0.1:9001:ipv4
//	9000:127.0.0.1:9001:ipv6
func parseUDPForward(raw string) (configv2.UDPForward, error) {
	var f configv2.UDPForward
	parts := strings.Split(raw, ":")
	if len(parts) < 3 || len(parts) > 4 {
		return f, fmt.Errorf("invalid udp forward %q: want <listen_port>:127.0.0.1:<target_port>[:ipv4|ipv6]", raw)
	}
	port, err := strconv.Atoi(parts[0])
	if err != nil || port < 1 || port > 65535 {
		return f, fmt.Errorf("invalid udp forward listen_port %q", parts[0])
	}
	target := net.JoinHostPort(parts[1], parts[2])
	family := ""
	if len(parts) == 4 {
		family = parts[3]
		if family != configv2.UDPFamilyIPv4 && family != configv2.UDPFamilyIPv6 {
			return f, fmt.Errorf("invalid udp forward family %q", family)
		}
	}
	f = configv2.UDPForward{ListenPort: port, Target: target, Family: family}
	if err := validateOneUDPForward(f); err != nil {
		return f, err
	}
	return f, nil
}

func validateOneUDPForward(f configv2.UDPForward) error {
	return configv2.ValidateUDPForwards([]configv2.UDPForward{f})
}

// validateUDPForwards checks the whole list (including duplicate ports) using
// the canonical validator, so the CLI never writes a config the Node would
// reject on startup. An empty list is valid (feature off).
func validateUDPForwards(list []configv2.UDPForward) error {
	return configv2.ValidateUDPForwards(list)
}

// udpForwardFlag is a repeatable flag for explicit UDP mappings.
type udpForwardFlag []configv2.UDPForward

func (u *udpForwardFlag) String() string {
	out := make([]string, 0, len(*u))
	for _, f := range *u {
		out = append(out, fmt.Sprintf("%d:%s", f.ListenPort, f.Target))
	}
	return strings.Join(out, ",")
}

func (u *udpForwardFlag) Set(v string) error {
	f, err := parseUDPForward(v)
	if err != nil {
		return err
	}
	*u = append(*u, f)
	return nil
}
