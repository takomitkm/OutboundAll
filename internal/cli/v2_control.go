package cli

import (
	"fmt"

	"github.com/takomitkm/outboundall/internal/errs"
)

func runV2Control(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 control install-user --base-dir ... --unit-dir ... --listen ... --headscale-url ... --tls-cert ... --tls-key ... --api-key-file ...; v2 control install-system --base-dir ... --listen ... --headscale-url ... --tls-cert ... --tls-key ... --api-key-file ...; v2 control serve --listen ... --store ... --headscale-url ... --api-key-env ... --tls-cert ... --tls-key ...", errs.ErrUsage)
	}
	switch args[0] {
	case "install-user":
		return runV2ControlInstallUser(args[1:])
	case "install-system":
		return runV2ControlInstallSystem(args[1:])
	case "serve":
		return runV2ControlServe(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 control command %q", errs.ErrUsage, args[0])
	}
}
