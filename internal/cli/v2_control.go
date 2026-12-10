package cli

import (
	"fmt"

	"github.com/takomitkm/outboundall/internal/errs"
)

func runV2Control(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 control serve --listen ... --store ... --headscale-url ... --api-key-env ... --tls-cert ... --tls-key ...", errs.ErrUsage)
	}
	switch args[0] {
	case "serve":
		return runV2ControlServe(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 control command %q", errs.ErrUsage, args[0])
	}
}
