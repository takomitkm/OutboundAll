package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	controlv2 "github.com/takomitkm/outboundall/internal/control/v2"
	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
)

func runV2Admin(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 admin invite create --user <headscale-user>", errs.ErrUsage)
	}
	switch args[0] {
	case "invite":
		return runV2AdminInvite(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 admin command %q", errs.ErrUsage, args[0])
	}
}

func runV2AdminInvite(args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return fmt.Errorf("%w: v2 admin invite create --user <headscale-user>", errs.ErrUsage)
	}
	fs := flag.NewFlagSet("v2 admin invite create", flag.ContinueOnError)
	user := fs.String("user", "", "Headscale user id")
	controlDir := fs.String("control-dir", os.Getenv("OUTBOUNDALL_CONTROL_DIR"), "Control service data directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *user == "" || *controlDir == "" {
		return fmt.Errorf("%w: --user and --control-dir are required", errs.ErrUsage)
	}
	_ = os.MkdirAll(*controlDir, 0o700)
	svc := controlv2.NewService()
	inv, err := svc.CreateInvite(*user)
	if err != nil {
		return err
	}
	installCmd := fmt.Sprintf("irm https://control.example.invalid/install.ps1?token=%s | iex", inv.Token)
	fmt.Println("INVITE CREATED")
	fmt.Printf("USER          = %s\n", inv.UserID)
	fmt.Printf("NODE-NAME     = %s\n", inv.NodeName)
	fmt.Printf("TOKEN         = %s\n", inv.Token)
	fmt.Printf("EXPIRES-AT    = %s\n", inv.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Printf("ONE-LINE      = %s\n", installCmd)
	fmt.Println("NOTE: Headscale HTTP enrollment is injected server-side; this token is one-time and bound to USER.")
	return nil
}

// enrollNodeFromIPC is shared by the node enrollment command added later.
func enrollNodeFromIPC(dataDir string) (ipc.NodeStatus, error) {
	c, err := newV2IPCClient(dataDir)
	if err != nil {
		return ipc.NodeStatus{}, err
	}
	return c.Status(context.Background())
}
