package cli

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/takomitkm/outboundall/internal/errs"
	"github.com/takomitkm/outboundall/internal/node/v2/ipc"
)

// runV2Access exposes the four distinct revocation operations. It never
// conflates app authorization, Headscale node expiry, and local uninstall.
func runV2Access(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: v2 access revoke-device|revoke-user|revoke-node|uninstall", errs.ErrUsage)
	}
	switch args[0] {
	case "revoke-device":
		return runV2RevokeDevice(args[1:])
	case "revoke-user":
		return runV2RevokeUser(args[1:])
	case "revoke-node":
		return runV2RevokeNode(args[1:])
	case "uninstall":
		return runV2Uninstall(args[1:])
	default:
		return fmt.Errorf("%w: unknown v2 access command %q", errs.ErrUsage, args[0])
	}
}

func accessIPC(dataDir string) (*ipc.Client, error) {
	dir, err := v2NodeDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	return newV2IPCClient(dir)
}

func runV2RevokeDevice(args []string) error {
	fs := flag.NewFlagSet("v2 access revoke-device", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: revoke-device requires <peer-stable-id>", errs.ErrUsage)
	}
	c, err := accessIPC(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpRevokeDevice, Args: map[string]string{"stable_id": fs.Arg(0)}})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: revoke-device: %s", errs.ErrGeneric, resp.Error)
	}
	fmt.Printf("DEVICE REVOKED stable_id=%s closed_sessions=%d\n", fs.Arg(0), closedFrom(resp))
	return nil
}

func runV2RevokeUser(args []string) error {
	fs := flag.NewFlagSet("v2 access revoke-user", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: revoke-user requires <headscale-user-id>", errs.ErrUsage)
	}
	c, err := accessIPC(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpRevokeUser, Args: map[string]string{"user_id": fs.Arg(0)}})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: revoke-user: %s", errs.ErrGeneric, resp.Error)
	}
	fmt.Printf("USER REVOKED user_id=%s closed_sessions=%d\n", fs.Arg(0), closedFrom(resp))
	return nil
}

func runV2RevokeNode(args []string) error {
	fs := flag.NewFlagSet("v2 access revoke-node", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	mode := fs.String("mode", "expire", "expire|remove")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: revoke-node requires <node-id>", errs.ErrUsage)
	}
	if *mode != "expire" && *mode != "remove" {
		return fmt.Errorf("%w: mode must be expire or remove", errs.ErrUsage)
	}
	c, err := accessIPC(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpRevokeNode, Args: map[string]string{"node_id": fs.Arg(0), "mode": *mode}})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: revoke-node: %s", errs.ErrGeneric, resp.Error)
	}
	fmt.Printf("HEADSCALE NODE REVOKED node=%s mode=%s\n", fs.Arg(0), *mode)
	return nil
}

func runV2Uninstall(args []string) error {
	fs := flag.NewFlagSet("v2 access uninstall", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "v2 Node data directory")
	keepData := fs.Bool("keep-data", false, "keep local data after uninstall")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: uninstall requires <node-id>", errs.ErrUsage)
	}
	c, err := accessIPC(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Call(ctx, ipc.Request{Version: 1, Op: ipc.OpUninstallNode, Args: map[string]string{
		"node_id": fs.Arg(0), "keep_data": fmt.Sprintf("%t", *keepData),
	}})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: uninstall: %s", errs.ErrGeneric, resp.Error)
	}
	fmt.Printf("NODE UNINSTALLED node=%s keep_data=%t\n", fs.Arg(0), *keepData)
	return nil
}

func closedFrom(resp ipc.Response) int {
	if resp.Status == nil {
		return 0
	}
	return resp.Status.ActiveSessions
}
