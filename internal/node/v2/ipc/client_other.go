//go:build !windows

package ipc

import (
	"context"
	"net"
	"time"
)

func dialIPC(ctx context.Context, d *net.Dialer, addr string) (net.Conn, error) {
	return d.DialContext(ctx, "unix", addr)
}

var _ = time.Second
