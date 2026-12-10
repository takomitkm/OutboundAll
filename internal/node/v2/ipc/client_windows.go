//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func dialIPC(ctx context.Context, d *net.Dialer, addr string) (net.Conn, error) {
	pathp, err := windows.UTF16PtrFromString(addr)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(pathp, windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	// Named pipes in byte mode work with os.File's Read/Write; use a simple
	// net.Conn adapter over the file handle.
	return &pipeConn{File: os.NewFile(uintptr(handle), addr), addr: addr}, nil
}

type pipeConn struct {
	*os.File
	addr string
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.addr) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.addr) }
func (c *pipeConn) SetDeadline(t time.Time) error {
	return c.File.SetDeadline(t)
}
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.File.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.File.SetWriteDeadline(t) }

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

var _ = fmt.Sprintf
var _ = syscall.Errno(0)
var _ = unsafe.Pointer(nil)
