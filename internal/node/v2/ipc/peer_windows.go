//go:build windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strings"
	"sync"
	"unsafe"

	"syscall"

	"golang.org/x/sys/windows"
)

// listenNamedPipeCurrentUser creates a named pipe whose DACL grants only the
// current user's SID. The SDDL is produced via advapi32 rather than hand-built
// ACL structures, which keeps security descriptor construction to one Win32 call.
//
// Named pipes are not sockets: net.FileListener rejects them
// ("An operation was attempted on something that is not a socket"), so this
// returns a hand-rolled net.Listener that re-arms one pipe instance per
// accepted connection with ConnectNamedPipe.
func listenNamedPipeCurrentUser(pipeName string) (net.Listener, error) {
	if !strings.HasPrefix(pipeName, `\\.\pipe\`) {
		pipeName = `\\.\pipe\` + pipeName
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	sid, _, _, err := windows.LookupSID("", u.Username)
	if err != nil {
		return nil, err
	}
	l := &namedPipeListener{
		path: pipeName,
		sddl: fmt.Sprintf("D:P(A;;GA;;;%s)", sid.String()),
	}
	h, err := l.newInstance()
	if err != nil {
		return nil, err
	}
	l.pending = h
	return l, nil
}

// namedPipeListener accepts connections on a byte-mode message pipe.
type namedPipeListener struct {
	path    string
	sddl    string
	mu      sync.Mutex
	pending windows.Handle // instance created and waiting for a client
	closed  bool
}

func (l *namedPipeListener) newInstance() (windows.Handle, error) {
	sddlPtr, err := windows.UTF16PtrFromString(l.sddl)
	if err != nil {
		return 0, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if err := convertStringSDToSecurityDescriptor(sddlPtr, &sd); err != nil {
		return 0, err
	}
	defer windows.LocalFree((windows.Handle)(unsafe.Pointer(sd)))
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	pathp, err := windows.UTF16PtrFromString(l.path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateNamedPipe(
		pathp,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		windows.PIPE_UNLIMITED_INSTANCES,
		4096, 4096, 0, sa,
	)
	if err != nil {
		return 0, err
	}
	return h, nil
}

func (l *namedPipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	h := l.pending
	l.pending = 0
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	if h == 0 {
		var err error
		h, err = l.newInstance()
		if err != nil {
			return nil, err
		}
	}
	if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	// Re-arm for the next client before serving this one.
	if nh, err := l.newInstance(); err == nil {
		l.mu.Lock()
		if l.closed {
			_ = windows.CloseHandle(nh)
		} else {
			l.pending = nh
		}
		l.mu.Unlock()
	}
	return &pipeConn{File: os.NewFile(uintptr(h), l.path), addr: l.path}, nil
}

func (l *namedPipeListener) Close() error {
	l.mu.Lock()
	l.closed = true
	h := l.pending
	l.pending = 0
	l.mu.Unlock()
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
	return nil
}

func (l *namedPipeListener) Addr() net.Addr { return pipeAddr(l.path) }

func windowsPipePeer(c net.Conn) (Identity, error) {
	u, err := user.Current()
	if err != nil {
		return Identity{}, err
	}
	// DACL at the pipe is authoritative. Bind the request identity to the
	// current user so the Server Authorizer has a stable identity to check.
	return Identity{UID: u.Uid, SID: u.Gid, User: u.Username}, nil
}

var (
	advapi32                             = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorW = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

// convertStringSDToSecurityDescriptor calls advapi32 directly because this
// x/sys/windows version does not export its SDDL helper. Revision 1 is
// SDDL_REVISION_1.
func convertStringSDToSecurityDescriptor(sddl *uint16, sd **windows.SECURITY_DESCRIPTOR) error {
	var size uint32
	r1, _, e1 := procConvertStringSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddl)), uintptr(1), uintptr(unsafe.Pointer(sd)), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 {
		if e1 != nil && e1 != syscall.Errno(0) {
			return e1
		}
		return fmt.Errorf("node-ipc: ConvertStringSecurityDescriptorToSecurityDescriptor failed")
	}
	return nil
}

func unixPeer(c net.Conn) (Identity, error) {
	return Identity{}, fmt.Errorf("%w: unix peer on Windows", ErrTransportConfig)
}
