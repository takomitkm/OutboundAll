//go:build windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"strings"
	"unsafe"

	"syscall"

	"golang.org/x/sys/windows"
)

// listenNamedPipeCurrentUser creates a named pipe whose DACL grants only the
// current user's SID. The SDDL is produced via advapi32 rather than hand-built
// ACL structures, which keeps security descriptor construction to one Win32 call.
func listenNamedPipeCurrentUser(pipeName string) (net.Listener, error) {
	if !strings.HasPrefix(pipeName, `\.\pipe\`) {
		pipeName = `\.\pipe\` + pipeName
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	sid, _, _, err := windows.LookupSID("", u.Username)
	if err != nil {
		return nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)", sid.String())
	sddlPtr, err := windows.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if err := convertStringSDToSecurityDescriptor(sddlPtr, &sd); err != nil {
		return nil, err
	}
	defer windows.LocalFree((windows.Handle)(unsafe.Pointer(sd)))

	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	pathp, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateNamedPipe(
		pathp,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1,
		4096, 4096, 0, sa,
	)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(handle), pipeName)
	ln, err := net.FileListener(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return ln, nil
}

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
