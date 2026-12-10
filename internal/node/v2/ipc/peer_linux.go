//go:build linux

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"syscall"
)

func unixPeerCred(uc *net.UnixConn) (Identity, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return Identity{}, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Identity{}, err
	}
	if cerr != nil {
		return Identity{}, cerr
	}
	if cred == nil {
		return Identity{}, fmt.Errorf("node-ipc: no peer credential")
	}
	u, err := user.LookupId(fmt.Sprintf("%d", cred.Uid))
	if err != nil {
		return Identity{}, err
	}
	return Identity{UID: u.Uid, SID: "", User: u.Username}, nil
}

func unixPeer(c net.Conn) (Identity, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Identity{}, errors.New("node-ipc: not a unix connection")
	}
	return unixPeerCred(uc)
}
