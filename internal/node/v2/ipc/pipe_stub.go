//go:build !windows

package ipc

import (
	"errors"
	"net"
)

func listenNamedPipeCurrentUser(pipeName string) (net.Listener, error) {
	return nil, errors.New("node-ipc: named pipes unsupported on this platform")
}

func windowsPipePeer(c net.Conn) (Identity, error) {
	return Identity{}, errors.New("node-ipc: named pipes unsupported on this platform")
}
