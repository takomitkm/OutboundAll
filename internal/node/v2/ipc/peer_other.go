//go:build !windows && !linux

package ipc

import (
	"errors"
	"net"
)

func unixPeer(c net.Conn) (Identity, error) {
	return Identity{}, errors.New("node-ipc: peer credentials unsupported on this platform")
}

func unixPeerCred(uc *net.UnixConn) (Identity, error) {
	return Identity{}, errors.New("node-ipc: peer credentials unsupported on this platform")
}

func listenNamedPipeCurrentUser(pipeName string) (net.Listener, error) {
	return nil, errors.New("node-ipc: named pipes unsupported on this platform")
}

func windowsPipePeer(c net.Conn) (Identity, error) {
	return Identity{}, errors.New("node-ipc: named pipes unsupported on this platform")
}
