//go:build linux

package admin

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	controlSocketSupported = true
	// maxControlSocketPath is the maximum path length Linux sun_path holds
	// (108 bytes including the NUL terminator).
	maxControlSocketPath = 107
)

// readPeerCred reads the connecting peer's effective uid once at accept via
// SO_PEERCRED.
var readPeerCred = func(c *net.UnixConn) (peerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peerCred{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return peerCred{}, err
	}
	if serr != nil {
		return peerCred{}, serr
	}
	return peerCred{uid: cred.Uid}, nil
}
