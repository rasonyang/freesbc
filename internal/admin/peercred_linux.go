//go:build linux

package admin

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	controlSocketSupported = true
	// maxControlSocketPath is what Linux's sun_path holds: 108 bytes less the
	// NUL terminator.
	maxControlSocketPath = 107
)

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
