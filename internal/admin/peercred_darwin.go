//go:build darwin

package admin

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	controlSocketSupported = true
	// maxControlSocketPath is what Darwin's sun_path holds: 104 bytes less the
	// NUL terminator.
	maxControlSocketPath = 103
)

var readPeerCred = func(c *net.UnixConn) (peerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peerCred{}, err
	}
	var cred *unix.Xucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return peerCred{}, err
	}
	if serr != nil {
		return peerCred{}, serr
	}
	return peerCred{uid: cred.Uid}, nil
}
