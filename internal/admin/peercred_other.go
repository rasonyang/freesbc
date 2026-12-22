//go:build !linux && !darwin

package admin

import (
	"errors"
	"net"
	"os"
)

const (
	controlSocketSupported = false
	maxControlSocketPath   = 0
)

// There is no peer-credential authorization here, so the control socket is
// disabled.
var readPeerCred = func(*net.UnixConn) (peerCred, error) {
	return peerCred{}, errors.New("control socket unsupported on this platform")
}

func listenUnix0600(string) (*net.UnixListener, error) {
	return nil, errors.New("control socket unsupported on this platform")
}

func isConnRefused(error) bool            { return false }
func isDialPermErr(err error) bool        { return errors.Is(err, os.ErrPermission) }
func isDialNotRunningErr(err error) bool  { return errors.Is(err, os.ErrNotExist) }
func isBindReadOnlyOrPerm(err error) bool { return errors.Is(err, os.ErrPermission) }
