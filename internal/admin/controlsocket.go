package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// controlProbeTimeout bounds the liveness dial to an existing socket file
	// before deciding whether it is stale.
	controlProbeTimeout = 500 * time.Millisecond
	// adminShutdownTimeout bounds graceful HTTP drain on both the TCP and
	// control-socket doors.
	adminShutdownTimeout = 5 * time.Second
)

// defaultControlSocket is the systemd RuntimeDirectory socket path tried first
// by ControlSocketCandidates. Package-level variable so tests can redirect it.
var defaultControlSocket = "/run/freesbc/control.sock"

// peerCred is the OS peer identity read from a unix stream connection at accept.
type peerCred struct {
	uid uint32
}

type peerCredInfo struct {
	uid uint32
	ok  bool
}

type peerCredKey struct{}

func peerCredFromContext(ctx context.Context) (peerCredInfo, bool) {
	v, ok := ctx.Value(peerCredKey{}).(peerCredInfo)
	return v, ok
}

// requestSource returns unix:uid=<n> for requests arriving over the control
// socket and remoteIP(r) for TCP HTTP requests.
func requestSource(r *http.Request) string {
	if info, ok := peerCredFromContext(r.Context()); ok && info.ok {
		return fmt.Sprintf("unix:uid=%d", info.uid)
	}
	return remoteIP(r)
}

// defaultAllowUID permits root (uid 0) and the process's own effective uid.
func defaultAllowUID(uid uint32) bool {
	return uid == 0 || int(uid) == os.Geteuid()
}

// ControlSocketPath resolves the process-side control socket path:
//  1. flagVal (from run --control-socket PATH|off); "off" disables the socket.
//  2. FREESBC_CONTROL_SOCKET; "off" disables the socket.
//  3. control.sock inside RUNTIME_DIRECTORY (set by systemd RuntimeDirectory).
//  4. .<config base name>.sock beside the absolute config path (symlinks not resolved).
//
// An empty return value means the control socket is disabled.
func ControlSocketPath(flagVal, cfgPath string) string {
	if flagVal != "" {
		if flagVal == "off" {
			return ""
		}
		return flagVal
	}
	if env := os.Getenv("FREESBC_CONTROL_SOCKET"); env != "" {
		if env == "off" {
			return ""
		}
		return env
	}
	if rd := os.Getenv("RUNTIME_DIRECTORY"); rd != "" {
		// systemd may pass colon-separated directories; use the first.
		first, _, _ := strings.Cut(rd, ":")
		if first != "" {
			return filepath.Join(first, "control.sock")
		}
	}
	return besideConfigSocket(cfgPath)
}

// ControlSocketCandidates returns the ordered list of socket paths the client
// should try:
//  1. socketFlag alone (from --socket PATH).
//  2. FREESBC_CONTROL_SOCKET alone ("off" yields no candidates).
//  3. /run/freesbc/control.sock, then .<config base name>.sock beside the
//     absolute config path (symlinks not resolved).
func ControlSocketCandidates(socketFlag, cfgPath string) []string {
	if socketFlag != "" {
		return []string{socketFlag}
	}
	if env := os.Getenv("FREESBC_CONTROL_SOCKET"); env != "" {
		if env == "off" {
			return nil
		}
		return []string{env}
	}
	out := []string{defaultControlSocket}
	if beside := besideConfigSocket(cfgPath); beside != "" && beside != defaultControlSocket {
		out = append(out, beside)
	}
	return out
}

// besideConfigSocket returns .<base>.sock in the directory of the absolute
// config path, without resolving symlinks.
func besideConfigSocket(cfgPath string) string {
	if cfgPath == "" {
		return ""
	}
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(abs), "."+filepath.Base(abs)+".sock")
}

// credConn wraps an accepted unix connection with the peer credential read
// once at accept.
type credConn struct {
	net.Conn
	uid uint32
	ok  bool
}

type credListener struct {
	net.Listener
	readCred func(*net.UnixConn) (peerCred, error)
}

func (l *credListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return &credConn{Conn: c}, nil
	}
	cred, err := l.readCred(uc)
	if err != nil {
		return &credConn{Conn: c}, nil
	}
	return &credConn{Conn: c, uid: cred.uid, ok: true}, nil
}

// controlAuthMW enforces peer-credential authorization before routing on the
// control socket. Unauthorized peers get 403 and the connection is closed.
func (s *Server) controlAuthMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := peerCredFromContext(r.Context())
		if !ok || !info.ok || !s.peerAllowed(info.uid) {
			w.Header().Set("Connection", "close")
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) peerAllowed(uid uint32) bool {
	if s.allowUID != nil {
		return s.allowUID(uid)
	}
	return defaultAllowUID(uid)
}

func (s *Server) peerCredReader() func(*net.UnixConn) (peerCred, error) {
	if s.readCred != nil {
		return s.readCred
	}
	return readPeerCred
}

// newControlHTTPServer builds the http.Server for the unix control socket with
// the same request and idle timeouts as newHTTPServer.
func (s *Server) newControlHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.controlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cc, ok := c.(*credConn); ok {
				return context.WithValue(ctx, peerCredKey{}, peerCredInfo{uid: cc.uid, ok: cc.ok})
			}
			return ctx
		},
	}
}

// bindControlSocket binds the unix control socket at path following the safe
// bind protocol: check mode before probing, remove only stale sockets, chmod
// 0600, disable Go's automatic unlink on close, and return a cleanup function
// that removes the file only if os.SameFile confirms it is still ours.
//
// Any failure logs a WARN (never fatal to the process) and returns nil, nil.
func (s *Server) bindControlSocket(path string) (*net.UnixListener, func()) {
	if !controlSocketSupported {
		s.log.Warn("control socket is not supported on this OS; running without it (use --control-socket off to silence)", "path", path)
		return nil, nil
	}
	if len(path) > maxControlSocketPath {
		s.log.Warn("control socket path exceeds OS limit; running without it (pass a shorter path with --control-socket or --control-socket off)",
			"path", path, "len", len(path), "max", maxControlSocketPath)
		return nil, nil
	}

	fi, err := os.Lstat(path)
	if err == nil {
		// Never dial before checking the mode: on Linux a dial to a regular
		// file returns ECONNREFUSED too and would delete an unrelated file.
		if fi.Mode()&os.ModeSocket == 0 {
			s.log.Warn("control socket path exists and is not a socket; leaving it untouched and running without a control socket (use --control-socket to choose another path)",
				"path", path, "mode", fi.Mode().String())
			return nil, nil
		}
		conn, derr := net.DialTimeout("unix", path, controlProbeTimeout)
		if derr == nil {
			_ = conn.Close()
			s.log.Warn("control socket is already in use by another process; running without a control socket (use --control-socket to choose another path)",
				"path", path)
			return nil, nil
		}
		if !isConnRefused(derr) {
			s.log.Warn("cannot probe existing control socket; leaving it untouched and running without a control socket (use --control-socket to choose another path)",
				"path", path, "err", derr)
			return nil, nil
		}
		if rerr := os.Remove(path); rerr != nil {
			s.log.Warn("cannot remove stale control socket; running without a control socket (use --control-socket to choose another path)",
				"path", path, "err", rerr)
			return nil, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		s.warnBindFailure(path, err)
		return nil, nil
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		s.warnBindFailure(path, err)
		return nil, nil
	}
	uln := ln.(*net.UnixListener)
	// Disable Go's unconditional unlink on Close so shutdown removes only the
	// inode this process bound.
	uln.SetUnlinkOnClose(false)

	if err := os.Chmod(path, 0o600); err != nil {
		_ = uln.Close()
		_ = os.Remove(path)
		s.log.Warn("cannot set mode 0600 on control socket; running without a control socket (use --control-socket to choose another path)",
			"path", path, "err", err)
		return nil, nil
	}
	boundFI, err := os.Lstat(path)
	if err != nil {
		_ = uln.Close()
		s.log.Warn("cannot stat bound control socket; running without a control socket (use --control-socket to choose another path)",
			"path", path, "err", err)
		return nil, nil
	}
	cleanup := func() {
		if cur, err := os.Lstat(path); err == nil && os.SameFile(boundFI, cur) {
			_ = os.Remove(path)
		}
	}
	return uln, cleanup
}

func (s *Server) warnBindFailure(path string, err error) {
	if isBindReadOnlyOrPerm(err) {
		s.log.Warn("cannot bind control socket; running without it (use --control-socket to choose a writable path, or add RuntimeDirectory=freesbc to the systemd unit under ProtectSystem=strict)",
			"path", path, "err", err)
		return
	}
	s.log.Warn("cannot bind control socket; running without it (use --control-socket to choose another path or --control-socket off)",
		"path", path, "err", err)
}
