package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// controlClientTimeout is the default per-request timeout on ControlClient.
	controlClientTimeout = 5 * time.Second
	// maxControlResponseBytes bounds JSON bodies read by ControlClient.
	maxControlResponseBytes = 8 << 20
)

// ControlErrorCode classifies a failure reaching the local control socket.
type ControlErrorCode string

const (
	// ControlErrNotRunning means no socket file existed or connect was refused
	// (including a stale socket file).
	ControlErrNotRunning ControlErrorCode = "not_running"
	// ControlErrNoResponse means a socket accepted the connection but did not
	// return a valid answer before the timeout or closed without answering.
	ControlErrNoResponse ControlErrorCode = "no_response"
	// ControlErrPermissionDenied means connect failed with EACCES/EPERM or the
	// server answered 403 Forbidden (peer uid not allowed).
	ControlErrPermissionDenied ControlErrorCode = "permission_denied"
	// ControlErrInstanceMismatch means a FreeSBC process answered /api/status
	// on the socket, but its config_path is not the same file as -c.
	ControlErrInstanceMismatch ControlErrorCode = "instance_mismatch"
)

// controlErrorRank defines the precedence when multiple candidates fail:
// instance_mismatch > permission_denied > no_response > not_running.
func controlErrorRank(code ControlErrorCode) int {
	switch code {
	case ControlErrInstanceMismatch:
		return 4
	case ControlErrPermissionDenied:
		return 3
	case ControlErrNoResponse:
		return 2
	case ControlErrNotRunning:
		return 1
	default:
		return 0
	}
}

// ControlError is a typed failure returned by ControlClient.
type ControlError struct {
	Code    ControlErrorCode
	Message string
	Socket  string
	// RunningConfig is the config_path reported by a mismatched process
	// (populated when Code is ControlErrInstanceMismatch).
	RunningConfig string
	Err           error
}

func (e *ControlError) Error() string { return e.Message }
func (e *ControlError) Unwrap() error { return e.Err }

// ControlClient talks HTTP over the local unix control socket to the FreeSBC
// process running a specific config file. Candidate socket paths are
// re-evaluated and tried in order on every call, so a process that starts
// after an earlier failed attempt is found.
type ControlClient struct {
	cfgPath string
	socket  string
	// Timeout is the per-request timeout; zero uses controlClientTimeout (5 s).
	Timeout time.Duration
}

// DialControl returns a ControlClient targeting the process running cfgPath.
// socket is the explicit --socket value (empty uses FREESBC_CONTROL_SOCKET,
// else /run/freesbc/control.sock followed by the beside-config socket path).
func DialControl(cfgPath, socket string) *ControlClient {
	return &ControlClient{
		cfgPath: cfgPath,
		socket:  socket,
		Timeout: controlClientTimeout,
	}
}

// Get sends an HTTP GET request to path on the control socket and JSON-decodes
// the response body into out (when out != nil).
func (c *ControlClient) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, out)
}

// Post sends an HTTP POST request to path on the control socket and
// JSON-decodes the response body into out (when out != nil).
func (c *ControlClient) Post(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodPost, path, out)
}

// Delete sends an HTTP DELETE request to path on the control socket and
// JSON-decodes the response body into out (when out != nil).
func (c *ControlClient) Delete(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodDelete, path, out)
}

func (c *ControlClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return controlClientTimeout
}

func (c *ControlClient) do(ctx context.Context, method, path string, out any) error {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	candidates := ControlSocketCandidates(c.socket, c.cfgPath)
	if len(candidates) == 0 {
		return &ControlError{
			Code:    ControlErrNotRunning,
			Message: "no control socket path configured",
		}
	}

	var bestErr *ControlError
	for _, sock := range candidates {
		attemptCtx, cancel := context.WithTimeout(ctx, c.timeout())
		err := c.tryCandidate(attemptCtx, sock, method, path, out)
		cancel()
		if err == nil {
			return nil
		}
		var ce *ControlError
		if !errors.As(err, &ce) {
			// A matched instance returned an application-level error (e.g. 404/405/400)
			// or the caller cancelled ctx: do not try other candidates.
			return err
		}
		if bestErr == nil || controlErrorRank(ce.Code) > controlErrorRank(bestErr.Code) {
			bestErr = ce
		}
	}
	return bestErr
}

func (c *ControlClient) tryCandidate(ctx context.Context, sock, method, path string, out any) error {
	if sock == "" {
		return &ControlError{Code: ControlErrNotRunning, Message: "control socket not running"}
	}

	var (
		mu      sync.Mutex
		dialErr *ControlError
	)
	dialer := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(dctx, "unix", sock)
			if err != nil {
				ce := classifyDialError(sock, err)
				mu.Lock()
				dialErr = ce
				mu.Unlock()
				return nil, err
			}
			return conn, nil
		},
		MaxIdleConns: 1,
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{Transport: tr}

	// Step 1: verify instance identity via GET /api/status.
	statusBody, statusCode, err := doControlHTTP(ctx, hc, http.MethodGet, "/api/status", sock, &mu, &dialErr)
	if err != nil {
		return err
	}
	if statusCode == http.StatusForbidden {
		return &ControlError{
			Code:    ControlErrPermissionDenied,
			Socket:  sock,
			Message: fmt.Sprintf("permission denied on control socket %s", sock),
		}
	}
	if statusCode != http.StatusOK {
		return &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("control socket %s /api/status returned HTTP %d", sock, statusCode),
		}
	}

	var st StatusResponse
	if err := json.Unmarshal(statusBody, &st); err != nil {
		return &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("control socket %s returned invalid status JSON: %v", sock, err),
			Err:     err,
		}
	}
	if !sameConfigFile(st.ConfigPath, c.cfgPath) {
		return &ControlError{
			Code:          ControlErrInstanceMismatch,
			Socket:        sock,
			RunningConfig: st.ConfigPath,
			Message:       fmt.Sprintf("control socket %s belongs to a process running %q, not %q", sock, st.ConfigPath, c.cfgPath),
		}
	}

	// Avoid a second round-trip when the caller requested GET /api/status.
	if method == http.MethodGet && path == "/api/status" {
		if out == nil {
			return nil
		}
		return json.Unmarshal(statusBody, out)
	}

	// Step 2: execute the requested method/path on the verified instance.
	body, code, err := doControlHTTP(ctx, hc, method, path, sock, &mu, &dialErr)
	if err != nil {
		return err
	}
	if code == http.StatusForbidden {
		return &ControlError{
			Code:    ControlErrPermissionDenied,
			Socket:  sock,
			Message: fmt.Sprintf("permission denied on control socket %s", sock),
		}
	}
	if code < 200 || code >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = http.StatusText(code)
		}
		return fmt.Errorf("control socket %s %s: HTTP %d: %s", method, path, code, msg)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

func doControlHTTP(ctx context.Context, hc *http.Client, method, path, sock string, mu *sync.Mutex, dialErr **ControlError) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, nil)
	if err != nil {
		return nil, 0, err
	}
	mu.Lock()
	*dialErr = nil
	mu.Unlock()

	resp, err := hc.Do(req)
	if err != nil {
		mu.Lock()
		de := *dialErr
		mu.Unlock()
		if de != nil {
			return nil, 0, de
		}
		if errors.Is(err, context.Canceled) && ctx.Err() == context.Canceled {
			return nil, 0, ctx.Err()
		}
		return nil, 0, &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("no response from control socket %s: %v", sock, err),
			Err:     err,
		}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() == context.Canceled {
			return nil, 0, ctx.Err()
		}
		return nil, 0, &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("incomplete response from control socket %s: %v", sock, err),
			Err:     err,
		}
	}
	if len(body) > maxControlResponseBytes {
		return nil, 0, &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("response from control socket %s exceeded %d bytes", sock, maxControlResponseBytes),
		}
	}
	return body, resp.StatusCode, nil
}

func classifyDialError(sock string, err error) *ControlError {
	switch {
	case isDialPermErr(err):
		return &ControlError{
			Code:    ControlErrPermissionDenied,
			Socket:  sock,
			Message: fmt.Sprintf("permission denied connecting to control socket %s: %v", sock, err),
			Err:     err,
		}
	case isDialNotRunningErr(err):
		return &ControlError{
			Code:    ControlErrNotRunning,
			Socket:  sock,
			Message: fmt.Sprintf("freesbc is not running on %s: %v", sock, err),
			Err:     err,
		}
	case errors.Is(err, context.DeadlineExceeded):
		return &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("timed out connecting to control socket %s: %v", sock, err),
			Err:     err,
		}
	default:
		return &ControlError{
			Code:    ControlErrNotRunning,
			Socket:  sock,
			Message: fmt.Sprintf("cannot connect to control socket %s: %v", sock, err),
			Err:     err,
		}
	}
}

// sameConfigFile reports whether runningPath and wantPath name the same file
// on disk (following symlinks via os.Stat + os.SameFile). A missing wantPath
// or runningPath matches nothing.
func sameConfigFile(runningPath, wantPath string) bool {
	if runningPath == "" || wantPath == "" {
		return false
	}
	a, err := os.Stat(runningPath)
	if err != nil {
		return false
	}
	b, err := os.Stat(wantPath)
	if err != nil {
		return false
	}
	return os.SameFile(a, b)
}
