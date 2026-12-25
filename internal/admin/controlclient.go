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
	controlClientTimeout = 5 * time.Second
	// The largest answer is the unpaged /api/calls: at the widest rtp range,
	// about 32000 calls, this leaves 2 KiB for each, of which about 300
	// bytes are not the Call-ID, written twice.
	maxControlResponseBytes = 64 << 20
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

// ControlErrorRank says which failure to report when several candidates fail:
// the higher one.
func ControlErrorRank(code ControlErrorCode) int {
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
	// RunningConfig is the config_path a mismatched process reported.
	RunningConfig string
	// Sent says that the request may have reached the matched process before
	// the failure, so whether it acted on it is unknown.
	Sent bool
	Err  error
}

func (e *ControlError) Error() string { return e.Message }
func (e *ControlError) Unwrap() error { return e.Err }

// ControlStatusError is an answer outside 2xx, other than 403, from the
// process that runs the config file.
type ControlStatusError struct {
	Status int
	// Version is the version that process reports.
	Version string
	msg     string
}

func (e *ControlStatusError) Error() string { return e.msg }

// ControlClient talks HTTP over the control socket to the FreeSBC process
// running a specific config file. Candidate socket paths are re-evaluated on
// every call, so a process that starts after a failed attempt is found.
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

// Get sends a GET and decodes the JSON response into out, unless out is nil.
func (c *ControlClient) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, out)
}

// GetText is Get for a route that does not answer JSON, such as /metrics.
func (c *ControlClient) GetText(ctx context.Context, path string) ([]byte, error) {
	var body []byte
	err := c.do(ctx, http.MethodGet, path, &body)
	return body, err
}

// Post is Get with POST.
func (c *ControlClient) Post(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodPost, path, out)
}

// Delete is Get with DELETE.
func (c *ControlClient) Delete(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodDelete, path, out)
}

// Reload asks the process to load its config file again and returns the
// reload state that load left, or one with Watching false when the process
// does not watch its file. Timeout bounds finding the process; the answer,
// which comes when the load has ended, is bounded by ctx alone. Under a
// deadline each candidate socket has at most an equal share of what is left to
// be found in, so one that never answers does not hide the next.
func (c *ControlClient) Reload(ctx context.Context) (StatusReload, error) {
	var out StatusReload
	err := c.send(ctx, http.MethodPost, "/api/reload", &out, true)
	return out, err
}

func (c *ControlClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return controlClientTimeout
}

func (c *ControlClient) do(ctx context.Context, method, path string, out any) error {
	return c.send(ctx, method, path, out, false)
}

// send is do; with long, the request after the instance check has ctx's time
// rather than what is left of Timeout.
func (c *ControlClient) send(ctx context.Context, method, path string, out any, long bool) error {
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
	for i, sock := range candidates {
		limit := c.timeout()
		if deadline, ok := ctx.Deadline(); ok && long {
			limit = min(limit, time.Until(deadline)/time.Duration(len(candidates)-i))
		}
		attemptCtx, cancel := context.WithTimeout(ctx, limit)
		reqCtx := attemptCtx
		if long {
			reqCtx = ctx
		}
		err := c.tryCandidate(attemptCtx, reqCtx, sock, method, path, out)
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
		if ce.Sent {
			// It may be at work on it: never send it a second time.
			return ce
		}
		if bestErr == nil || ControlErrorRank(ce.Code) > ControlErrorRank(bestErr.Code) {
			bestErr = ce
		}
	}
	return bestErr
}

func (c *ControlClient) tryCandidate(ctx, reqCtx context.Context, sock, method, path string, out any) error {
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

	// Verify the instance before sending it anything else.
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

	if err := reqCtx.Err(); err != nil {
		return &ControlError{Code: ControlErrNoResponse, Socket: sock, Err: err,
			Message: fmt.Sprintf("no response from control socket %s: %v", sock, err)}
	}
	body, code, err := doControlHTTP(reqCtx, hc, method, path, sock, &mu, &dialErr)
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
		return &ControlStatusError{Status: code, Version: st.Version,
			msg: fmt.Sprintf("control socket %s %s: HTTP %d: %s", method, path, code, msg)}
	}
	if out == nil {
		return nil
	}
	if raw, ok := out.(*[]byte); ok {
		*raw = body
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
		// Not a failed dial, so the request may be with the process.
		return nil, 0, &ControlError{
			Code:    ControlErrNoResponse,
			Socket:  sock,
			Message: fmt.Sprintf("no response from control socket %s: %v", sock, err),
			Sent:    method != http.MethodGet,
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
			Sent:    method != http.MethodGet,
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

// sameConfigFile follows symlinks. A missing path matches nothing.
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
