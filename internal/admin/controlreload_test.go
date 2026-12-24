package admin

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// reloadStub is a watcher as /api/reload sees it.
type reloadStub struct {
	asked atomic.Int32
	err   error
	out   config.ReloadStatus
	delay time.Duration // before the outcome comes
}

func (f *reloadStub) ask(context.Context) (<-chan config.ReloadStatus, error) {
	f.asked.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	ch := make(chan config.ReloadStatus, 1)
	time.AfterFunc(f.delay, func() { ch <- f.out })
	return ch, nil
}

func (f *reloadStub) deps() Deps {
	d := emptyDeps()
	d.AskReload = f.ask
	d.Reload = func() config.ReloadStatus { return config.ReloadStatus{SHA256: "s", Watching: true} }
	return d
}

// reloadSocket serves deps on a control socket and returns a client for it.
func reloadSocket(t *testing.T, deps Deps, allow func(uint32) bool) (*Server, *ControlClient, string) {
	t.Helper()
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sock := filepath.Join(dir, "control.sock")
	s := New(nil, nil, config.NewStore(mustCfg(t)), deps, slog.New(slog.NewTextHandler(io.Discard, nil)), cfgPath)
	s.allowUID = allow
	s.SetControlSocket(sock)
	startServerRun(t, s)
	waitUnixStatus(t, sock)
	return s, DialControl(cfgPath, sock), sock
}

func TestControlReload(t *testing.T) {
	f := &reloadStub{out: config.ReloadStatus{SHA256: "a", FailedSHA256: "a", LastError: "a file is gone",
		LastErrorAt: time.Now(), Watching: true, Problems: []config.Problem{{Code: config.CodeInvalidConfig, Message: "gone"}}}}
	s, cli, sock := reloadSocket(t, f.deps(), nil)

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		req, err := http.NewRequest(method, "http://localhost/api/reload", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := unixHTTPClient(sock).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
			t.Errorf("%s: %d Allow=%q, want 405 and POST", method, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	if f.asked.Load() != 0 || len(s.audit.snapshot()) != 0 {
		t.Fatalf("a refused method asked %d times, audit %v", f.asked.Load(), s.audit.snapshot())
	}

	// A refused load is answered, and audited as a request that was taken.
	st, err := cli.Reload(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.LastError == nil || *st.LastError != "a file is gone" || st.FailedSHA256 != "a" || !st.Watching || st.Partial || len(st.Problems) != 1 {
		t.Errorf("answer = %+v", st)
	}
	ev := s.audit.snapshot()
	if len(ev) != 1 || ev[0].Type != AuditReload || ev[0].Result != AuditResultOK || !strings.HasPrefix(ev[0].Source, "unix:uid=") {
		t.Errorf("audit = %+v", ev)
	}
}

// Without a watcher the answer is immediate, watching is false and nothing was
// taken to audit.
func TestControlReloadNotWatching(t *testing.T) {
	f := &reloadStub{err: config.ErrNotWatching}
	s, cli, _ := reloadSocket(t, f.deps(), nil)
	st, err := cli.Reload(context.Background())
	if err != nil || st.Watching {
		t.Errorf("answer = %+v, %v; want watching false", st, err)
	}
	if ev := s.audit.snapshot(); len(ev) != 0 {
		t.Errorf("audit = %+v", ev)
	}
}

func TestControlReloadRefusedForOtherUID(t *testing.T) {
	f := &reloadStub{}
	_, cli, sock := reloadSocket(t, f.deps(), func(uint32) bool { return false })
	_, err := cli.Reload(context.Background())
	var ce *ControlError
	if !errors.As(err, &ce) || ce.Code != ControlErrPermissionDenied || ce.Sent {
		t.Errorf("err = %v, want permission_denied", err)
	}
	resp, err := unixHTTPClient(sock).Post("http://localhost/api/reload", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || f.asked.Load() != 0 {
		t.Errorf("POST by another uid: %d, asked %d times", resp.StatusCode, f.asked.Load())
	}
}

// The TCP listener does not serve it, with credentials or without, and does
// not answer it with the WebUI page either.
func TestControlReloadNotOnTCP(t *testing.T) {
	f := &reloadStub{}
	s := newTestServer(t, f.deps())
	for _, auth := range []bool{true, false} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			req := newReq(method, "/api/reload", nil)
			req.Header.Set("Origin", "http://"+req.Host)
			want := http.StatusUnauthorized
			if auth {
				req.SetBasicAuth("admin", "secret")
				want = http.StatusNotFound
			}
			rr := httptest.NewRecorder()
			s.handler().ServeHTTP(rr, req)
			if rr.Code != want {
				t.Errorf("%s auth=%v: %d %s, want %d", method, auth, rr.Code, rr.Body.String(), want)
			}
		}
	}
	if f.asked.Load() != 0 {
		t.Errorf("asked %d times over TCP", f.asked.Load())
	}
}

// Timeout bounds finding the process, not the load; a request that got no
// answer says it was sent and is not sent again.
func TestControlClientReloadBounds(t *testing.T) {
	f := &reloadStub{delay: 600 * time.Millisecond, out: config.ReloadStatus{SHA256: "a", Watching: true}}
	_, cli, _ := reloadSocket(t, f.deps(), nil)
	cli.Timeout = 200 * time.Millisecond
	if st, err := cli.Reload(context.Background()); err != nil || st.SHA256 != "a" {
		t.Errorf("a load longer than Timeout: %+v, %v", st, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := cli.Reload(ctx)
	var ce *ControlError
	if !errors.As(err, &ce) || ce.Code != ControlErrNoResponse || !ce.Sent {
		t.Errorf("a load longer than ctx: %v, want a sent no_response", err)
	}
	if n := f.asked.Load(); n != 2 {
		t.Errorf("asked %d times for two requests", n)
	}
}

// A candidate that accepts and never answers takes only its share of the time
// that bounds the command, so the process behind the next one is still found.
func TestControlClientReloadHungFirstCandidate(t *testing.T) {
	t.Setenv("FREESBC_CONTROL_SOCKET", "")
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")

	hung := filepath.Join(dir, "hung.sock")
	ln, err := net.Listen("unix", hung) // never accepts: the dial queues
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	orig := defaultControlSocket
	defaultControlSocket = hung
	t.Cleanup(func() { defaultControlSocket = orig })

	f := &reloadStub{out: config.ReloadStatus{SHA256: "a", Watching: true}}
	beside := besideConfigSocket(cfgPath)
	s := New(nil, nil, config.NewStore(mustCfg(t)), f.deps(), slog.New(slog.NewTextHandler(io.Discard, nil)), cfgPath)
	s.SetControlSocket(beside)
	startServerRun(t, s)
	waitUnixStatus(t, beside)

	// Timeout is not below what is left for the whole request.
	cli := DialControl(cfgPath, "")
	cli.Timeout = time.Second
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if st, err := cli.Reload(ctx); err != nil || st.SHA256 != "a" {
		t.Errorf("Reload = %+v, %v", st, err)
	}
}

// The answer comes when the load ends, which may be after the server's write
// timeout: this route lifts it.
func TestControlReloadOutlivesWriteTimeout(t *testing.T) {
	f := &reloadStub{delay: 400 * time.Millisecond, out: config.ReloadStatus{SHA256: "a", Watching: true}}
	s := New(nil, nil, config.NewStore(mustCfg(t)), f.deps(), slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.handleReload))
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Post(srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"sha256":"a"`) {
		t.Errorf("answer = %d %q, %v", resp.StatusCode, body, err)
	}
}
