package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// shortSockDir creates a short temporary directory under /tmp so unix socket
// paths stay well below macOS's 103-byte sun_path limit.
func shortSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// writeDummyConfig writes a minimal config file in dir and returns its path.
func writeDummyConfig(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(minimalConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// startServerRun starts s.Run in a goroutine and registers an idempotent
// cleanup that cancels ctx and waits for Run to finish.
func startServerRun(t *testing.T, s *Server) (cancel context.CancelFunc, done <-chan struct{}, wait func() error) {
	t.Helper()
	ctx, c := context.WithCancel(context.Background())
	ch := make(chan struct{})
	var runErr error
	go func() {
		runErr = s.Run(ctx)
		close(ch)
	}()
	wait = func() error {
		select {
		case <-ch:
			return runErr
		case <-time.After(10 * time.Second):
			t.Error("admin Server.Run did not stop")
			return errors.New("timeout waiting for admin Server.Run")
		}
	}
	t.Cleanup(func() {
		c()
		_ = wait()
	})
	return c, ch, wait
}

// waitUnixStatus polls GET /api/status directly over sockPath until it returns
// an HTTP response (any status code) or times out.
func waitUnixStatus(t *testing.T, sockPath string) {
	t.Helper()
	hc := unixHTTPClient(sockPath)
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := hc.Get("http://localhost/api/status")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("control socket %s never answered: %v", sockPath, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func unixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestControlRouteSetExact verifies the control door mounts exactly the 17
// routes specified in design.md §13.8 and nothing else.
func TestControlRouteSetExact(t *testing.T) {
	s := testServer(t)
	var got []string
	for _, rt := range s.routes() {
		if rt.control {
			got = append(got, rt.pattern)
		}
	}
	want := []string{
		"/api/audit",
		"/api/calls",
		"/api/carrier-registrations",
		"/api/carriers",
		"/api/config",
		"/api/drain",
		"/api/health",
		"/api/health/history",
		"/api/registrations",
		"/api/reload",
		"/api/shield/bans",
		"/api/shield/offenders",
		"/api/status",
		"/api/switch-nodes",
		"/api/tls",
		"/healthz",
		"/metrics",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("control routes = %v\nwant           = %v", got, want)
	}
}

func TestControlHTTPServerTimeouts(t *testing.T) {
	s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, "")
	srv := s.newControlHTTPServer()
	if srv.ReadHeaderTimeout != 5*time.Second ||
		srv.ReadTimeout != 30*time.Second ||
		srv.WriteTimeout != 30*time.Second ||
		srv.IdleTimeout != 30*time.Second {
		t.Fatalf("unexpected control server timeouts: %+v", srv)
	}
}

// TestControlSocketNoAdminSection exercises the real OS peer-credential path
// (no injection) with cfg == nil: /api/status, /api/health, /api/tls (loaded
// leaf), and /api/drain without credentials or Origin, plus audit ring and log
// source unix:uid=<n>.
func TestControlSocketNoAdminSection(t *testing.T) {
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sockPath := filepath.Join(dir, "control.sock")
	certPath, keyPath := writeTLSPair(t, dir, "no-admin.example.test", time.Now().Add(60*24*time.Hour), false)
	pair := loadPair(t, certPath, keyPath)

	drain := &fakeDrain{}
	deps := emptyDeps()
	deps.Version = "v1.2.3-test"
	deps.ActiveCalls = func() int { return 2 }
	deps.Ports = func() (int, int) { return 4, 100 }
	deps.DrainState = drain.state
	deps.SetDraining = drain.set
	deps.TLSCert = func() TLSCertInfo {
		return TLSCertInfo{Leaf: pair.Leaf, LoadedAt: time.Now(), Listeners: []string{"wss"}}
	}

	var logs syncBuf
	s := New(nil, &config.TLSConfig{Cert: certPath, Key: keyPath}, config.NewStore(mustCfg(t)), deps,
		slog.New(slog.NewTextHandler(&logs, nil)), cfgPath)
	s.SetControlSocket(sockPath)
	cancel, _, wait := startServerRun(t, s)
	waitUnixStatus(t, sockPath)

	// Socket file must be mode 0600.
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat control socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Real credential path through DialControl (no password, no Origin).
	cli := DialControl(cfgPath, sockPath)
	ctx := context.Background()

	var st StatusResponse
	if err := cli.Get(ctx, "/api/status", &st); err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	if st.PID != os.Getpid() || st.ConfigPath != cfgPath || st.Version != "v1.2.3-test" ||
		st.ActiveCalls != 2 || st.Ports.InUse != 4 || st.Ports.Total != 100 {
		t.Fatalf("unexpected status: %+v", st)
	}

	var h HealthResponse
	if err := cli.Get(ctx, "/api/health", &h); err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	if h.Status != "ok" || h.Conditions == nil {
		t.Fatalf("unexpected health: %+v", h)
	}

	var tlsResp TLSResponse
	if err := cli.Get(ctx, "/api/tls", &tlsResp); err != nil {
		t.Fatalf("GET /api/tls: %v", err)
	}
	if !tlsResp.Loaded || tlsResp.Subject != "no-admin.example.test" || !slices.Equal(tlsResp.Listeners, []string{"wss"}) {
		t.Fatalf("unexpected /api/tls: %+v", tlsResp)
	}

	// Switch drain on and back off with no credentials and no Origin header.
	var dr DrainResponse
	if err := cli.Post(ctx, "/api/drain", &dr); err != nil {
		t.Fatalf("POST /api/drain: %v", err)
	}
	if !dr.Draining || dr.Since == nil || dr.ActiveCalls != 2 {
		t.Fatalf("after POST /api/drain: %+v", dr)
	}
	if err := cli.Delete(ctx, "/api/drain", &dr); err != nil {
		t.Fatalf("DELETE /api/drain: %v", err)
	}
	if dr.Draining || dr.Since != nil {
		t.Fatalf("after DELETE /api/drain: %+v", dr)
	}

	wantSource := fmt.Sprintf("unix:uid=%d", os.Geteuid())
	var events []AuditEvent
	if err := cli.Get(ctx, "/api/audit", &events); err != nil {
		t.Fatalf("GET /api/audit: %v", err)
	}
	if len(events) < 2 ||
		events[0].Type != AuditDrainOff || events[0].Source != wantSource ||
		events[1].Type != AuditDrainOn || events[1].Source != wantSource {
		t.Fatalf("audit events = %+v, want drain_off then drain_on from %s", events, wantSource)
	}
	if !strings.Contains(logs.String(), fmt.Sprintf("remote=%q", wantSource)) {
		t.Errorf("drain log missing remote=%q:\n%s", wantSource, logs.String())
	}

	// Shutdown must remove the socket file cleanly.
	cancel()
	if err := wait(); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket file still exists after shutdown: err=%v", err)
	}
}

// TestControlSocketWithAdminSection checks that with admin: present, the TCP
// door keeps its 401/421 guards while the control door rejects non-control
// routes (raw config, login, WebUI, pprof) with 404.
func TestControlSocketWithAdminSection(t *testing.T) {
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sockPath := filepath.Join(dir, "control.sock")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr := ln.Addr().String()
	_ = ln.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.AdminConfig{Listen: tcpAddr, PasswordHash: string(hash), Pprof: true}
	s := New(cfg, nil, config.NewStore(mustCfg(t)), emptyDeps(),
		slog.New(slog.NewTextHandler(io.Discard, nil)), cfgPath)
	s.SetControlSocket(sockPath)
	startServerRun(t, s)
	waitUnixStatus(t, sockPath)

	// Wait for TCP door too.
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get("http://" + tcpAddr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP admin never answered: %v", err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// TCP door: 401 without credentials.
	resp, err := http.Get("http://" + tcpAddr + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("TCP without creds = %d, want 401", resp.StatusCode)
	}

	// TCP door: 421 for a wrong Host.
	req, _ := http.NewRequest(http.MethodGet, "http://"+tcpAddr+"/api/status", nil)
	req.Host = "evil.example.com"
	req.SetBasicAuth("admin", "secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("TCP wrong Host = %d, want 421", resp.StatusCode)
	}

	// TCP door with valid creds: /api/status has pid and config_path.
	req, _ = http.NewRequest(http.MethodGet, "http://"+tcpAddr+"/api/status", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tcpStatus StatusResponse
	err = json.NewDecoder(resp.Body).Decode(&tcpStatus)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("TCP /api/status: code=%d err=%v", resp.StatusCode, err)
	}
	if tcpStatus.PID != os.Getpid() || tcpStatus.ConfigPath != cfgPath {
		t.Errorf("TCP /api/status pid=%d config_path=%q, want %d %q", tcpStatus.PID, tcpStatus.ConfigPath, os.Getpid(), cfgPath)
	}

	// Control door: forbidden routes must be 404 (even with Pprof enabled).
	hc := unixHTTPClient(sockPath)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/login"},
		{http.MethodGet, "/assets/app.js"},
		{http.MethodPost, "/api/login"},
		{http.MethodPost, "/api/logout"},
		{http.MethodGet, "/api/config/raw"},
		{http.MethodPost, "/api/config/validate"},
		{http.MethodGet, "/debug/pprof/"},
		{http.MethodGet, "/debug/pprof/cmdline"},
	} {
		r, _ := http.NewRequest(tc.method, "http://localhost"+tc.path, nil)
		res, err := hc.Do(r)
		if err != nil {
			t.Fatalf("control %s %s: %v", tc.method, tc.path, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("control %s %s = %d, want 404", tc.method, tc.path, res.StatusCode)
		}
	}
}

// TestControlPeerCredRejected verifies that a peer with another uid gets 403,
// the handler never runs, the connection is closed, and DialControl reports
// permission_denied.
func TestControlPeerCredRejected(t *testing.T) {
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sockPath := filepath.Join(dir, "control.sock")

	var handlerRan atomic.Int32
	deps := emptyDeps()
	deps.ActiveCalls = func() int {
		handlerRan.Add(1)
		return 0
	}
	deps.DrainState = func() (bool, time.Time) {
		handlerRan.Add(1)
		return false, time.Time{}
	}
	deps.SetDraining = func(bool) bool {
		handlerRan.Add(1)
		return true
	}

	s := New(nil, nil, config.NewStore(mustCfg(t)), deps, nil, cfgPath)
	// Inject a peer uid that is neither 0 nor our effective uid.
	otherUID := uint32(os.Geteuid()) + 1
	if otherUID == 0 {
		otherUID = 1
	}
	s.readCred = func(*net.UnixConn) (peerCred, error) {
		return peerCred{uid: otherUID}, nil
	}
	s.SetControlSocket(sockPath)
	startServerRun(t, s)
	waitUnixStatus(t, sockPath)

	// Direct HTTP request must get 403 and Connection: close; handler must not run.
	hc := unixHTTPClient(sockPath)
	resp, err := hc.Post("http://localhost/api/drain", "", nil)
	if err != nil {
		t.Fatalf("direct POST /api/drain: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	if !resp.Close {
		t.Errorf("expected server to close connection on 403 (Connection: close)")
	}
	if got := handlerRan.Load(); got != 0 {
		t.Errorf("handler ran %d times for rejected uid, want 0", got)
	}

	// DialControl must classify 403 as permission_denied.
	cli := DialControl(cfgPath, sockPath)
	var st StatusResponse
	err = cli.Get(context.Background(), "/api/status", &st)
	var ce *ControlError
	if !errors.As(err, &ce) || ce.Code != ControlErrPermissionDenied {
		t.Fatalf("DialControl err = %v, want ControlError(%s)", err, ControlErrPermissionDenied)
	}
	if got := handlerRan.Load(); got != 0 {
		t.Errorf("handler ran %d times after DialControl rejection, want 0", got)
	}
}

// TestControlAllowUIDSeam verifies the uid check function value can be replaced
// and that uid 0 is permitted by defaultAllowUID.
func TestControlAllowUIDSeam(t *testing.T) {
	if !defaultAllowUID(0) {
		t.Error("defaultAllowUID(0) = false, want true")
	}
	if !defaultAllowUID(uint32(os.Geteuid())) {
		t.Error("defaultAllowUID(geteuid) = false, want true")
	}

	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sockPath := filepath.Join(dir, "control.sock")

	s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
	s.allowUID = func(uint32) bool { return false }
	s.SetControlSocket(sockPath)
	startServerRun(t, s)
	waitUnixStatus(t, sockPath)

	cli := DialControl(cfgPath, sockPath)
	var st StatusResponse
	err := cli.Get(context.Background(), "/api/status", &st)
	var ce *ControlError
	if !errors.As(err, &ce) || ce.Code != ControlErrPermissionDenied {
		t.Fatalf("custom allowUID=false: err = %v, want permission_denied", err)
	}
}

// TestControlSocketBindCases checks stale socket replacement, live socket
// preservation, regular file preservation, unwritable directory, path length
// limit, and os.SameFile unlink guard.
func TestControlSocketBindCases(t *testing.T) {
	t.Run("stale socket replaced", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		sockPath := filepath.Join(dir, "stale.sock")

		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()

		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
		s.SetControlSocket(sockPath)
		cancel, _, wait := startServerRun(t, s)
		waitUnixStatus(t, sockPath)

		var st StatusResponse
		if err := DialControl(cfgPath, sockPath).Get(context.Background(), "/api/status", &st); err != nil {
			t.Fatalf("after replacing stale socket: %v", err)
		}
		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket not removed on shutdown: %v", err)
		}
	})

	t.Run("live socket left alone", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		sockPath := filepath.Join(dir, "live.sock")

		s1 := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
		s1.SetControlSocket(sockPath)
		startServerRun(t, s1)
		waitUnixStatus(t, sockPath)

		var logs2 syncBuf
		s2 := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(),
			slog.New(slog.NewTextHandler(&logs2, nil)), cfgPath)
		s2.SetControlSocket(sockPath)
		cancel2, done2, wait2 := startServerRun(t, s2)

		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(logs2.String(), "--control-socket") {
			if time.Now().After(deadline) {
				t.Fatalf("second server never logged WARN naming --control-socket:\n%s", logs2.String())
			}
			time.Sleep(15 * time.Millisecond)
		}
		// Second server must stay running until cancelled.
		select {
		case <-done2:
			t.Fatalf("second server exited early: %v", wait2())
		case <-time.After(50 * time.Millisecond):
		}
		cancel2()
		if err := wait2(); err != nil {
			t.Fatalf("second server returned %v, want nil", err)
		}
		// First server's socket must still exist and answer.
		var st StatusResponse
		if err := DialControl(cfgPath, sockPath).Get(context.Background(), "/api/status", &st); err != nil {
			t.Fatalf("first server broken after second stopped: %v", err)
		}
	})

	t.Run("regular file untouched", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		filePath := filepath.Join(dir, "not-a-socket.txt")
		wantBytes := []byte("important operator file\n")
		if err := os.WriteFile(filePath, wantBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		var logs syncBuf
		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(),
			slog.New(slog.NewTextHandler(&logs, nil)), cfgPath)
		s.SetControlSocket(filePath)
		cancel, _, wait := startServerRun(t, s)

		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(logs.String(), "--control-socket") {
			if time.Now().After(deadline) {
				t.Fatalf("expected WARN naming --control-socket:\n%s", logs.String())
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		got, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("regular file vanished: %v", err)
		}
		if !bytes.Equal(got, wantBytes) {
			t.Errorf("regular file modified: got %q want %q", got, wantBytes)
		}
	})

	t.Run("unwritable directory warns and keeps running", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write to a 0500 directory")
		}
		dir := shortSockDir(t)
		roDir := filepath.Join(dir, "ro")
		if err := os.Mkdir(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		var logs syncBuf
		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(),
			slog.New(slog.NewTextHandler(&logs, nil)), "")
		s.SetControlSocket(filepath.Join(roDir, "control.sock"))
		cancel, done, wait := startServerRun(t, s)

		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(logs.String(), "RuntimeDirectory=freesbc") {
			if time.Now().After(deadline) {
				t.Fatalf("expected WARN naming RuntimeDirectory=freesbc:\n%s", logs.String())
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !strings.Contains(logs.String(), "--control-socket") {
			t.Errorf("WARN must also name --control-socket:\n%s", logs.String())
		}
		select {
		case <-done:
			t.Fatalf("Run exited early on unwritable dir: %v", wait())
		case <-time.After(50 * time.Millisecond):
		}
		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})

	t.Run("overlong path warns and keeps running", func(t *testing.T) {
		longPath := "/tmp/" + strings.Repeat("a", maxControlSocketPath+10) + ".sock"
		var logs syncBuf
		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(),
			slog.New(slog.NewTextHandler(&logs, nil)), "")
		s.SetControlSocket(longPath)
		cancel, _, wait := startServerRun(t, s)

		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(logs.String(), "--control-socket") {
			if time.Now().After(deadline) {
				t.Fatalf("expected WARN naming --control-socket:\n%s", logs.String())
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})

	t.Run("created 0600 under permissive umask and restores umask", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		sockPath := filepath.Join(dir, "umask.sock")

		orig := syscall.Umask(0o000)
		t.Cleanup(func() { syscall.Umask(orig) })

		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
		s.SetControlSocket(sockPath)
		cancel, _, wait := startServerRun(t, s)
		waitUnixStatus(t, sockPath)

		fi, err := os.Lstat(sockPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("socket mode under umask 0000 = %04o, want 0600", fi.Mode().Perm())
		}
		// Process umask must have been restored to 0000.
		got := syscall.Umask(orig)
		if got != 0o000 {
			t.Errorf("process umask after bind = %04o, want restored 0000", got)
		}

		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
	})

	t.Run("shutdown does not unlink replaced inode", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		sockPath := filepath.Join(dir, "replace.sock")

		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
		s.SetControlSocket(sockPath)
		cancel, _, wait := startServerRun(t, s)
		waitUnixStatus(t, sockPath)

		// Replace the path with a different file while the server is running.
		other := filepath.Join(dir, "other.tmp")
		if err := os.WriteFile(other, []byte("new-owner"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(other, sockPath); err != nil {
			t.Fatal(err)
		}

		cancel()
		if err := wait(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		got, err := os.ReadFile(sockPath)
		if err != nil || string(got) != "new-owner" {
			t.Fatalf("shutdown unlinked replaced file: got %q err=%v", got, err)
		}
	})
}

// TestControlResponseWireShapes compares the exact JSON member sets of
// /api/status, /api/health, /api/registrations, /api/drain, /api/calls and
// /api/shield/bans against the pre-struct wire contract (plus pid and config_path on /api/status).
func TestControlResponseWireShapes(t *testing.T) {
	dir := shortSockDir(t)
	cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
	sockPath := filepath.Join(dir, "wire.sock")

	drain := &fakeDrain{}
	deps := stateDeps()
	deps.DrainState = drain.state
	deps.SetDraining = drain.set
	deps.Listeners = func() []string { return []string{"udp://127.0.0.1:5060"} }
	deps.ListenerInfos = func() []Listener {
		return []Listener{{Transport: "udp", Bind: "127.0.0.1:5060", Advertised: "203.0.113.7:5060"}}
	}
	deps.Registrations = func(string, int, int) ([]Registration, int) {
		now := time.Now()
		return []Registration{
			{AOR: "sip:1000@ex", User: "1000", Transport: "udp", Source: "198.51.100.1:5060", ExpiresAt: now.Add(time.Minute)},
			{AOR: "sip:1001@ex", User: "1001", Transport: "wss", Source: "127.0.0.1:44321", Client: "198.51.100.9", ExpiresAt: now.Add(time.Minute)},
		}, 2
	}
	deps.Health = func() []HealthCondition {
		return []HealthCondition{{ID: "rtp_ports", Severity: HealthDegraded, Message: "high", Detail: "90%"}}
	}
	deps.Calls = func() []Call {
		return []Call{{ID: "edge:c1;t1", CallID: "c1", FromPeer: "edge:public", ToPeer: "edge:private",
			StartUnixNano: time.Now().UnixNano()}}
	}
	// A zero Since is null on the wire, not absent.
	deps.Bans = func(int, int) ([]Ban, int, int64) {
		return []Ban{{Source: "203.0.113.50", Kind: "ip", Reason: "scanner", Until: time.Now().Add(time.Minute)}}, 1, 0
	}

	deps.Reload = func() config.ReloadStatus {
		return config.ReloadStatus{
			RestartRequired: []string{}, SHA256: "aa", FailedSHA256: "bb", Watching: true,
			LastError: "line 3: rtp: bad", LastErrorAt: time.Now(),
			Problems: []config.Problem{{Code: config.CodeInvalidConfig, Key: "rtp", Line: 3, Column: 1, Message: "bad"}},
		}
	}

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	cfg := &config.AdminConfig{Listen: "127.0.0.1:0", PasswordHash: string(hash)}
	s := New(cfg, nil, config.NewStore(mustCfg(t)), deps, nil, cfgPath)
	s.SetControlSocket(sockPath)
	startServerRun(t, s)
	waitUnixStatus(t, sockPath)

	keysOf := func(m map[string]any) []string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return ks
	}
	checkKeys := func(t *testing.T, label string, m map[string]any, want ...string) {
		t.Helper()
		slices.Sort(want)
		if got := keysOf(m); !slices.Equal(got, want) {
			t.Errorf("%s keys = %v, want %v", label, got, want)
		}
	}

	// Verify on both TCP (authGET) and control socket (unix HTTP).
	hc := unixHTTPClient(sockPath)
	fetchBoth := func(path string) []struct {
		door string
		raw  []byte
	} {
		t.Helper()
		tcpRaw := authGET(t, s, path)
		resp, err := hc.Get("http://localhost" + path)
		if err != nil {
			t.Fatalf("control GET %s: %v", path, err)
		}
		ctrlRaw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("control GET %s: code=%d err=%v", path, resp.StatusCode, err)
		}
		return []struct {
			door string
			raw  []byte
		}{{"tcp", tcpRaw}, {"control", ctrlRaw}}
	}

	for _, r := range fetchBoth("/api/status") {
		var m map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/status", m,
			"active_calls", "config_path", "listener_info", "listeners", "pid", "ports", "ready", "reload", "started", "uptime_seconds", "version")
		checkKeys(t, r.door+" /api/status.ports", m["ports"].(map[string]any), "in_use", "total")
		checkKeys(t, r.door+" /api/status.reload", m["reload"].(map[string]any),
			"failed_sha256", "last_error", "last_error_at", "last_ok", "problems", "restart_required", "sha256", "watching")
		p0 := m["reload"].(map[string]any)["problems"].([]any)[0].(map[string]any)
		checkKeys(t, r.door+" /api/status.reload.problems[0]", p0, "code", "key", "line", "message")
		li := m["listener_info"].([]any)[0].(map[string]any)
		checkKeys(t, r.door+" /api/status.listener_info[0]", li, "advertised", "bind", "private", "shared", "transport")
	}

	for _, r := range fetchBoth("/api/health") {
		var m map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/health", m, "conditions", "status")
		c0 := m["conditions"].([]any)[0].(map[string]any)
		checkKeys(t, r.door+" /api/health.conditions[0]", c0, "detail", "id", "message", "severity", "since")
	}

	for _, r := range fetchBoth("/api/registrations") {
		var m map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/registrations", m, "items", "limit", "offset", "total")
		items := m["items"].([]any)
		// First item has empty Client: "client" must be omitted.
		checkKeys(t, r.door+" /api/registrations.items[0]", items[0].(map[string]any),
			"aor", "expires_in", "source", "transport", "user")
		// Second item has non-empty Client: "client" must be present.
		checkKeys(t, r.door+" /api/registrations.items[1]", items[1].(map[string]any),
			"aor", "client", "expires_in", "source", "transport", "user")
	}

	for _, r := range fetchBoth("/api/calls") {
		var m []map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/calls[0]", m[0], "call_id", "duration_seconds", "from", "id",
			"rtp_private_port", "rtp_private_target", "rtp_public_port", "rtp_public_target", "started", "to")
	}

	for _, r := range fetchBoth("/api/shield/bans") {
		var m map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/shield/bans", m, "ban_adds_rejected", "items", "limit", "offset", "total")
		checkKeys(t, r.door+" /api/shield/bans.items[0]", m["items"].([]any)[0].(map[string]any),
			"kind", "reason", "remaining", "since", "source")
	}

	for _, r := range fetchBoth("/api/drain") {
		var m map[string]any
		if err := json.Unmarshal(r.raw, &m); err != nil {
			t.Fatal(err)
		}
		checkKeys(t, r.door+" /api/drain", m, "active_calls", "draining", "since")
	}
}

// TestControlSocketPathRules checks both ControlSocketPath (process side) and
// ControlSocketCandidates (client side), including symlink non-resolution.
func TestControlSocketPathRules(t *testing.T) {
	dir := shortSockDir(t)
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "link")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realCfg := writeDummyConfig(t, realDir, "target.yaml")
	linkCfg := filepath.Join(linkDir, "active.yaml")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Fatal(err)
	}

	t.Run("process side", func(t *testing.T) {
		t.Setenv("FREESBC_CONTROL_SOCKET", "/env/sock")
		t.Setenv("RUNTIME_DIRECTORY", "/run/rt")

		if got := ControlSocketPath("/flag/sock", linkCfg); got != "/flag/sock" {
			t.Errorf("flag = %q, want /flag/sock", got)
		}
		if got := ControlSocketPath("off", linkCfg); got != "" {
			t.Errorf("flag off = %q, want empty", got)
		}
		if got := ControlSocketPath("", linkCfg); got != "/env/sock" {
			t.Errorf("env = %q, want /env/sock", got)
		}
		t.Setenv("FREESBC_CONTROL_SOCKET", "off")
		if got := ControlSocketPath("", linkCfg); got != "" {
			t.Errorf("env off = %q, want empty", got)
		}
		t.Setenv("FREESBC_CONTROL_SOCKET", "")
		if got := ControlSocketPath("", linkCfg); got != "/run/rt/control.sock" {
			t.Errorf("RUNTIME_DIRECTORY = %q, want /run/rt/control.sock", got)
		}
		t.Setenv("RUNTIME_DIRECTORY", "/run/first:/run/second")
		if got := ControlSocketPath("", linkCfg); got != "/run/first/control.sock" {
			t.Errorf("multi RUNTIME_DIRECTORY = %q, want /run/first/control.sock", got)
		}
		t.Setenv("RUNTIME_DIRECTORY", "")
		// Symlinks must NOT be resolved: socket sits beside linkCfg, not realCfg.
		wantBeside := filepath.Join(linkDir, ".active.yaml.sock")
		if got := ControlSocketPath("", linkCfg); got != wantBeside {
			t.Errorf("beside config = %q, want %q", got, wantBeside)
		}
	})

	t.Run("client side", func(t *testing.T) {
		t.Setenv("FREESBC_CONTROL_SOCKET", "/env/sock")
		if got := ControlSocketCandidates("/flag/sock", linkCfg); !slices.Equal(got, []string{"/flag/sock"}) {
			t.Errorf("flag = %v, want [/flag/sock]", got)
		}
		if got := ControlSocketCandidates("", linkCfg); !slices.Equal(got, []string{"/env/sock"}) {
			t.Errorf("env = %v, want [/env/sock]", got)
		}
		t.Setenv("FREESBC_CONTROL_SOCKET", "off")
		if got := ControlSocketCandidates("", linkCfg); len(got) != 0 {
			t.Errorf("env off = %v, want empty", got)
		}
		t.Setenv("FREESBC_CONTROL_SOCKET", "")
		want := []string{defaultControlSocket, filepath.Join(linkDir, ".active.yaml.sock")}
		if got := ControlSocketCandidates("", linkCfg); !slices.Equal(got, want) {
			t.Errorf("default = %v, want %v", got, want)
		}
	})
}

// TestControlClientErrorsAndDiscovery tests all four typed error codes,
// symlink matching, late-starting process discovery on candidate 2, and
// candidate error precedence.
func TestControlClientErrorsAndDiscovery(t *testing.T) {
	t.Setenv("FREESBC_CONTROL_SOCKET", "")

	t.Run("not_running missing and stale", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")

		missing := filepath.Join(dir, "absent.sock")
		var st StatusResponse
		err := DialControl(cfgPath, missing).Get(context.Background(), "/api/status", &st)
		var ce *ControlError
		if !errors.As(err, &ce) || ce.Code != ControlErrNotRunning {
			t.Fatalf("missing file: err = %v, want not_running", err)
		}

		stale := filepath.Join(dir, "stale.sock")
		ln, err := net.Listen("unix", stale)
		if err != nil {
			t.Fatal(err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()
		err = DialControl(cfgPath, stale).Get(context.Background(), "/api/status", &st)
		if !errors.As(err, &ce) || ce.Code != ControlErrNotRunning {
			t.Fatalf("stale socket: err = %v, want not_running", err)
		}
	})

	t.Run("no_response hung server", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		sockPath := filepath.Join(dir, "hung.sock")

		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		done := make(chan struct{})
		defer close(done)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					<-done
				}(c)
			}
		}()

		cli := DialControl(cfgPath, sockPath)
		cli.Timeout = 150 * time.Millisecond
		var st StatusResponse
		err = cli.Get(context.Background(), "/api/status", &st)
		var ce *ControlError
		if !errors.As(err, &ce) || ce.Code != ControlErrNoResponse {
			t.Fatalf("hung server: err = %v, want no_response", err)
		}
	})

	t.Run("instance_mismatch and nonexistent -c and symlink match", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgA := writeDummyConfig(t, dir, "a.yaml")
		cfgB := writeDummyConfig(t, dir, "b.yaml")
		linkA := filepath.Join(dir, "link-a.yaml")
		if err := os.Symlink(cfgA, linkA); err != nil {
			t.Fatal(err)
		}
		sockPath := filepath.Join(dir, "a.sock")

		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgA)
		s.SetControlSocket(sockPath)
		startServerRun(t, s)
		waitUnixStatus(t, sockPath)

		// Process runs cfgA, client asks for cfgB -> instance_mismatch naming cfgA.
		var st StatusResponse
		err := DialControl(cfgB, sockPath).Get(context.Background(), "/api/status", &st)
		var ce *ControlError
		if !errors.As(err, &ce) || ce.Code != ControlErrInstanceMismatch {
			t.Fatalf("wrong file: err = %v, want instance_mismatch", err)
		}
		if ce.RunningConfig != cfgA || !strings.Contains(ce.Message, cfgA) {
			t.Errorf("instance_mismatch error should name %q: RunningConfig=%q Message=%q", cfgA, ce.RunningConfig, ce.Message)
		}

		// Nonexistent -c matches nothing -> instance_mismatch.
		missingCfg := filepath.Join(dir, "does-not-exist.yaml")
		err = DialControl(missingCfg, sockPath).Get(context.Background(), "/api/status", &st)
		if !errors.As(err, &ce) || ce.Code != ControlErrInstanceMismatch {
			t.Fatalf("missing -c: err = %v, want instance_mismatch", err)
		}

		// Symlink to cfgA is the same file -> succeeds.
		if err := DialControl(linkA, sockPath).Get(context.Background(), "/api/status", &st); err != nil {
			t.Fatalf("symlink to same file: %v", err)
		}
	})

	t.Run("finds process starting later on second candidate", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgPath := writeDummyConfig(t, dir, "freesbc.yaml")
		cand1 := filepath.Join(dir, "run-control.sock") // never bound
		cand2 := besideConfigSocket(cfgPath)

		origDefault := defaultControlSocket
		defaultControlSocket = cand1
		t.Cleanup(func() { defaultControlSocket = origDefault })

		cli := DialControl(cfgPath, "")
		var st StatusResponse
		err := cli.Get(context.Background(), "/api/status", &st)
		var ce *ControlError
		if !errors.As(err, &ce) || ce.Code != ControlErrNotRunning {
			t.Fatalf("first attempt = %v, want not_running", err)
		}

		// Start the server on candidate 2 (beside config); same client must find it.
		s := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgPath)
		s.SetControlSocket(cand2)
		startServerRun(t, s)
		waitUnixStatus(t, cand2)

		if err := cli.Get(context.Background(), "/api/status", &st); err != nil {
			t.Fatalf("second attempt after server started on candidate 2: %v", err)
		}
		if st.ConfigPath != cfgPath {
			t.Errorf("config_path = %q, want %q", st.ConfigPath, cfgPath)
		}
	})

	t.Run("multi-candidate error precedence", func(t *testing.T) {
		dir := shortSockDir(t)
		cfgWant := writeDummyConfig(t, dir, "want.yaml")
		cfgOther := writeDummyConfig(t, dir, "other.yaml")

		// Candidate 1 = defaultControlSocket, Candidate 2 = besideConfigSocket(cfgWant).
		cand1 := filepath.Join(dir, "cand1.sock")
		cand2 := besideConfigSocket(cfgWant)
		origDefault := defaultControlSocket
		defaultControlSocket = cand1
		t.Cleanup(func() { defaultControlSocket = origDefault })

		// Helper: start a hung listener on path.
		startHung := func(t *testing.T, path string) {
			t.Helper()
			ln, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			t.Cleanup(func() { close(done); _ = ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) { defer c.Close(); <-done }(c)
				}
			}()
		}

		// 1. no_response (cand1) vs not_running (cand2) -> no_response.
		startHung(t, cand1)
		cli := DialControl(cfgWant, "")
		cli.Timeout = 150 * time.Millisecond
		var st StatusResponse
		err := cli.Get(context.Background(), "/api/status", &st)
		var ce *ControlError
		if !errors.As(err, &ce) || ce.Code != ControlErrNoResponse {
			t.Fatalf("no_response vs not_running: got %v, want no_response", err)
		}

		// 2. no_response (cand1) vs permission_denied (cand2) -> permission_denied.
		sDenied := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgWant)
		sDenied.allowUID = func(uint32) bool { return false }
		sDenied.SetControlSocket(cand2)
		cancelDenied, _, waitDenied := startServerRun(t, sDenied)
		waitUnixStatus(t, cand2)

		err = cli.Get(context.Background(), "/api/status", &st)
		if !errors.As(err, &ce) || ce.Code != ControlErrPermissionDenied {
			t.Fatalf("no_response vs permission_denied: got %v, want permission_denied", err)
		}

		// 3. instance_mismatch (cand2) vs permission_denied (cand1) -> instance_mismatch.
		cancelDenied()
		_ = waitDenied()

		// Swap cand1 to a permission_denied server and cand2 to an instance_mismatch server.
		cand1b := filepath.Join(dir, "cand1b.sock")
		defaultControlSocket = cand1b
		sPerm := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgWant)
		sPerm.allowUID = func(uint32) bool { return false }
		sPerm.SetControlSocket(cand1b)
		startServerRun(t, sPerm)
		waitUnixStatus(t, cand1b)

		sOther := New(nil, nil, config.NewStore(mustCfg(t)), emptyDeps(), nil, cfgOther)
		sOther.SetControlSocket(cand2)
		startServerRun(t, sOther)
		waitUnixStatus(t, cand2)

		err = cli.Get(context.Background(), "/api/status", &st)
		if !errors.As(err, &ce) || ce.Code != ControlErrInstanceMismatch {
			t.Fatalf("permission_denied vs instance_mismatch: got %v, want instance_mismatch", err)
		}
	})
}
