package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// stubProcess is a running process as the runtime commands see it: a control
// server built from stub admin.Deps, on the config file cfg.
type stubProcess struct {
	cfg  string
	sock string

	mu       sync.Mutex
	reload   config.ReloadStatus
	ready    bool
	draining bool
	calls    int
	health   []admin.HealthCondition
	slow     time.Duration // how long /api/registrations takes
}

// set changes the stub's state.
func (p *stubProcess) set(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "control.sock")
}

// serveControl runs a control server for cfg until the test ends.
func serveControl(t *testing.T, cfg, sock string, store *config.Store, deps admin.Deps) {
	t.Helper()
	srv := admin.New(nil, nil, store, deps, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	srv.SetControlSocket(sock)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.Dial("unix", sock)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("control socket never came up: %v", err)
		}
	}
}

// startStub serves a ready process that has loaded its file.
func startStub(t *testing.T) *stubProcess {
	t.Helper()
	p := &stubProcess{sock: shortSocket(t), ready: true}
	p.cfg = writeFile(t, t.TempDir(), "freesbc.yaml", "public: {}\nrtp: 10000-10001\n")
	p.reload = config.ReloadStatus{SHA256: sumOf(t, p.cfg), Watching: true}
	store := config.NewStore(&config.Config{})
	serveControl(t, p.cfg, p.sock, store, admin.Deps{
		Version: version,
		Ready:   func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.ready },
		Reload:  func() config.ReloadStatus { p.mu.Lock(); defer p.mu.Unlock(); return p.reload },
		Ports:   func() (int, int) { return 2, 100 },
		ActiveCalls: func() int {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.calls
		},
		DrainState: func() (bool, time.Time) {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.draining, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		},
		SetDraining: func(on bool) bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			changed := p.draining != on
			p.draining = on
			return changed
		},
		Registrations: func(string, int, int) ([]admin.Registration, int) {
			p.mu.Lock()
			d := p.slow
			p.mu.Unlock()
			time.Sleep(d)
			return nil, 7
		},
		Health: func() []admin.HealthCondition {
			p.mu.Lock()
			defer p.mu.Unlock()
			return p.health
		},
	})
	return p
}

func sumOf(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return config.Sum(data)
}

// run runs a runtime command with --json against the socket.
func runRuntime(t *testing.T, sock, cfg string, args ...string) (int, jsonEnvelope) {
	t.Helper()
	args = append(args, "--json", "-c", cfg, "--socket", sock)
	code, out, errOut := runCLI(args...)
	env := parseJSONLine(t, out)
	if env.Exit != code {
		t.Errorf("%v: envelope exit %d, process exit %d", args, env.Exit, code)
	}
	if errOut != "" {
		t.Errorf("%v: stderr = %q", args, errOut)
	}
	return code, env
}

func (p *stubProcess) run(t *testing.T, args ...string) (int, jsonEnvelope) {
	t.Helper()
	return runRuntime(t, p.sock, p.cfg, args...)
}

// wantError checks the exit code and the first error.
func wantError(t *testing.T, code int, env jsonEnvelope, exit int, errCode string) {
	t.Helper()
	if code != exit || env.OK || len(env.Errors) == 0 || env.Errors[0].Code != errCode || env.Result != nil {
		t.Errorf("exit %d, ok %v, errors %+v, result %s; want exit %d and %s", code, env.OK, env.Errors, env.Result, exit, errCode)
	}
}

func resultMap(t *testing.T, env jsonEnvelope) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(env.Result, &m); err != nil {
		t.Fatalf("result %s: %v", env.Result, err)
	}
	return m
}

func TestStatusReportsProcess(t *testing.T) {
	p := startStub(t)
	p.set(func() {
		for i := range 12 {
			p.health = append(p.health, admin.HealthCondition{ID: fmt.Sprintf("c%02d", i), Severity: admin.HealthDegraded})
		}
		p.calls = 3
		p.reload.RestartRequired = []string{"rtp"}
		p.reload.LastOK = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	})
	code, env := p.run(t, "status")
	if code != ExitOK || env.Command != "status" || len(env.Warnings) != 0 {
		t.Fatalf("exit %d, %+v", code, env)
	}
	m := resultMap(t, env)
	for _, k := range []string{"version", "pid", "started", "uptime_seconds", "config_path", "ready",
		"draining", "active_calls", "ports", "registrations", "health", "reload"} {
		if _, ok := m[k]; !ok {
			t.Errorf("result lacks %s: %s", k, env.Result)
		}
	}
	if _, ok := m["binary_version"]; ok {
		t.Errorf("binary_version is given for an equal version: %s", env.Result)
	}
	if m["ready"] != true || m["draining"] != false || m["active_calls"] != 3.0 || m["registrations"] != 7.0 || m["config_path"] != p.cfg {
		t.Errorf("result = %s", env.Result)
	}
	health := m["health"].(map[string]any)
	if health["status"] != "degraded" || len(health["conditions"].([]any)) != 10 {
		t.Errorf("health = %v, want degraded and 10 ids", health)
	}
	want := `{"in_sync":true,"last_ok":"2026-01-02T03:04:05Z","restart_required":["rtp"],"watching":true}`
	if got, _ := json.Marshal(m["reload"]); string(got) != want {
		t.Errorf("reload = %s, want %s", got, want)
	}

	// An edited file the process has not loaded.
	writeFile(t, filepath.Dir(p.cfg), "freesbc.yaml", "public: {}\n")
	_, env = p.run(t, "status")
	if r := resultMap(t, env)["reload"].(map[string]any); r["in_sync"] != false {
		t.Errorf("reload = %v, want not in sync", r)
	}

	// Another binary than the running one.
	old := version
	version = "v9.9.9"
	t.Cleanup(func() { version = old })
	code, env = p.run(t, "status")
	if code != ExitOK || resultMap(t, env)["binary_version"] != "v9.9.9" || len(env.Warnings) != 1 || env.Warnings[0].Code != "version_mismatch" {
		t.Errorf("exit %d, result %s, warnings %+v", code, env.Result, env.Warnings)
	}
}

func TestStatusWait(t *testing.T) {
	p := startStub(t)
	p.set(func() { p.ready = false })

	code, env := p.run(t, "status")
	if code != ExitOK || resultMap(t, env)["ready"] != false {
		t.Errorf("without --wait: exit %d, %s", code, env.Result)
	}

	code, env = p.run(t, "status", "--wait", "500ms")
	wantError(t, code, env, ExitNotApplied, "wait_timeout")

	time.AfterFunc(500*time.Millisecond, func() { p.set(func() { p.ready = true }) })
	code, env = p.run(t, "status", "--wait", "10s")
	if code != ExitOK || resultMap(t, env)["ready"] != true {
		t.Errorf("exit %d, %+v", code, env)
	}

	// The wait ends between the ready answer and the rest of the status.
	p.set(func() { p.slow = 600 * time.Millisecond })
	code, env = p.run(t, "status", "--wait", "300ms")
	if code != ExitOK || resultMap(t, env)["ready"] != true {
		t.Errorf("wait over once ready: exit %d, %+v", code, env)
	}
	code, env = p.run(t, "status", "--wait", "300ms", "--timeout", "200ms")
	wantError(t, code, env, ExitUnreachable, "no_response")
}

// A process that starts after the command is found.
func TestStatusWaitFindsLateProcess(t *testing.T) {
	sock := shortSocket(t)
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", "x: 1\n")
	started := make(chan struct{})
	go func() {
		time.Sleep(500 * time.Millisecond)
		serveControl(t, cfg, sock, config.NewStore(&config.Config{}), admin.Deps{
			Ready:         func() bool { return true },
			DrainState:    func() (bool, time.Time) { return false, time.Time{} },
			SetDraining:   func(bool) bool { return false },
			Registrations: func(string, int, int) ([]admin.Registration, int) { return nil, 0 },
		})
		close(started)
	}()
	code, env := runRuntime(t, sock, cfg, "status", "--wait", "10s")
	<-started
	if code != ExitOK {
		t.Errorf("exit %d, %+v", code, env.Errors)
	}
}

func TestRuntimeCommandsWithNoProcess(t *testing.T) {
	sock := shortSocket(t)
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", "x: 1\n")
	for _, args := range [][]string{
		{"status"}, {"status", "--wait", "400ms"}, {"reload"}, {"reload", "--wait", "400ms"},
		{"drain"}, {"drain", "on"}, {"drain", "on", "--wait", "400ms"}, {"drain", "off"},
	} {
		code, env := runRuntime(t, sock, cfg, args...)
		wantError(t, code, env, ExitUnreachable, "not_running")
	}
}

// --wait bounds the whole command when the process accepts the connection and
// never answers.
func TestRuntimeWaitBoundsSilentProcess(t *testing.T) {
	sock := shortSocket(t)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", "x: 1\n")
	for _, args := range [][]string{{"status"}, {"reload"}, {"drain", "on"}} {
		start := time.Now()
		code, env := runRuntime(t, sock, cfg, append(args, "--wait", "300ms")...)
		wantError(t, code, env, ExitUnreachable, "no_response")
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%v took %s with --wait 300ms", args, d)
		}
	}
	code, env := runRuntime(t, sock, cfg, "status", "--timeout", "200ms")
	wantError(t, code, env, ExitUnreachable, "no_response")
}

func TestRuntimeInstanceMismatch(t *testing.T) {
	p := startStub(t)
	other := writeFile(t, t.TempDir(), "freesbc.yaml", "x: 1\n")
	for _, args := range [][]string{{"status"}, {"reload"}, {"drain", "on"}} {
		code, env := runRuntime(t, p.sock, other, args...)
		wantError(t, code, env, ExitUnreachable, "instance_mismatch")
		if len(env.Errors) > 0 && !strings.Contains(env.Errors[0].Message, p.cfg) {
			t.Errorf("message %q does not name the running file", env.Errors[0].Message)
		}
	}
	if p.draining {
		t.Error("drain on reached a process running another file")
	}
}

func TestReload(t *testing.T) {
	p := startStub(t)
	code, env := p.run(t, "reload")
	if code != ExitOK || env.Command != "reload" || len(env.Warnings) != 0 {
		t.Fatalf("in sync: exit %d, %+v", code, env)
	}
	if got := string(env.Result); got != `{"in_sync":true,"watching":true,"restart_required":[]}` {
		t.Errorf("result = %s", got)
	}

	p.set(func() { p.reload.RestartRequired = []string{"rtp", "tls"} })
	code, env = p.run(t, "reload")
	if code != ExitOK || len(env.Warnings) != 1 || env.Warnings[0].Code != "restart_pending" ||
		!strings.Contains(env.Warnings[0].Message, "rtp, tls") {
		t.Errorf("restart pending: exit %d, warnings %+v", code, env.Warnings)
	}

	// The process refused the bytes on disk. A validation problem gets the
	// line of its key, a decode error keeps its own.
	writeFile(t, filepath.Dir(p.cfg), "freesbc.yaml", "public: {}\nrtp: 1-2\n")
	bad := sumOf(t, p.cfg)
	p.set(func() {
		p.reload.FailedSHA256, p.reload.LastError = bad, "text the CLI never shows"
		p.reload.LastErrorAt = time.Now()
		p.reload.Problems = []config.Problem{
			{Code: config.CodeInvalidConfig, Key: "rtp", Message: "too small"},
			{Code: config.CodeUnknownKey, Line: 9, Message: "unknown field"},
		}
	})
	code, env = p.run(t, "reload")
	wantError(t, code, env, ExitNotApplied, "reload_failed")
	if e := env.Errors; len(e) != 3 || e[1].Code != "invalid_config" || e[1].Key != "rtp" || e[1].Line != 2 ||
		e[2].Code != "unknown_key" || e[2].Line != 9 {
		t.Errorf("errors = %+v", e)
	}
	code, out, errOut := runCLI("reload", "-c", p.cfg, "--socket", p.sock)
	if code != ExitNotApplied || out != "" || strings.Contains(errOut, "never shows") ||
		!strings.Contains(errOut, "rtp: too small (line 2)") {
		t.Errorf("text: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// Published but not fully applied: the file is both loaded and failed.
	p.set(func() { p.reload.SHA256 = bad })
	code, env = p.run(t, "reload")
	wantError(t, code, env, ExitNotApplied, "reload_failed")
	code, env = p.run(t, "reload", "--wait", "1s")
	wantError(t, code, env, ExitNotApplied, "reload_failed")
	_, env = p.run(t, "status")
	if r := resultMap(t, env)["reload"].(map[string]any); r["in_sync"] != false {
		t.Errorf("status of a partly applied file = %v", r)
	}
}

func TestReloadNotInSync(t *testing.T) {
	p := startStub(t)
	writeFile(t, filepath.Dir(p.cfg), "freesbc.yaml", "public: {}\n")
	next := sumOf(t, p.cfg)

	code, env := p.run(t, "reload")
	wantError(t, code, env, ExitNotApplied, "not_in_sync")
	if strings.Contains(env.Errors[0].Hint, "restart") {
		t.Errorf("hint = %q with a running watcher", env.Errors[0].Hint)
	}

	p.set(func() { p.reload.Watching = false })
	code, env = p.run(t, "reload")
	wantError(t, code, env, ExitNotApplied, "not_in_sync")
	if !strings.Contains(env.Errors[0].Hint, "restart") {
		t.Errorf("hint = %q, want it to say only a restart loads the file", env.Errors[0].Hint)
	}

	p.set(func() { p.reload.Watching = true })
	code, env = p.run(t, "reload", "--wait", "500ms")
	wantError(t, code, env, ExitNotApplied, "not_in_sync")

	time.AfterFunc(500*time.Millisecond, func() { p.set(func() { p.reload.SHA256 = next }) })
	code, env = p.run(t, "reload", "--wait", "10s")
	if code != ExitOK {
		t.Errorf("exit %d, %+v", code, env.Errors)
	}
}

// A process that sends no sha256 and no ready is neither in sync nor ready.
func TestRuntimeMissingMembers(t *testing.T) {
	sock := shortSocket(t)
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", "x: 1\n")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/status" {
			_ = json.NewEncoder(w).Encode(map[string]any{"config_path": cfg, "version": version, "reload": map[string]any{}})
			return
		}
		_, _ = io.WriteString(w, "{}")
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	code, env := runRuntime(t, sock, cfg, "status")
	if code != ExitOK {
		t.Fatalf("exit %d, %+v", code, env.Errors)
	}
	m := resultMap(t, env)
	if m["ready"] != false || m["reload"].(map[string]any)["in_sync"] != false {
		t.Errorf("result = %s", env.Result)
	}
	code, env = runRuntime(t, sock, cfg, "status", "--wait", "400ms")
	wantError(t, code, env, ExitNotApplied, "wait_timeout")
	code, env = runRuntime(t, sock, cfg, "reload")
	wantError(t, code, env, ExitNotApplied, "not_in_sync")
}

func TestDrain(t *testing.T) {
	p := startStub(t)
	drain := func(want string, args ...string) {
		t.Helper()
		code, env := p.run(t, args...)
		if code != ExitOK || string(env.Result) != want {
			t.Errorf("%v: exit %d, result %s, errors %+v; want %s", args, code, env.Result, env.Errors, want)
		}
	}
	const off = `{"draining":false,"active_calls":0}`
	const on = `{"draining":true,"since":"2026-01-02T03:04:05Z","active_calls":0}`
	drain(off, "drain")
	drain(off, "drain", "status")
	drain(on, "drain", "on")
	drain(on, "drain", "on", "--wait", "1s")
	drain(on, "drain")
	drain(off, "drain", "off")
	if _, env := p.run(t, "drain"); env.Command != "drain status" {
		t.Errorf("command = %q, want drain status", env.Command)
	}

	p.set(func() { p.calls = 1 })
	code, env := p.run(t, "drain", "on", "--wait", "1s")
	wantError(t, code, env, ExitNotApplied, "wait_timeout")
	drain(`{"draining":true,"since":"2026-01-02T03:04:05Z","active_calls":1}`, "drain")

	time.AfterFunc(500*time.Millisecond, func() { p.set(func() { p.calls = 0 }) })
	drain(on, "drain", "on", "--wait", "10s")

	// Someone leaves drain while this command waits for it.
	p.set(func() { p.calls = 1 })
	time.AfterFunc(500*time.Millisecond, func() { p.set(func() { p.draining = false }) })
	code, env = p.run(t, "drain", "on", "--wait", "10s")
	wantError(t, code, env, ExitFailed, "failed")
}

func TestRuntimeUsage(t *testing.T) {
	p := startStub(t)
	for _, args := range [][]string{
		{"status", "extra"},
		{"status", "--timeout", "0s"},
		{"status", "--wait", "-1s"},
		{"reload", "--wait", "soon"},
		{"drain", "status", "--wait", "1s"},
		{"drain", "off", "--wait", "1s"},
		{"drain", "--wait", "1s", "on"},
		{"drain", "maybe"},
	} {
		code, env := p.run(t, args...)
		wantError(t, code, env, ExitUsage, "usage")
	}
	if p.draining {
		t.Error("a refused command changed the drain")
	}
}

func TestRuntimeTextOutput(t *testing.T) {
	p := startStub(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "in sync"},
		{[]string{"reload"}, "loaded by the running process"},
		{[]string{"drain", "on"}, "draining: yes since 2026-01-02T03:04:05Z, active calls: 0"},
		{[]string{"drain", "off"}, "draining: no, active calls: 0"},
	} {
		code, out, errOut := runCLI(append(tc.args, "-c", p.cfg, "--socket", p.sock)...)
		if code != ExitOK || !strings.Contains(out, tc.want) || errOut != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errOut)
		}
	}
}

// A real watcher behind the control server: a broken edit on the line after
// password_hash reaches no output of the commands.
func TestRuntimeShowsNoPasswordHash(t *testing.T) {
	const hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	const good = "public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
	sock := shortSocket(t)
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", good)
	c, sum, err := config.LoadSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := config.NewFileStore(c, sum)
	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_ = config.Watch(ctx, cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	}()
	t.Cleanup(func() { cancel(); <-watched })
	serveControl(t, cfg, sock, store, admin.Deps{
		Version:       version,
		Ready:         func() bool { return true },
		Reload:        store.ReloadStatus,
		DrainState:    func() (bool, time.Time) { return false, time.Time{} },
		SetDraining:   func(bool) bool { return false },
		Registrations: func(string, int, int) ([]admin.Registration, int) { return nil, 0 },
	})

	for _, extra := range []string{
		"admin:\n  password_hash: \"" + hash + "\"\n  listen: [\n",
		"admin:\n  listen: \"" + hash + "\"\n  password_hash: \"" + hash + "\"\n",
		"\"" + hash + "\": 1\n",
	} {
		writeFile(t, filepath.Dir(cfg), "freesbc.yaml", good+extra)
		code, env := runRuntime(t, sock, cfg, "reload", "--wait", "5s")
		wantError(t, code, env, ExitNotApplied, "reload_failed")
		for _, args := range [][]string{{"reload"}, {"reload", "--json"}, {"status"}, {"status", "--json"}} {
			_, out, errOut := runCLI(append(args, "-c", cfg, "--socket", sock)...)
			if strings.Contains(out+errOut, hash[7:20]) {
				t.Errorf("%v shows the hash: %s%s", args, out, errOut)
			}
		}
	}

	// The repair.
	writeFile(t, filepath.Dir(cfg), "freesbc.yaml", good)
	if code, env := runRuntime(t, sock, cfg, "reload", "--wait", "5s"); code != ExitOK {
		t.Errorf("after the repair: exit %d, %+v", code, env.Errors)
	}
}
