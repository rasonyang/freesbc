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
	"slices"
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

// startApplyStub is startStub on a valid file with extra appended.
func startApplyStub(t *testing.T, extra string) *stubProcess {
	t.Helper()
	p := startStub(t)
	writeFile(t, filepath.Dir(p.cfg), "freesbc.yaml", edgeConfig+extra)
	sum := sumOf(t, p.cfg)
	p.set(func() { p.reload.SHA256 = sum })
	return p
}

// onWrite calls f once, when the bytes of the file at path have changed.
func onWrite(t *testing.T, path string, f func(sum string)) (done <-chan struct{}) {
	t.Helper()
	before := sumOf(t, path)
	stop, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			if data, err := os.ReadFile(path); err == nil && config.Sum(data) != before {
				f(config.Sum(data))
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-finished })
	return finished
}

// wantApply checks the exit code, the first error and, when there is a
// result, what it says about the write and the process.
func wantApply(t *testing.T, code int, env jsonEnvelope, exit int, errCode string, written, applied bool) map[string]any {
	t.Helper()
	first := ""
	if len(env.Errors) > 0 {
		first = env.Errors[0].Code
	}
	if code != exit || env.OK != (exit == ExitOK) || first != errCode {
		t.Fatalf("exit %d, errors %+v, result %s; want exit %d %s", code, env.Errors, env.Result, exit, errCode)
	}
	m := resultMap(t, env)
	if r := m["reload"].(map[string]any); m["written"] != written || r["applied"] != applied || r["restart_required"] == nil {
		t.Errorf("result %s; want written %v, applied %v", env.Result, written, applied)
	}
	return m
}

func TestApply(t *testing.T) {
	p := startApplyStub(t, "")
	p.set(func() { p.reload.RestartRequired = []string{"rtp"} })
	onWrite(t, p.cfg, func(sum string) { p.set(func() { p.reload.SHA256 = sum }) })
	code, env := p.run(t, "config", "set", "shield.ban=2h", "--apply")
	m := wantApply(t, code, env, ExitOK, "", true, true)
	if got, _ := json.Marshal(m["reload"]); string(got) != `{"applied":true,"class":"hot","keys":[],"restart_required":["rtp"]}` {
		t.Errorf("reload = %s", got)
	}
	if len(env.Warnings) != 1 || env.Warnings[0].Code != "restart_pending" || !strings.Contains(env.Warnings[0].Message, "rtp") {
		t.Errorf("warnings = %+v", env.Warnings)
	}

	code, env = p.run(t, "config", "set", "shield.ban=2h", "--apply")
	if m := wantApply(t, code, env, ExitOK, "", false, true); m["changed"] != false {
		t.Errorf("second run: %s", env.Result)
	}
	// Loaded is loaded, whether or not a later edit would be.
	p.set(func() { p.reload.Watching = false })
	code, env = p.run(t, "config", "set", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitOK, "", false, true)

	code, out, errOut := runCLI("config", "unset", "nope", "--apply", "-c", p.cfg)
	if code != ExitUsage {
		t.Errorf("unset: exit %d %s%s", code, out, errOut)
	}
	code, out, errOut = runCLI("config", "unset", "hep", "--if-exists", "--apply", "-c", p.cfg, "--socket", p.sock)
	if code != ExitOK || !strings.Contains(out, "loaded by the running process") || !strings.Contains(errOut, "rtp") {
		t.Errorf("text: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// What needs a restart is refused before the write.
func TestApplyNeedsRestart(t *testing.T) {
	p := startApplyStub(t, "shield: { ban: 1h }\n")
	before := fileText(t, p.cfg)
	refused := func(keys string, args ...string) jsonEnvelope {
		t.Helper()
		code, env := p.run(t, append([]string{"config"}, append(args, "--apply")...)...)
		wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
		var got []string
		for _, e := range env.Errors {
			got = append(got, e.Key)
			if e.Confirm != "" {
				t.Errorf("%v can be confirmed: %+v", args, e)
			}
		}
		if strings.Join(got, " ") != keys || env.Errors[0].Hint == "" {
			t.Errorf("%v: errors %+v, want keys %q", args, env.Errors, keys)
		}
		if fileText(t, p.cfg) != before {
			t.Fatalf("%v changed the file", args)
		}
		return env
	}
	env := refused("edge.srtp", "set", "edge.srtp=optional")
	if m := resultMap(t, env); m["changed"] != true || m["diff"] == nil {
		t.Errorf("result = %s", env.Result)
	}
	refused("edge.srtp rtp", "set", "rtp=30000-30999", "edge.srtp=optional", "shield.ban=2h")
	// The class comes first: no process is asked.
	code, env := runRuntime(t, shortSocket(t), p.cfg, "config", "set", "edge.srtp=optional", "--apply")
	wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)

	p.set(func() { p.reload.Watching = false })
	refused("", "set", "shield.ban=2h")
	p.set(func() { p.reload.SHA256 = strings.Repeat("0", 64) })
	refused("", "set", "shield.ban=1h")
}

// A key staged earlier is not live, although the file is loaded.
func TestApplyNamesStagedKey(t *testing.T) {
	p := startApplyStub(t, "")
	if code, env := runJSONCode(t, "config", "set", "edge.srtp=optional", "-c", p.cfg); code != ExitOK {
		t.Fatalf("%+v", env)
	}
	staged, stagedText := sumOf(t, p.cfg), fileText(t, p.cfg)
	load := func() {
		p.set(func() {
			p.reload = config.ReloadStatus{SHA256: staged, RestartRequired: []string{"edge.srtp", "hep"}, Watching: true}
		})
	}
	// The process loads the staged file only while the command waits.
	time.AfterFunc(300*time.Millisecond, load)
	for _, args := range [][]string{
		{"set", "edge.srtp=optional"},
		{"set", "edge.srtp=optional", "shield.ban=2h"},
		{"unset", "hep", "--if-exists"},
		{"unset", "hep.address", "--if-exists"},
	} {
		code, env := p.run(t, append(append([]string{"config"}, args...), "--apply")...)
		wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
		if len(env.Errors) != 1 || !strings.Contains(args[1], env.Errors[0].Key) {
			t.Errorf("%v: %+v", args, env.Errors)
		}
		if fileText(t, p.cfg) != stagedText {
			t.Fatalf("%v changed the file", args)
		}
		load()
	}

	// The process learned of the staged key only with the write.
	p.set(func() { p.reload = config.ReloadStatus{SHA256: "old", Watching: true} })
	onWrite(t, p.cfg, func(sum string) {
		p.set(func() { p.reload.SHA256, p.reload.RestartRequired = sum, []string{"edge.srtp"} })
	})
	code, env := p.run(t, "config", "set", "edge.srtp=optional", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitNotApplied, "not_in_sync", true, false)
	if !strings.Contains(env.Errors[0].Message, "edge.srtp") {
		t.Errorf("errors = %+v", env.Errors)
	}
}

func runJSONCode(t *testing.T, args ...string) (int, jsonEnvelope) {
	t.Helper()
	code, out, _ := runCLI(append(args, "--json")...)
	return code, parseJSONLine(t, out)
}

func TestApplyRiskComesFirst(t *testing.T) {
	saved := config.RiskRules
	t.Cleanup(func() { config.RiskRules = saved })
	config.RiskRules = append(config.RiskRules, config.RiskRule{Code: "test_ban", Check: func(c *config.Config) []config.Risk {
		if c.Shield.Ban.Std().Hours() < 5 {
			return nil
		}
		return []config.Risk{{Subject: "ban", Key: "shield.ban", Message: "a long ban"}}
	}})
	p := startApplyStub(t, "")
	args := []string{"config", "set", "shield.ban=9h", "edge.srtp=optional", "--apply"}
	code, env := p.run(t, args...)
	wantApply(t, code, env, ExitBlocked, "risk", false, false)
	if len(env.Errors) != 2 || env.Errors[1].Code != "apply_needs_restart" || env.Errors[1].Key != "edge.srtp" {
		t.Errorf("errors = %+v", env.Errors)
	}
	code, env = p.run(t, append(args, "--confirm-risk", "test_ban")...)
	wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
	if len(env.Errors) != 1 || fileText(t, p.cfg) != edgeConfig {
		t.Errorf("errors = %+v, file %s", env.Errors, fileText(t, p.cfg))
	}
}

func TestApplyReachesNoProcess(t *testing.T) {
	p := startStub(t)
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"shield: { ban: 1h }\n")
	before := fileText(t, cfg)
	for _, tc := range []struct{ sock, code string }{
		{shortSocket(t), "not_running"},
		{p.sock, "instance_mismatch"},
	} {
		for _, value := range []string{"2h", "1h"} {
			code, env := runRuntime(t, tc.sock, cfg, "config", "set", "shield.ban="+value, "--apply")
			wantError(t, code, env, ExitUnreachable, tc.code)
			if fileText(t, cfg) != before {
				t.Fatal("the file changed")
			}
		}
	}
}

func TestApplyReloadFailed(t *testing.T) {
	const hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	p := startApplyStub(t, "tls: { cert: \"${CERT}\", key: k }\n")
	t.Setenv("CERT", "/very/secret/cert.pem")
	refuse := func(sum string) {
		p.set(func() {
			p.reload.FailedSHA256, p.reload.LastError, p.reload.LastErrorAt = sum, "text the CLI never shows", time.Now()
			p.reload.Problems = []config.Problem{{Code: config.CodeInvalidConfig, Key: "tls", Message: "/very/secret/cert.pem " + hash}}
		})
	}
	check := func(env jsonEnvelope) {
		t.Helper()
		all := fmt.Sprintf("%+v", env.Errors)
		if len(env.Errors) != 2 || env.Errors[1].Key != "tls" || env.Errors[1].Line != 6 ||
			strings.Contains(all, "secret") || strings.Contains(all, hash[7:20]) || strings.Contains(all, "never shows") {
			t.Errorf("errors = %s", all)
		}
	}
	onWrite(t, p.cfg, refuse)
	code, env := p.run(t, "config", "set", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitNotApplied, "reload_failed", true, false)
	check(env)

	code, env = p.run(t, "config", "set", "shield.ban=2h", "--apply")
	if m := wantApply(t, code, env, ExitNotApplied, "reload_failed", false, false); m["changed"] != false {
		t.Errorf("no-op: %s", env.Result)
	}
	check(env)

	// Published but not fully applied: the file is both loaded and failed.
	onWrite(t, p.cfg, func(sum string) { refuse(sum); p.set(func() { p.reload.SHA256 = sum }) })
	code, env = p.run(t, "config", "set", "shield.ban=3h", "--apply")
	wantApply(t, code, env, ExitNotApplied, "reload_failed", true, false)
	code, env = p.run(t, "config", "set", "shield.ban=3h", "--apply")
	wantApply(t, code, env, ExitNotApplied, "reload_failed", false, false)
}

// The process refused the same bytes earlier; what it says of that is no
// answer to this write.
func TestApplyIgnoresEarlierFailure(t *testing.T) {
	p := startApplyStub(t, "shield: { ban: 1h }\n")
	next := config.Sum([]byte(strings.Replace(fileText(t, p.cfg), "1h", "2h", 1)))
	p.set(func() { p.reload.FailedSHA256, p.reload.LastErrorAt = next, time.Unix(1, 0) })
	onWrite(t, p.cfg, func(sum string) {
		time.Sleep(400 * time.Millisecond)
		p.set(func() { p.reload = config.ReloadStatus{SHA256: sum, Watching: true} })
	})
	code, env := p.run(t, "config", "set", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)
}

func TestApplyNotInSync(t *testing.T) {
	p := startApplyStub(t, "")
	code, env := p.run(t, "config", "set", "shield.ban=2h", "--apply", "--apply-timeout", "300ms")
	wantApply(t, code, env, ExitNotApplied, "not_in_sync", true, false)
	if strings.Contains(env.Errors[0].Hint, "another writer") {
		t.Errorf("hint = %q", env.Errors[0].Hint)
	}
	code, env = p.run(t, "config", "set", "shield.ban=2h", "--apply", "--apply-timeout", "300ms")
	if m := wantApply(t, code, env, ExitNotApplied, "not_in_sync", false, false); m["changed"] != false {
		t.Errorf("no-op: %s", env.Result)
	}
	sum := sumOf(t, p.cfg)
	p.set(func() { p.reload.SHA256 = sum })
	code, env = p.run(t, "config", "set", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitOK, "", false, true)
}

// A second edit runs while the first one waits, and the process loads only
// its bytes.
func TestApplySecondWriter(t *testing.T) {
	p := startApplyStub(t, "")
	var second int
	done := onWrite(t, p.cfg, func(string) {
		second, _, _ = runCLI("config", "set", "shield.max_sessions=9", "-c", p.cfg)
		data, _ := os.ReadFile(p.cfg)
		p.set(func() { p.reload.SHA256 = config.Sum(data) })
	})
	code, env := p.run(t, "config", "set", "shield.ban=2h", "--apply", "--apply-timeout", "2s")
	select {
	case <-done:
	default:
		t.Error("the second edit had to wait for the first")
	}
	wantApply(t, code, env, ExitNotApplied, "not_in_sync", true, false)
	if h := env.Errors[0].Hint; second != ExitOK || !strings.Contains(h, "another writer") || !strings.Contains(h, "freesbc reload") {
		t.Errorf("second edit: exit %d; hint %q", second, h)
	}
	if text := fileText(t, p.cfg); !strings.Contains(text, "2h") || !strings.Contains(text, "max_sessions: 9") {
		t.Errorf("file = %s", text)
	}
}

// After the write the process goes away, runs another file, or accepts the
// connection and never answers.
func TestApplyProcessLostAfterWrite(t *testing.T) {
	for _, mode := range []string{"stopped", "replaced", "silent"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := writeFile(t, dir, "freesbc.yaml", edgeConfig)
			other := writeFile(t, dir, "other.yaml", edgeConfig)
			before, sock := sumOf(t, cfg), shortSocket(t)
			l, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			end := make(chan struct{})
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := cfg
				if data, _ := os.ReadFile(cfg); config.Sum(data) != before {
					switch mode {
					case "stopped":
						_ = l.Close()
						panic(http.ErrAbortHandler)
					case "replaced":
						path = other
					case "silent":
						<-end
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"config_path": path, "reload": map[string]any{"sha256": before, "watching": true}})
			})}
			go func() { _ = srv.Serve(l) }()
			t.Cleanup(func() { close(end); _ = srv.Close() })

			start := time.Now()
			code, env := runRuntime(t, sock, cfg, "config", "set", "shield.ban=2h", "--apply", "--apply-timeout", "500ms", "--timeout", "30s")
			wantApply(t, code, env, ExitNotApplied, "not_in_sync", true, false)
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %s with --apply-timeout 500ms", d)
			}
			want := map[string]string{"stopped": "not running", "replaced": "other.yaml", "silent": "no response"}[mode]
			if !strings.Contains(env.Errors[0].Message, want) {
				t.Errorf("message = %q, want %q", env.Errors[0].Message, want)
			}
		})
	}
}

func TestApplyInvalidFile(t *testing.T) {
	p := startApplyStub(t, "shield: { ban: 1h }\nrtp: 5-1\n")
	before := fileText(t, p.cfg)
	for _, arg := range []string{"rtp=20000-20999", "shield.ban=1h", "shield.ban=2h"} {
		code, env := p.run(t, "config", "set", arg, "--apply")
		wantError(t, code, env, ExitFailed, "invalid_config")
		if !strings.Contains(env.Errors[0].Hint, "without --apply") || fileText(t, p.cfg) != before {
			t.Errorf("%s: %+v", arg, env.Errors)
		}
	}
}

func TestApplyUsage(t *testing.T) {
	p := startApplyStub(t, "")
	for _, args := range [][]string{
		{"--apply", "--dry-run"},
		{"--apply", "--apply-timeout", "0s"},
		{"--apply", "--apply-timeout", "-1s"},
		{"--apply", "--timeout", "0s"},
		{"--apply-timeout", "5s"},
		{"--timeout", "5s"},
		{"--socket", p.sock},
	} {
		for _, verb := range [][]string{{"set", "shield.ban=2h"}, {"unset", "hep", "--if-exists"}} {
			code, env := runJSONCode(t, append(append([]string{"config"}, verb...), append(args, "-c", p.cfg)...)...)
			wantError(t, code, env, ExitUsage, "usage")
		}
	}
	if fileText(t, p.cfg) != edgeConfig {
		t.Error("a usage error changed the file")
	}
}

func TestSwitchAddApply(t *testing.T) {
	p := startApplyStub(t, "")
	onWrite(t, p.cfg, func(sum string) { p.set(func() { p.reload.SHA256 = sum }) })
	code, env := p.run(t, "switch", "add", "10.77.0.11:5060", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)
}

// startWatchedControl runs a real config.Watch (with ValidateReload and
// ValidateSwitchSocket as its pre-publish hook) behind a control server.
func startWatchedControl(t *testing.T, initial string) (sock, cfg string, store *config.Store) {
	t.Helper()
	sock = shortSocket(t)
	cfg = writeFile(t, t.TempDir(), "freesbc.yaml", initial)
	boot, sum, err := config.LoadSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store = config.NewFileStore(boot, sum)
	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_ = config.Watch(ctx, cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)), func(next *config.Config) (func(), error) {
			if config.SameSwitches(store.Current(), next) {
				return nil, nil
			}
			if err := config.ValidateReload(boot, next); err != nil {
				return nil, err
			}
			return nil, config.ValidateSwitchSocket(boot, next)
		})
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
	for deadline := time.Now().Add(5 * time.Second); !store.ReloadStatus().Watching; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("watcher never started")
		}
	}
	return sock, cfg, store
}

// Issue #466: staging a move of the private SIP socket blocks --apply switch
// edits before the write, leaves hot non-switch edits working, and still lets
// an undo of a refused switch change go through.
func TestApplySwitchBlockedByPrivateSocketMove(t *testing.T) {
	sock, cfg, _ := startWatchedControl(t, edgeConfig)
	run := func(args ...string) (int, jsonEnvelope) {
		t.Helper()
		return runRuntime(t, sock, cfg, args...)
	}

	if code, env := runJSONCode(t, "config", "set", "private.ip=10.77.0.3", "-c", cfg); code != ExitOK {
		t.Fatalf("stage private.ip: exit %d, %+v", code, env)
	}
	if code, env := run("reload", "--wait", "5s"); code != ExitOK {
		t.Fatalf("reload after stage: exit %d, %+v", code, env)
	}

	// A hot non-switch edit with private staged still applies.
	code, env := run("config", "set", "shield.ban=2h", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)

	// Switch edits are refused before the write with exit 4 and the staged key.
	before := fileText(t, cfg)
	for _, args := range [][]string{
		{"config", "set", "edge.switch_carrier_port=5090", "--apply"},
		{"switch", "add", "10.77.0.11:5060", "--apply"},
	} {
		code, env = run(args...)
		m := wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
		if m["changed"] != true || m["diff"] == nil {
			t.Errorf("%v: result = %s, want changed and diff", args, env.Result)
		}
		if len(env.Errors) != 1 || env.Errors[0].Key != "private" || env.Errors[0].Line == 0 || env.Errors[0].Confirm != "" ||
			!strings.Contains(env.Errors[0].Hint, "restart") || !strings.Contains(env.Errors[0].Hint, "take back") {
			t.Errorf("%v: errors = %+v", args, env.Errors)
		}
		if fileText(t, cfg) != before {
			t.Fatalf("%v modified the file", args)
		}
	}

	// Because the switch edit was not written, a later hot edit still applies.
	code, env = run("config", "set", "shield.ban=3h", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)

	// Without --apply a switch edit is written and refused by the process;
	// another switch edit is still refused before the write, while undoing the
	// refused switch change applies.
	for _, tc := range []struct {
		stage []string
		other []string
		undo  []string
	}{
		{
			stage: []string{"config", "set", "edge.switch_carrier_port=5090"},
			other: []string{"config", "set", "edge.switch_carrier_port=5091"},
			undo:  []string{"config", "unset", "edge.switch_carrier_port"},
		},
		{
			stage: []string{"switch", "add", "10.77.0.11:5060"},
			other: []string{"switch", "add", "10.77.0.12:5060"},
			undo:  []string{"switch", "delete", "10.77.0.11:5060"},
		},
	} {
		if code, env := runJSONCode(t, append(tc.stage, "-c", cfg)...); code != ExitOK {
			t.Fatalf("%v: exit %d, %+v", tc.stage, code, env)
		}
		code, env = run("reload", "--wait", "5s")
		wantError(t, code, env, ExitNotApplied, "reload_failed")

		refused := fileText(t, cfg)
		code, env = run(append(tc.other, "--apply")...)
		wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
		if fileText(t, cfg) != refused {
			t.Fatalf("%v modified the file while a refused switch change was on disk", tc.other)
		}

		code, env = run(append(tc.undo, "--apply")...)
		wantApply(t, code, env, ExitOK, "", true, true)
	}
}

// Staged restart-only changes that do not move the private socket — including
// changes in public and edge.listen — do not block --apply switch edits.
func TestApplySwitchWithNonMovingRestartOnlyStaged(t *testing.T) {
	const natYAML = "public:\n  ip: 203.0.113.7\n  bind: 172.20.0.4\nprivate:\n  ip: 10.77.0.2\nrtp: 20000-20999\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
	sock, cfg, store := startWatchedControl(t, natYAML)
	if code, env := runJSONCode(t, "config", "set", "public.ip=203.0.113.8", "edge.listen.udp=5070", "rtp=30000-30999", "-c", cfg); code != ExitOK {
		t.Fatalf("stage non-moving keys: exit %d, %+v", code, env)
	}
	if code, env := runRuntime(t, sock, cfg, "reload", "--wait", "5s"); code != ExitOK {
		t.Fatalf("reload: exit %d, %+v", code, env)
	}
	if st := store.ReloadStatus(); !slices.Equal(st.RestartRequired, []string{"edge.listen", "public", "rtp"}) || len(st.PrivateSocketRestart) != 0 {
		t.Fatalf("reload status = %+v", st)
	}
	for _, args := range [][]string{
		{"config", "set", "edge.switch_carrier_port=5090", "--apply"},
		{"switch", "add", "10.77.0.11:5060", "--apply"},
	} {
		code, env := runRuntime(t, sock, cfg, args...)
		wantApply(t, code, env, ExitOK, "", true, true)
	}
}

// In the single-IP layout, edge.listen.udp and public.bind can move the
// private SIP socket and therefore block --apply switch edits, naming the key.
func TestApplySwitchBlockedInSingleIPLayout(t *testing.T) {
	const sharedYAML = "public:\n  ip: 203.0.113.7\n  bind: 10.77.0.2\nprivate:\n  ip: 10.77.0.2\nrtp: 10000-19999\nedge:\n  switch: [10.77.0.3:5080]\n  listen: { udp: 16060 }\n"
	sock, cfg, _ := startWatchedControl(t, sharedYAML)
	run := func(args ...string) (int, jsonEnvelope) {
		t.Helper()
		return runRuntime(t, sock, cfg, args...)
	}

	// Moving edge.listen.udp moves the shared socket's port.
	if code, env := runJSONCode(t, "config", "set", "edge.listen.udp=16070", "-c", cfg); code != ExitOK {
		t.Fatalf("stage edge.listen.udp: exit %d, %+v", code, env)
	}
	if code, env := run("reload", "--wait", "5s"); code != ExitOK {
		t.Fatalf("reload: exit %d, %+v", code, env)
	}
	before := fileText(t, cfg)
	code, env := run("config", "set", "edge.switch_carrier_port=5090", "--apply")
	wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
	if len(env.Errors) != 1 || env.Errors[0].Key != "edge.listen" || fileText(t, cfg) != before {
		t.Errorf("edge.listen refusal: errors=%+v", env.Errors)
	}

	// Taking back the staged change lets the switch edit apply.
	if code, env := runJSONCode(t, "config", "set", "edge.listen.udp=16060", "-c", cfg); code != ExitOK {
		t.Fatalf("revert edge.listen.udp: exit %d, %+v", code, env)
	}
	if code, env := run("reload", "--wait", "5s"); code != ExitOK {
		t.Fatalf("reload after revert: exit %d, %+v", code, env)
	}
	code, env = run("config", "set", "edge.switch_carrier_port=5090", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)

	// Leaving the single-IP layout via public.bind moves the private port from 16060 to 5060.
	if code, env := runJSONCode(t, "config", "set", "public.bind=10.77.0.4", "-c", cfg); code != ExitOK {
		t.Fatalf("stage public.bind: exit %d, %+v", code, env)
	}
	if code, env := run("reload", "--wait", "5s"); code != ExitOK {
		t.Fatalf("reload: exit %d, %+v", code, env)
	}
	before = fileText(t, cfg)
	code, env = run("switch", "add", "10.77.0.5:5080", "--apply")
	wantApply(t, code, env, ExitBlocked, "apply_needs_restart", false, false)
	if len(env.Errors) != 1 || env.Errors[0].Key != "public" || fileText(t, cfg) != before {
		t.Errorf("public refusal: errors=%+v", env.Errors)
	}
}

// If a staged private-socket move was reverted on disk before the watcher
// caught up, precheck sees that the file's private socket no longer matches
// the process's stale snapshot and does not falsely refuse a switch edit.
func TestApplySwitchAfterUnloadedRevert(t *testing.T) {
	sock := shortSocket(t)
	movedYAML := strings.Replace(edgeConfig, "10.77.0.2", "10.77.0.3", 1)
	movedCfg, err := config.Parse([]byte(movedYAML))
	if err != nil {
		t.Fatal(err)
	}
	// Disk already holds edgeConfig (reverted), while the process still holds movedYAML.
	cfg := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig)
	store := config.NewStore(movedCfg)
	var mu sync.Mutex
	rl := config.ReloadStatus{
		SHA256:               config.Sum([]byte(movedYAML)),
		RestartRequired:      []string{"private"},
		PrivateSocketRestart: []string{"private"},
		Watching:             true,
	}
	serveControl(t, cfg, sock, store, admin.Deps{
		Version: version,
		Ready:   func() bool { return true },
		Reload:  func() config.ReloadStatus { mu.Lock(); defer mu.Unlock(); return rl },
	})
	onWrite(t, cfg, func(sum string) {
		mu.Lock()
		rl = config.ReloadStatus{SHA256: sum, Watching: true}
		mu.Unlock()
	})
	code, env := runRuntime(t, sock, cfg, "config", "set", "edge.switch_carrier_port=5090", "--apply")
	wantApply(t, code, env, ExitOK, "", true, true)
}
