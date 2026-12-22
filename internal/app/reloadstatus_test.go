package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// runningApp is an app.Run without an admin: section, seen through its
// control socket.
type runningApp struct {
	path string
	sock string
	yaml string // the file it started on
	cli  *admin.ControlClient
}

// startRunningApp starts Run and waits until it reports ready. A non-nil
// gapWrite runs between the startup load and the watcher, with the config
// path and the startup text.
func startRunningApp(t *testing.T, gapWrite func(path, yaml string)) *runningApp {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "control.sock")

	for attempt := 1; ; attempt++ {
		sipPort, privPort, upPort := freeUDPPort(t), freeUDPPort(t), freeUDPPort(t)
		setPrivate(t, privPort)
		body := edgeRunYAML(sipPort, upPort)
		a := &runningApp{path: writeConfig(t, body), sock: sock, yaml: body}
		if gapWrite != nil {
			testHookConfigLoaded = func() { gapWrite(a.path, body) }
			t.Cleanup(func() { testHookConfigLoaded = nil })
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Options{ConfigPath: a.path, ControlSocket: sock,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"})
		}()
		if err := waitServing(sipPort, done); err != nil {
			cancel()
			if isAddrInUse(err) && attempt < 3 {
				continue
			}
			t.Fatalf("edge plane never served: %v", err)
		}
		t.Cleanup(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("Run did not return after cancel")
			}
		})
		a.cli = admin.DialControl(a.path, sock)
		a.wait(t, func(st admin.StatusResponse) bool { return st.Ready })
		return a
	}
}

// wait polls /api/status until cond accepts it.
func (a *runningApp) wait(t *testing.T, cond func(admin.StatusResponse) bool) admin.StatusResponse {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st admin.StatusResponse
		err := a.cli.Get(context.Background(), "/api/status", &st)
		if err == nil && cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("status never matched: %+v, err %v", st, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// replace swaps the config file atomically.
func (a *runningApp) replace(t *testing.T, body string) {
	t.Helper()
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, a.path); err != nil {
		t.Fatal(err)
	}
}

func fileSum(body string) string { return config.Sum([]byte(body)) }

func TestRunReportsLoadedFile(t *testing.T) {
	a := startRunningApp(t, nil)
	st := a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.Watching })
	if st.Reload.SHA256 != fileSum(a.yaml) || st.Reload.LastOK != nil {
		t.Fatalf("startup reload = %+v, want the file's sum and no reload", st.Reload)
	}
	if _, err := time.Parse(time.RFC3339, st.Started); err != nil {
		t.Errorf("started = %q: %v", st.Started, err)
	}

	good := a.yaml + "shield: { ban: 99m }\n"
	a.replace(t, good)
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.SHA256 == fileSum(good) })

	bad := good + "bogus: 1\n"
	a.replace(t, bad)
	st = a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.FailedSHA256 != "" })
	if st.Reload.FailedSHA256 != fileSum(bad) || st.Reload.SHA256 != fileSum(good) {
		t.Errorf("reload = %+v, want the bad file failed and the good one kept", st.Reload)
	}
	if p := st.Reload.Problems; len(p) != 1 || p[0].Code != config.CodeUnknownKey || p[0].Line == 0 || p[0].Message == "" {
		t.Errorf("problems = %+v", p)
	}
}

func TestRunLoadsWriteBeforeWatch(t *testing.T) {
	var changed string
	a := startRunningApp(t, func(path, body string) {
		changed = body + "shield: { ban: 99m }\n"
		if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
			t.Error(err)
		}
	})
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.SHA256 == fileSum(changed) })
}

// A syntax error on the line after password_hash puts no hash into the status,
// the health condition or its history.
func TestRunFailedReloadShowsNoPasswordHash(t *testing.T) {
	const hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	a := startRunningApp(t, nil)
	bad := a.yaml + "admin:\n  password_hash: \"" + hash + "\"\n  listen: [\n"
	a.replace(t, bad)
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.FailedSHA256 == fileSum(bad) })

	for _, path := range []string{"/api/status", "/api/health", "/api/health/history"} {
		var raw json.RawMessage
		if err := a.cli.Get(context.Background(), path, &raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), hash[7:20]) || strings.Contains(string(raw), "password_hash") {
			t.Errorf("%s shows lines of the file: %s", path, raw)
		}
		if path != "/api/status" && !strings.Contains(string(raw), "config_reload_failed") {
			t.Errorf("%s lacks config_reload_failed: %s", path, raw)
		}
	}
}

func TestApplyOnRunningProcess(t *testing.T) {
	stores := make(chan *config.Store, 3)
	testHookWatchStarted = func(s *config.Store) { stores <- s }
	t.Cleanup(func() { testHookWatchStarted = nil })
	a := startRunningApp(t, nil)
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.Watching })
	applyOpts := func() EditOptions {
		return EditOptions{
			Path:  a.path,
			Apply: &RuntimeOptions{Socket: a.sock, Timeout: 5 * time.Second, Wait: 10 * time.Second},
		}
	}
	set := func(key, value string, apply bool) (EditResult, error) {
		opts := EditOptions{Path: a.path}
		if apply {
			opts = applyOpts()
		}
		return ConfigSet(opts, []KeyValue{{key, value}})
	}
	readBytes := func() []byte {
		t.Helper()
		b, err := os.ReadFile(a.path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, changed := range []bool{true, false} {
		res, err := set("shield.ban", "42m", true)
		if err != nil || res.Changed != changed || res.Written != changed || !res.Reload.Apply.Applied || len(res.Reload.Apply.RestartRequired) != 0 {
			t.Fatalf("%+v %+v, %v", res, res.Reload.Apply, err)
		}
	}
	store := <-stores
	for len(stores) > 0 { // of an attempt that lost its port
		store = <-stores
	}
	if got := store.Current().Shield.Ban.Std(); got != 42*time.Minute {
		t.Errorf("shield.ban = %s", got)
	}

	// A staged restart-only change that does not move the private socket
	// (even in edge.listen) still lets a switch edit apply.
	if _, err := set("edge.listen.tcp", strconv.Itoa(freeTCPPort(t)), false); err != nil {
		t.Fatal(err)
	}
	st := a.wait(t, func(st admin.StatusResponse) bool {
		return slices.Equal(st.Reload.RestartRequired, []string{"edge.listen"})
	})
	if len(st.Reload.PrivateSocketRestart) != 0 {
		t.Fatalf("private_socket_restart = %v, want empty", st.Reload.PrivateSocketRestart)
	}
	if res, err := set("edge.switch_carrier_port", "5080", true); err != nil || !res.Written || !res.Reload.Apply.Applied {
		t.Fatalf("switch edit with non-moving edge.listen staged: %+v %+v, %v", res, res.Reload.Apply, err)
	}
	if res, err := ConfigUnset(applyOpts(), []string{"edge.switch_carrier_port"}, false); err != nil || !res.Written || !res.Reload.Apply.Applied {
		t.Fatalf("unset switch_carrier_port: %+v %+v, %v", res, res.Reload.Apply, err)
	}

	// Moving private.ip stages a private-socket move: non-switch hot edits
	// still apply, switch edits are refused before the write with
	// apply_needs_restart, and later hot edits still apply.
	t.Setenv("FSBC_PRIVATE", "192.0.2.251")
	if _, err := set("private.ip", "${FSBC_PRIVATE}", false); err != nil {
		t.Fatal(err)
	}
	a.wait(t, func(st admin.StatusResponse) bool {
		return slices.Equal(st.Reload.PrivateSocketRestart, []string{"private"})
	})

	if res, err := set("shield.ban", "2h", true); err != nil || !res.Written || !res.Reload.Apply.Applied {
		t.Fatalf("hot edit with private staged: %+v %+v, %v", res, res.Reload.Apply, err)
	}
	before := readBytes()
	res, err := set("edge.switch_carrier_port", "5090", true)
	e := wantCode(t, err, CodeApplyNeedsRestart)
	if res.Written || !res.Changed || res.Diff == "" || res.Reload.Apply.Applied || e.Key != "private" || e.Line == 0 ||
		!strings.Contains(e.Hint, "restart") || !strings.Contains(e.Hint, "take back") {
		t.Errorf("refused switch edit: res=%+v apply=%+v err=%+v", res, res.Reload.Apply, e)
	}
	if !bytes.Equal(readBytes(), before) {
		t.Fatal("refused switch edit changed the file")
	}
	if res, err := set("shield.ban", "3h", true); err != nil || !res.Written || !res.Reload.Apply.Applied {
		t.Fatalf("later hot edit after refused switch edit: %+v %+v, %v", res, res.Reload.Apply, err)
	}
	if got := store.Current().Shield.Ban.Std(); got != 3*time.Hour {
		t.Errorf("shield.ban = %s, want 3h", got)
	}

	// Without --apply the switch edit is written and refused by the process
	// (hiding the expanded ${FSBC_PRIVATE}). Another switch change is still
	// refused before the write, while undoing the refused change applies.
	staged := a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.SHA256 == config.Sum(readBytes()) })
	if _, err := set("edge.switch_carrier_port", "5090", false); err != nil {
		t.Fatal(err)
	}
	st = a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.FailedSHA256 != "" })
	if st.Reload.SHA256 != staged.Reload.SHA256 {
		t.Errorf("reload = %+v", st.Reload)
	}
	for _, p := range st.Reload.Problems {
		if strings.Contains(p.Message, "192.0.2.251") {
			t.Errorf("the process shows an expanded value: %s", p.Message)
		}
	}
	refusedBytes := readBytes()
	res, err = set("edge.switch_carrier_port", "5091", true)
	wantCode(t, err, CodeApplyNeedsRestart)
	if res.Written || !bytes.Equal(readBytes(), refusedBytes) {
		t.Errorf("second switch edit while refused wrote the file: %+v", res)
	}
	if res, err := ConfigUnset(applyOpts(), []string{"edge.switch_carrier_port"}, false); err != nil || !res.Written || !res.Reload.Apply.Applied {
		t.Fatalf("undo refused switch change: %+v %+v, %v", res, res.Reload.Apply, err)
	}
	if got := store.Current().Edge.SwitchCarrierPort; got != 0 {
		t.Errorf("switch_carrier_port = %d, want 0", got)
	}

	// Refusals the command cannot foresee still take the exit-6 reload_failed
	// path and hide expanded values.
	envFile := filepath.Join(t.TempDir(), "freesbc.env")
	if err := os.WriteFile(envFile, []byte("FSBC_RATE=15/s per_ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := applyOpts()
	opts.EnvFile = envFile
	res, err = ConfigSet(opts, []KeyValue{{"shield.rate_limit", "${FSBC_RATE}"}})
	wantCode(t, err, CodeReloadFailed)
	if !res.Written || res.Reload.Class != ReloadHot || res.Reload.Apply.Applied {
		t.Errorf("unforeseeable refusal: %+v %+v", res, res.Reload.Apply)
	}
	for _, e := range AsErrors(err) {
		if strings.Contains(e.Message, "15/s per_ip") {
			t.Errorf("the command shows an expanded value: %s", e.Message)
		}
	}
}
