package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

const editYAML = `# header
public:
  ip: 203.0.113.7   # advertised
private:
  ip: 10.77.0.2
edge:
  switch: [10.77.0.10:5060]
  listen:
    udp: 5060
shield:
  ban: 1h
`

func setKey(path, key, value string) (EditResult, error) {
	return ConfigSet(EditOptions{Path: path}, []KeyValue{{key, value}})
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantCode(t *testing.T, err error, code string) Error {
	t.Helper()
	errs := AsErrors(err)
	if len(errs) == 0 || errs[0].Code != code {
		t.Fatalf("got %+v, want code %s", errs, code)
	}
	return errs[0]
}

// wantOnly fails when the directory holds anything but the named files: no
// path through the transaction may leave its temporary file.
func wantOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, names) {
		t.Errorf("directory holds %v, want %v", got, names)
	}
}

func TestEditLeavesTheFileAlone(t *testing.T) {
	path := writeConfig(t, editYAML)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, key, value, code string }{
		{name: "no-op", key: "shield.ban", value: "1h"},
		{name: "invalid result", key: "public.ip", value: "nope", code: CodeInvalidConfig},
		{name: "value the decoder refuses", key: "rtp", value: "nope", code: CodeInvalidConfig},
	} {
		res, err := setKey(path, tc.key, tc.value)
		if tc.code != "" {
			wantCode(t, err, tc.code)
		} else if err != nil || res.Changed || res.Written || res.Reload.Class != ReloadNone {
			t.Errorf("%s: %+v, %v", tc.name, res, err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if readFile(t, path) != editYAML || !os.SameFile(before, after) {
			t.Errorf("%s: the file was touched", tc.name)
		}
	}
	wantOnly(t, filepath.Dir(path), "freesbc.yaml")
}

func TestEditKeepsModeOwnerAndSymlink(t *testing.T) {
	path := writeConfig(t, editYAML)
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	// Any group of this user that a new file here would not get by itself.
	// Without one the group is still compared, but proves less.
	fi, _ := os.Stat(path)
	gid := int(fi.Sys().(*syscall.Stat_t).Gid)
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != gid && g != os.Getgid() && os.Chown(path, -1, g) == nil {
			gid = g
			break
		}
	}
	link := filepath.Join(t.TempDir(), "link.yaml")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}

	res, err := setKey(link, "shield.ban", "2h")
	if err != nil || !res.Written || res.Path != link {
		t.Fatalf("%+v, %v", res, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symlink was replaced: %v, %v", fi, err)
	}
	if want := strings.Replace(editYAML, "ban: 1h", "ban: 2h", 1); readFile(t, path) != want {
		t.Errorf("target holds:\n%s", readFile(t, path))
	}
	fi, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); fi.Mode().Perm() != 0o640 || int(st.Gid) != gid || int(st.Uid) != os.Getuid() {
		t.Errorf("mode %v owner %d:%d, want 0640 %d:%d", fi.Mode(), st.Uid, st.Gid, os.Getuid(), gid)
	}
	wantOnly(t, filepath.Dir(link), "link.yaml")
	wantOnly(t, filepath.Dir(path), "freesbc.yaml")
}

func TestEditConcurrentAllLand(t *testing.T) {
	path := writeConfig(t, editYAML)
	// Every shield key, and enough others to make twenty.
	pairs := []KeyValue{
		{"shield.rate_limit", "21/s per_ip"}, {"shield.carrier_rate_limit", "201/s per_ip"}, {"shield.ban", "2h"},
		{"shield.max_sessions", "77"}, {"shield.invite_rate_limit", "9/s"}, {"shield.register_ban", "11/10m"},
		{"shield.register_ban_aor", "12/10m"}, {"shield.admission_ban", "51/5m"}, {"shield.register_ban_long", "21/1h"},
		{"shield.register_ban_aor_long", "22/1h"}, {"shield.admission_ban_long", "31/1h"},
		{"edge.listen.tcp", "5070"}, {"edge.listen.ws", "8081"}, {"edge.advertise.udp", "16060"},
		{"edge.switch_carrier_port", "5080"}, {"edge.srtp", "optional"}, {"edge.allow_insecure_sdes", "true"},
		{"edge.allow_register_auth_mismatch", "true"}, {"rtp", "30000-30999"}, {"public.bind", "172.31.5.10"},
	}
	errs := make([]error, len(pairs))
	var wg sync.WaitGroup
	for i, p := range pairs {
		wg.Go(func() { _, errs[i] = setKey(path, p.Key, p.Value) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	for _, p := range pairs {
		if got, err := ConfigGet(path, "", p.Key); err != nil || fmt.Sprint(got.Value) != p.Value {
			t.Errorf("%s = %v, %v; want %s", p.Key, got.Value, err, p.Value)
		}
	}
	wantOnly(t, filepath.Dir(path), "freesbc.yaml")
}

func TestEditLosesRaceToOutsideWriter(t *testing.T) {
	outside := strings.Replace(editYAML, "ban: 1h", "ban: 9h", 1)
	for name, write := range map[string]func(path string) error{
		"in place": func(path string) error { return os.WriteFile(path, []byte(outside), 0o600) },
		"rename": func(path string) error {
			tmp := filepath.Join(filepath.Dir(path), "editor.tmp")
			if err := os.WriteFile(tmp, []byte(outside), 0o600); err != nil {
				return err
			}
			return os.Rename(tmp, path)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, editYAML)
			testHookBeforeCommit = func() {
				// The comparison comes last: the new file is already complete.
				tmp, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".freesbc.yaml.*.tmp"))
				if len(tmp) != 1 || readFile(t, tmp[0]) != strings.Replace(editYAML, "ban: 1h", "ban: 2h", 1) {
					t.Errorf("the new file is not ready: %v", tmp)
				}
				if err := write(path); err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() { testHookBeforeCommit = nil })
			_, err := setKey(path, "shield.ban", "2h")
			wantCode(t, err, CodeFileChanged)
			if readFile(t, path) != outside {
				t.Error("the outside writer's file was overwritten")
			}
			wantOnly(t, filepath.Dir(path), "freesbc.yaml")
		})
	}
}

func TestEditInterrupted(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			// The test's own registration keeps a miss from killing the test
			// binary, and shows that the signal has arrived.
			seen := make(chan os.Signal, 1)
			signal.Notify(seen, sig)
			defer signal.Stop(seen)
			path := writeConfig(t, editYAML)
			testHookBeforeCommit = func() {
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Error(err)
				}
				<-seen
				// Channels are served one by one: the second signal is seen only
				// when every channel has had the first.
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Error(err)
				}
				<-seen
			}
			t.Cleanup(func() { testHookBeforeCommit = nil })
			res, err := setKey(path, "shield.ban", "2h")
			if e := wantCode(t, err, CodeFailed); !strings.Contains(e.Message, sig.String()) || res.Written {
				t.Errorf("%+v, %+v", res, e)
			}
			if readFile(t, path) != editYAML {
				t.Error("the file changed")
			}
			wantOnly(t, filepath.Dir(path), "freesbc.yaml")
		})
	}
}

func TestEditRemovesStaleTemporaryFiles(t *testing.T) {
	path := writeConfig(t, editYAML)
	dir := filepath.Dir(path)
	stale := ".freesbc.yaml.123.tmp"
	kept := []string{".freesbc.yaml.12.tmp.bak", ".freesbc.yaml.12a.tmp", ".freesbc.yaml.tmp", ".other.yaml.12.tmp", "freesbc.yaml.12.tmp"}
	for _, name := range append(kept, stale) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, ".freesbc.yaml.9.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, ".freesbc.yaml.9.tmp", "freesbc.yaml")

	if _, err := ConfigSet(EditOptions{Path: path, DryRun: true}, []KeyValue{{"shield.ban", "2h"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := setKey(path, "shield.ban", "1h"); err != nil { // a no-op
		t.Fatal(err)
	}
	slices.Sort(kept)
	before := append(slices.Clone(kept), stale)
	slices.Sort(before)
	wantOnly(t, dir, before...)

	if _, err := setKey(path, "shield.ban", "2h"); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, dir, kept...)
}

func TestEditLockTimeout(t *testing.T) {
	path := writeConfig(t, editYAML)
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = 5 * time.Second })
	f, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = setKey(path, "shield.ban", "2h")
	wantCode(t, err, CodeLockTimeout)
	f.Close()
	if _, err := setKey(path, "shield.ban", "2h"); err != nil {
		t.Fatalf("after the lock is gone: %v", err)
	}
}

func TestEditUnreadableAndUnwritable(t *testing.T) {
	dir := t.TempDir()
	_, err := setKey(filepath.Join(dir, "absent.yaml"), "shield.ban", "2h")
	wantCode(t, err, CodeReadFailed)

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = setKey(fifo, "shield.ban", "2h") // must not wait for a writer
	wantCode(t, err, CodeReadFailed)

	if os.Getuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	path := writeConfig(t, editYAML)
	if err := os.Chmod(filepath.Dir(path), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
	_, err = setKey(path, "shield.ban", "2h")
	if e := wantCode(t, err, CodeWriteFailed); e.Hint == "" {
		t.Error("no hint about access to the directory")
	}
	if readFile(t, path) != editYAML {
		t.Error("the file changed")
	}
}

// What is wrong with the file is reported at its line on disk, also when the
// edit moved it, and a key the file does not have has no line.
func TestEditProblemsNameLinesOnDisk(t *testing.T) {
	t.Run("unknown key below an insertion", func(t *testing.T) {
		path := writeConfig(t, editYAML+"bogus: 1\n")
		_, err := setKey(path, "public.bind", "203.0.113.7")
		if e := wantCode(t, err, CodeUnknownKey); e.Line != 12 || e.Column != 1 {
			t.Errorf("line %d column %d, want 12 and 1", e.Line, e.Column)
		}
	})
	t.Run("validation", func(t *testing.T) {
		path := writeConfig(t, editYAML)
		_, err := ConfigSet(EditOptions{Path: path}, []KeyValue{{"public.ip", "nope"}, {"tls.cert", "/c.pem"}})
		lines := map[string]int{}
		for _, e := range AsErrors(err) {
			lines[e.Key] = e.Line
		}
		if lines["public.ip"] != 3 || lines["public.bind"] != 0 || len(lines) < 3 {
			t.Errorf("lines %v, want public.ip at 3 and none for public.bind", lines)
		}
	})
	t.Run("not YAML", func(t *testing.T) {
		path := writeConfig(t, "public: [1\n")
		_, err := setKey(path, "shield.ban", "2h")
		if e := wantCode(t, err, CodeYAMLSyntax); e.Line != 1 {
			t.Errorf("line %d, want 1", e.Line)
		}
	})
	t.Run("refused shape", func(t *testing.T) {
		path := writeConfig(t, strings.Replace(editYAML, "shield:\n", "shield: &s\n", 1))
		_, err := ConfigSet(EditOptions{Path: path}, []KeyValue{{"public.bind", "203.0.113.7"}, {"shield.ban", "2h"}})
		if e := wantCode(t, err, CodeUnsupportedYAML); e.Line != 10 || e.Key != "shield" {
			t.Errorf("%+v, want shield at line 10", e)
		}
	})
}

// One edit under a running process is one reload.
func TestEditReloadsRunningProcessOnce(t *testing.T) {
	for attempt := 1; ; attempt++ {
		setPrivate(t, freeUDPPort(t))
		sipPort := freeUDPPort(t)
		path := writeConfig(t, edgeRunYAML(sipPort, freeUDPPort(t))+"shield: { ban: 1h }\n")
		stores := make(chan *config.Store, 1)
		testHookWatchStarted = func(s *config.Store) { stores <- s }
		t.Cleanup(func() { testHookWatchStarted = nil })
		logs := &lockedBuffer{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Options{ConfigPath: path, ControlSocket: "off", Log: slog.New(slog.NewTextHandler(logs, nil))})
		}()
		t.Cleanup(cancel)
		if err := waitServing(sipPort, done); err != nil {
			cancel()
			if isAddrInUse(err) && attempt < 3 {
				continue
			}
			t.Fatalf("edge plane never served: %v", err)
		}

		res, err := setKey(path, "shield.ban", "42m")
		if err != nil || res.Reload.Class != ReloadHot || len(res.Warnings) != 0 {
			t.Fatalf("%+v, %v", res, err)
		}
		store, deadline := <-stores, time.Now().Add(5*time.Second)
		for store.Current().Shield.Ban.Std() != 42*time.Minute {
			if time.Now().After(deadline) {
				t.Fatalf("the edit was never loaded; log:\n%s", logs)
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(600 * time.Millisecond) // three debounce windows: a second reload would show
		if n := strings.Count(logs.String(), "config reloaded"); n != 1 {
			t.Errorf("%d reloads, want 1; log:\n%s", n, logs)
		}

		// The process takes new switch nodes only where its private socket is.
		res, err = ConfigSet(EditOptions{Path: path}, []KeyValue{{"private.ip", "192.0.2.251"}, {"edge.switch_carrier_port", "5090"}})
		if err != nil || res.Reload.Class != ReloadRestart || !slices.Equal(warningCodes(res), []string{WarnRestartPending, WarnReloadRejected}) {
			t.Errorf("%+v, %v", res, err)
		}
		waitFailures := func(n int) {
			t.Helper()
			for deadline := time.Now().Add(5 * time.Second); strings.Count(logs.String(), "config reload failed") < n; {
				if time.Now().After(deadline) {
					t.Fatalf("want %d refused reloads; log:\n%s", n, logs)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		waitFailures(1)
		// And then not even a hot edit, as the warning says.
		if _, err := setKey(path, "shield.ban", "43m"); err != nil {
			t.Fatal(err)
		}
		waitFailures(2)
		if got := store.Current().Shield.Ban.Std(); got != 42*time.Minute {
			t.Errorf("shield.ban = %s after a refused reload", got)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		return
	}
}

func warningCodes(res EditResult) []string {
	var codes []string
	for _, w := range res.Warnings {
		codes = append(codes, w.Code)
	}
	return codes
}

func TestEditReloadRejected(t *testing.T) {
	t.Setenv("PRIV", "10.77.0.3")
	move := KeyValue{"private.ip", "${PRIV}"}
	for _, tc := range []struct {
		name  string
		pairs []KeyValue
		want  []string
	}{
		{"private socket alone", []KeyValue{move}, []string{WarnRestartPending}},
		{"private socket and a shield key", []KeyValue{move, {"shield.ban", "2h"}}, []string{WarnRestartPending}},
		{"private socket and the switch nodes", []KeyValue{move, {"edge.switch_carrier_port", "5090"}}, []string{WarnRestartPending, WarnReloadRejected}},
	} {
		path := writeConfig(t, editYAML)
		res, err := ConfigSet(EditOptions{Path: path, DryRun: true}, tc.pairs)
		if err != nil || !slices.Equal(warningCodes(res), tc.want) {
			t.Errorf("%s: %+v, %v; want %v", tc.name, res.Warnings, err, tc.want)
		}
		for _, w := range res.Warnings {
			if strings.Contains(w.Message, "10.77.0.3") || strings.Contains(w.Message, "\n") {
				t.Errorf("%s: %q is not redacted or not one line", tc.name, w.Message)
			}
		}
	}

	// A drain (issue #443) brings no new address, so the move beside it does
	// not make a process refuse the file.
	two := strings.Replace(editYAML, "10.77.0.10:5060]", "10.77.0.10:5060, 10.77.0.11:5060]", 1)
	movedYAML := strings.Replace(two, "ip: 10.77.0.2", "ip: 10.77.0.3", 1)
	parse := func(src string) *config.Config {
		cfg, err := config.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	var drained EditResult
	drained.classify(parse(two), parse(strings.Replace(movedYAML, "11:5060]", "11:5060]\n  switch_drain: [10.77.0.11:5060]", 1)))
	if !slices.Equal(warningCodes(drained), []string{WarnRestartPending}) {
		t.Errorf("private socket and a drain: %+v", drained.Warnings)
	}

	// A carrier that fits only the listener the same edit adds.
	old, err := config.Parse([]byte(strings.Replace(editYAML, "udp: 5060", "tcp: 5060", 1)))
	if err != nil {
		t.Fatal(err)
	}
	next, err := config.Parse([]byte(strings.Replace(editYAML, "  listen:\n", "  carriers: { a: 198.51.100.1 }\n  listen:\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	var res EditResult
	res.classify(old, next)
	if !slices.Equal(warningCodes(res), []string{WarnRestartPending, WarnReloadRejected}) {
		t.Errorf("udp carrier without a running udp listener: %+v", res.Warnings)
	}
}

func TestEditWithoutEffectIsClassNone(t *testing.T) {
	t.Setenv("S", "off")
	res, err := setKey(writeConfig(t, editYAML), "edge.srtp", "${S}")
	if err != nil || !res.Written || res.Reload.Class != ReloadNone {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestEditChownRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may give a file any owner")
	}
	fd, err := syscall.Open("/etc/hosts", syscall.O_RDONLY, 0) // owned by root
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "freesbc.yaml")
	old := os.NewFile(uintptr(fd), path)
	defer old.Close()
	_, err = replaceFile(path, old, nil, nil)
	if e := wantCode(t, err, CodeWriteFailed); !strings.Contains(e.Hint, "owner") || strings.Contains(e.Hint, "directory") {
		t.Errorf("hint = %q", e.Hint)
	}
	wantOnly(t, dir)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
