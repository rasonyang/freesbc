package config

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// reloadRig is a config file with a watcher on it, started from the file's
// snapshot as app.Run does, and what the watcher logged.
type reloadRig struct {
	path  string
	store *Store
	logs  *syncBuffer
}

// startReloadRig loads body, then runs beforeWatch, then starts Watch.
func startReloadRig(t *testing.T, body string, beforeWatch func(path string), prepare func(*Config, bool) (func(), error)) *reloadRig {
	t.Helper()
	r := &reloadRig{path: filepath.Join(t.TempDir(), "freesbc.yaml"), logs: &syncBuffer{}}
	r.write(t, body)
	cfg, sum, err := LoadSnapshot(r.path)
	if err != nil {
		t.Fatal(err)
	}
	r.store = NewFileStore(cfg, sum)
	if beforeWatch != nil {
		beforeWatch(r.path)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Watch(ctx, r.path, r.store, slog.New(slog.NewTextHandler(r.logs, nil)), prepare)
	}()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, 3*time.Second, func() bool { return r.store.ReloadStatus().Watching })
	return r
}

// logged reports whether a log line containing msg also contains every one of
// attrs.
func (r *reloadRig) logged(msg string, attrs ...string) bool {
next:
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if !strings.Contains(line, msg) {
			continue
		}
		for _, a := range attrs {
			if !strings.Contains(line, a) {
				continue next
			}
		}
		return true
	}
	return false
}

// write replaces the file atomically, so the watcher never reads half of it.
func (r *reloadRig) write(t *testing.T, body string) {
	t.Helper()
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, r.path); err != nil {
		t.Fatal(err)
	}
}

// wait waits for a status that satisfies cond and returns it.
func (r *reloadRig) wait(t *testing.T, cond func(ReloadStatus) bool) ReloadStatus {
	t.Helper()
	var st ReloadStatus
	waitFor(t, 5*time.Second, func() bool { st = r.store.ReloadStatus(); return cond(st) })
	return st
}

func TestWatchRecordsFileSums(t *testing.T) {
	r := startReloadRig(t, minimalYAML, nil, nil)
	if st := r.store.ReloadStatus(); st.SHA256 != Sum([]byte(minimalYAML)) || st.FailedSHA256 != "" || st.Problems != nil {
		t.Fatalf("startup status = %+v", st)
	}

	good := minimalYAML + "shield: { ban: 99m }\n"
	r.write(t, good)
	r.wait(t, func(st ReloadStatus) bool { return st.SHA256 == Sum([]byte(good)) })
	waitFor(t, time.Second, func() bool { return r.logged("config reloaded", "sha256="+Sum([]byte(good))) })

	bad := good + "bogus: 1\n"
	r.write(t, bad)
	st := r.wait(t, func(st ReloadStatus) bool { return st.FailedSHA256 != "" })
	if st.FailedSHA256 != Sum([]byte(bad)) || st.SHA256 != Sum([]byte(good)) {
		t.Errorf("failed status = %+v, want the bad file's sum and the good one kept", st)
	}
	if len(st.Problems) != 1 || st.Problems[0].Code != CodeUnknownKey || st.Problems[0].Line != 10 {
		t.Errorf("problems = %+v", st.Problems)
	}
	if st.LastError != `line 10: unknown field "bogus"` {
		t.Errorf("last error = %q", st.LastError)
	}
	waitFor(t, time.Second, func() bool { return r.logged("config reload failed", "sha256="+Sum([]byte(bad))) })

	// The next good reload clears every failure member.
	r.write(t, minimalYAML)
	st = r.wait(t, func(st ReloadStatus) bool { return st.SHA256 == Sum([]byte(minimalYAML)) })
	if st.LastError != "" || st.FailedSHA256 != "" || st.Problems != nil || !st.Watching {
		t.Errorf("recovered status = %+v", st)
	}
}

// A reload that cannot read the file has no sum, not the one an earlier
// failure read.
func TestWatchFailedReadHasNoSum(t *testing.T) {
	r := startReloadRig(t, minimalYAML, nil, nil)
	r.write(t, "public: [")
	r.wait(t, func(st ReloadStatus) bool { return st.FailedSHA256 != "" })

	// The path now resolves to a directory, which cannot be read.
	link := r.path + ".link"
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := os.Rename(link, r.path); err != nil {
		t.Fatal(err)
	}
	st := r.wait(t, func(st ReloadStatus) bool { return len(st.Problems) == 1 && st.Problems[0].Code == CodeReadFailed })
	if st.FailedSHA256 != "" || st.SHA256 != Sum([]byte(minimalYAML)) {
		t.Errorf("status = %+v, want no failed sum", st)
	}
}

// A write between the load and the watch is loaded, and a file that did not
// change in between is not reloaded.
func TestWatchLoadsWriteBeforeWatch(t *testing.T) {
	changed := minimalYAML + "shield: { ban: 99m }\n"
	r := startReloadRig(t, minimalYAML, func(path string) {
		if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
	}, nil)
	r.wait(t, func(st ReloadStatus) bool { return st.SHA256 == Sum([]byte(changed)) })
	if got := r.store.Current().Shield.Ban.Std(); got != 99*time.Minute {
		t.Errorf("shield.ban = %s, want the write made before the watch", got)
	}

	same := startReloadRig(t, minimalYAML, nil, nil)
	time.Sleep(3 * reloadDebounce)
	if st := same.store.ReloadStatus(); !st.LastOK.IsZero() {
		t.Errorf("an unchanged file was reloaded: %+v", st)
	}
}

// A reload published but not fully applied reports the file as both loaded
// and failed, in one step.
func TestWatchPartialApplyHasBothSums(t *testing.T) {
	prepare := func(*Config, bool) (func(), error) { return func() { panic("boom") }, nil }
	r := startReloadRig(t, minimalYAML, nil, prepare)
	next := minimalYAML + "shield: { ban: 99m }\n"
	r.write(t, next)
	st := r.wait(t, func(st ReloadStatus) bool { return st.SHA256 == Sum([]byte(next)) })
	if st.FailedSHA256 != st.SHA256 || !strings.Contains(st.LastError, "panicked") || len(st.Problems) != 1 || st.LastOK.IsZero() || !st.Partial {
		t.Errorf("status = %+v", st)
	}
}

// A password hash reaches no member of the status and no log line: not from
// the lines around an error, nor when it is given to the wrong key.
func TestWatchReportsNoPasswordHash(t *testing.T) {
	const hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	for name, extra := range map[string]string{
		"syntax error on the next line": "admin:\n  password_hash: \"" + hash + "\"\n  listen: [\n",
		"as a key":                      "\"" + hash + "\": 1\n",
		"as another key's value":        "admin:\n  listen: \"" + hash + "\"\n  password_hash: \"" + hash + "\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := startReloadRig(t, minimalYAML, nil, nil)
			r.write(t, minimalYAML+extra)
			st := r.wait(t, func(st ReloadStatus) bool { return st.LastError != "" })
			waitFor(t, time.Second, func() bool { return r.logged("config reload failed") })
			all := st.LastError + "\n" + r.logs.String()
			for _, p := range st.Problems {
				all += "\n" + p.Key + " " + p.Message
			}
			// The salt and digest, however much of the prefix survived.
			if strings.Contains(all, hash[7:20]) {
				t.Errorf("the hash is reported:\n%s", all)
			}
		})
	}
}

// A bad edge.carriers entry reports its line in the file (never a position
// relative to the entry) in reload.problems, reload.last_error and the log.
func TestWatchCarrierErrorReportsFileLine(t *testing.T) {
	posRe := regexp.MustCompile(`\[\d+:\d+\]`)
	const base = "public: { ip: 203.0.113.7 }\n" +
		"private: { ip: 10.77.0.2 }\n" +
		"edge:\n" +
		"  switch: [10.77.0.10:5060]\n" +
		"  listen: { udp: 5060 }\n" +
		"  carriers:\n" +
		"    first: sip.example.com\n"
	baseLines := strings.Count(base, "\n") // 7

	cases := []struct {
		name    string
		tail    string
		key     string
		line    int
		wantMsg string
		wantLog string
	}{
		{"unknown field", "    second:\n      host: sip.example.net\n      prot: tcp\n", "edge.carriers.second", baseLines + 3, `unknown field "prot"`, `unknown field \"prot\"`},
		{"wrong type", "    second:\n      host: sip.example.net\n      transport: [1]\n", "edge.carriers.second.transport", baseLines + 3, "want a string", "want a string"},
		{"sequence entry", "    second: [1, 2]\n", "edge.carriers.second", baseLines + 1, `want "host[:port]" or a mapping`, "mapping of host"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := startReloadRig(t, minimalYAML, nil, nil)
			bad := base + c.tail
			r.write(t, bad)
			st := r.wait(t, func(st ReloadStatus) bool { return st.FailedSHA256 == Sum([]byte(bad)) })
			if len(st.Problems) != 1 {
				t.Fatalf("problems = %+v, want 1", st.Problems)
			}
			p := st.Problems[0]
			if p.Code != CodeInvalidConfig || p.Key != c.key || p.Line != c.line || !strings.Contains(p.Message, c.wantMsg) {
				t.Errorf("problem = %+v, want key=%q line=%d msg containing %q", p, c.key, c.line, c.wantMsg)
			}
			wantLine := fmt.Sprintf("line %d: %s:", c.line, c.key)
			if !strings.Contains(st.LastError, wantLine) || !strings.Contains(st.LastError, c.wantMsg) {
				t.Errorf("last_error = %q, want %q and %q", st.LastError, wantLine, c.wantMsg)
			}
			waitFor(t, time.Second, func() bool {
				return r.logged("config reload failed", wantLine, c.wantLog)
			})
			if posRe.MatchString(p.Message) || posRe.MatchString(st.LastError) || posRe.MatchString(r.logs.String()) {
				t.Errorf("relative position leaked: problem=%q last_error=%q logs=%q", p.Message, st.LastError, r.logs.String())
			}
		})
	}
}
