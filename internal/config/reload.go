package config

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

// reloadDebounce coalesces editor write bursts into one reload.
const reloadDebounce = 200 * time.Millisecond

// Watch monitors the config file and hot-swaps validated configs into store.
// It watches the parent directory (not the file) so atomic-rename saves keep
// working. When the path is a symlink it also follows the link: a swap of
// any link on the way to the file (a Kubernetes ConfigMap renames a new
// "..data" link into place and never touches the visible file) and an
// in-place edit of the target in another directory both reload. An invalid
// config is logged and the previous one stays active. Blocks until ctx is
// cancelled.
//
// Watch must start before anything else replaces the store's snapshot (it
// is the only caller of Replace): the snapshot current when it starts is
// the one the process started with, and every reload is diffed against it
// with RestartOnlyChanges. A reload that edits restart-only settings is
// still published, for its hot settings, with a warning naming the
// settings that will only take effect on restart.
//
// When the store knows which bytes its snapshot came from (NewFileStore),
// Watch compares them with the file once the watch is in place, so a write
// between the load and the watch is not lost.
//
// A reload that is asked for (Store.AskReload) loads the file whether or not
// it changed, on this goroutine like any other, and answers with its outcome.
// Once Watch has returned, AskReload answers ErrNotWatching.
//
// An asked reload that is refused stays refused: a later file event for the
// same bytes, such as one still pending when the request was made, checks them
// as the request did, until another reload is published.
//
// prepare, when not nil, is the pre-publish hook of the planes that apply a
// reload themselves rather than reading the store (app passes the edge's).
// It is called with a config that parsed and validated, before anything is
// published, and must change nothing: an error fails the reload like a bad
// file. reread says to read again what the file only names, also when no byte
// of it changed: AskReload wants this load, or refused these bytes. On success
// the config is published and then apply, when not nil, is called from this
// goroutine, one reload at a time. A panic in prepare fails the reload. After
// a panic in apply the reload is recorded as published and then as failed,
// because the plane may hold only part of the change until a restart.
func Watch(ctx context.Context, path string, store *Store, log *slog.Logger, prepare func(next *Config, reread bool) (apply func(), err error)) error {
	// Also on an early return: a request must not wait for a loop that never
	// starts.
	defer store.stop()
	boot := store.Current()
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()
	if err := w.Add(filepath.Dir(abs)); err != nil {
		return err
	}
	links := newLinkTracker(abs, w, log)
	store.setWatching(true)
	defer store.setWatching(false)

	fire := make(chan struct{}, 1)
	var timer *time.Timer
	schedule := func() {
		if timer != nil {
			timer.Stop()
		}
		timer = time.AfterFunc(reloadDebounce, func() {
			select {
			case fire <- struct{}{}:
			default:
			}
		})
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	// The watch is in place: any later write raises an event, so this covers
	// only the ones before it.
	if have := store.ReloadStatus().SHA256; have != "" {
		if data, err := ReadFile(abs); err != nil || Sum(data) != have {
			schedule()
		}
	}

	// The sums of the bytes that an asked load refused since the last
	// publish.
	refused := map[string]bool{}

	load := func(asked bool) {
		cfg, sum, err := LoadSnapshot(abs)
		var apply func()
		if err == nil && prepare != nil {
			err = noPanic("the config reload hook", func() (err error) {
				apply, err = prepare(cfg, asked || refused[sum])
				return err
			})
			if err != nil && asked {
				refused[sum] = true
			}
		}
		if err != nil {
			text, problems := reloadFailure(err)
			log.Error("config reload failed, keeping previous config", sumAttr(sum, "err", text)...)
			store.reloadFailed(time.Now(), sum, text, problems)
			return
		}
		changed := RestartOnlyChanges(boot, cfg)
		if len(changed) > 0 {
			log.Warn("config reload changes restart-only settings; the running process keeps its startup values until restart",
				"settings", changed)
		}
		store.Replace(cfg)
		clear(refused)
		if apply != nil {
			err = noPanic("applying the reload", func() error { apply(); return nil })
		}
		if err != nil {
			text, problems := reloadFailure(err)
			log.Error("config reload published but not fully applied; restart to apply it", sumAttr(sum, "err", text)...)
			store.reloadPartial(time.Now(), sum, changed, text, problems)
			return
		}
		store.reloadOK(time.Now(), sum, changed)
		log.Info("config reloaded", "path", abs, "sha256", sum)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 && links.affects(ev.Name) {
				schedule()
			}
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			log.Error("config watcher error", "err", err)
		case <-fire:
			load(false)
		case reply := <-store.asks:
			load(true)
			// Only this goroutine records outcomes, so the status is this
			// load's.
			reply <- store.ReloadStatus()
		}
	}
}

// linkTracker decides whether a directory event can have changed the config
// file's content. It remembers where the path currently resolves to, so a
// symlink swap anywhere on the way is noticed by the change of target, and
// it watches the target's directory when that is not the path's own.
type linkTracker struct {
	abs    string // the configured path, absolute
	dir    string // its directory, symlinks resolved
	target string // what abs resolves to now; "" when it does not resolve
	w      *fsnotify.Watcher
	log    *slog.Logger
}

func newLinkTracker(abs string, w *fsnotify.Watcher, log *slog.Logger) *linkTracker {
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		dir = filepath.Dir(abs)
	}
	t := &linkTracker{abs: abs, dir: dir, w: w, log: log}
	t.follow()
	return t
}

// follow re-resolves the path, watches the target's directory and reports
// whether the target changed.
func (t *linkTracker) follow() bool {
	target, err := filepath.EvalSymlinks(t.abs)
	if err != nil {
		target = "" // mid-swap or removed; the next event retries
	}
	if target == t.target {
		return false
	}
	t.target = target
	if target != "" && filepath.Dir(target) != t.dir {
		// Add is idempotent. The directory of an earlier target stays
		// watched; its events no longer match.
		if err := t.w.Add(filepath.Dir(target)); err != nil {
			t.log.Warn("config watcher: cannot watch the symlink target's directory; in-place edits there will not reload",
				"target", target, "err", err)
		}
	}
	return true
}

// affects reports whether an event on name may have changed the config.
func (t *linkTracker) affects(name string) bool {
	// fsnotify's inotify backend names an event in the root directory
	// "//name": it joins the watched directory and the file name with a slash.
	name = filepath.Clean(name)
	if name == t.abs || (t.target != "" && name == t.target) {
		t.follow()
		return true
	}
	// Any other entry (e.g. a ConfigMap's "..data" link renamed over) counts
	// only when it changes where the path resolves.
	return t.follow()
}

// sumAttr adds the sha256 attribute, unless the file could not be read.
func sumAttr(sum string, args ...any) []any {
	if sum == "" {
		return args
	}
	return append([]any{"sha256", sum}, args...)
}

// noPanic runs f behind a last-resort recover. Parse is written never to
// panic, but the reload goroutine is the one place where a panic would kill
// the whole process on an operator's save, so a missed case, in the parser or
// a reload hook, costs one reload.
func noPanic(what string, f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s panicked (this is a bug): %v", what, r)
		}
	}()
	return f()
}
