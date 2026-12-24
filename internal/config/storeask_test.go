package config

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// askReload makes one request and returns its outcome.
func askReload(t *testing.T, s *Store) ReloadStatus {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := s.AskReload(ctx)
	if err != nil {
		t.Errorf("AskReload: %v", err)
		return ReloadStatus{}
	}
	select {
	case st := <-result:
		return st
	case <-ctx.Done():
		t.Error("an accepted request was never answered")
		return ReloadStatus{}
	}
}

// An asked reload loads a file that did not change and says so to the hook; a
// file event does not.
func TestAskReloadLoadsUnchangedFile(t *testing.T) {
	var asked, events atomic.Int32
	r := startReloadRig(t, minimalYAML, nil, func(_ *Config, a bool) (func(), error) {
		if a {
			asked.Add(1)
		} else {
			events.Add(1)
		}
		return nil, nil
	})
	st := askReload(t, r.store)
	if st.LastError != "" || st.LastOK.IsZero() || st.SHA256 != Sum([]byte(minimalYAML)) || !st.Watching {
		t.Errorf("status = %+v", st)
	}
	if asked.Load() != 1 || events.Load() != 0 {
		t.Errorf("hook ran %d times asked and %d times not, want 1 and 0", asked.Load(), events.Load())
	}
	r.write(t, minimalYAML+"shield: { ban: 99m }\n")
	r.wait(t, func(st ReloadStatus) bool { return st.SHA256 != Sum([]byte(minimalYAML)) })
	if asked.Load() != 1 || events.Load() != 1 {
		t.Errorf("after a write: %d asked, %d not, want 1 and 1", asked.Load(), events.Load())
	}
}

// A refusal of the bytes already running has the two sums of a partial apply
// and is not one. Each answer is that of its own request, also within one
// second of another, and a later success clears the failure.
func TestAskReloadRefusesRunningBytes(t *testing.T) {
	var refuse atomic.Bool
	r := startReloadRig(t, minimalYAML, nil, func(*Config, bool) (func(), error) {
		if refuse.Load() {
			return nil, errors.New("a file it names is gone")
		}
		return nil, nil
	})
	running := r.store.Current()
	refuse.Store(true)
	first, second := askReload(t, r.store), askReload(t, r.store)
	for _, st := range []ReloadStatus{first, second} {
		if st.LastError == "" || st.Partial || st.SHA256 != Sum([]byte(minimalYAML)) || st.FailedSHA256 != st.SHA256 {
			t.Errorf("status = %+v", st)
		}
	}
	if r.store.Current() != running {
		t.Error("a refused reload replaced the snapshot")
	}
	refuse.Store(false)
	if st := askReload(t, r.store); st.LastError != "" || st.FailedSHA256 != "" {
		t.Errorf("after the cause is gone: %+v", st)
	}
}

// Requests made at once, and while a file event is being handled, run one at a
// time and each gets an answer.
func TestAskReloadsOneAtATime(t *testing.T) {
	var running, overlaps atomic.Int32
	entered, release := make(chan bool, 8), make(chan struct{})
	r := startReloadRig(t, minimalYAML, nil, func(_ *Config, asked bool) (func(), error) {
		if running.Add(1) > 1 {
			overlaps.Add(1)
		}
		defer running.Add(-1)
		entered <- asked
		<-release
		return nil, nil
	})
	next := minimalYAML + "shield: { ban: 99m }\n"
	r.write(t, next)
	if <-entered {
		t.Fatal("the first load was not the file event's")
	}
	answers := make(chan ReloadStatus, 2)
	for range 2 {
		go func() { answers <- askReload(t, r.store) }()
	}
	select {
	case st := <-answers:
		t.Fatalf("answered while the event was being handled: %+v", st)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for range 2 {
		if st := <-answers; st.LastError != "" || st.SHA256 != Sum([]byte(next)) {
			t.Errorf("status = %+v", st)
		}
	}
	if overlaps.Load() != 0 {
		t.Error("two reloads ran at once")
	}
}

// No request waits for a watcher that is gone: not after it returned, not
// when it never started to watch, and not while it shuts down.
func TestAskReloadWithoutWatcher(t *testing.T) {
	initial, err := Parse([]byte(minimalYAML))
	if err != nil {
		t.Fatal(err)
	}
	gone := func(t *testing.T, s *Store) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := s.AskReload(ctx); !errors.Is(err, ErrNotWatching) {
			t.Errorf("AskReload = %v, want ErrNotWatching", err)
		}
	}
	t.Run("cannot watch", func(t *testing.T) {
		s := NewStore(initial)
		if err := Watch(context.Background(), filepath.Join(t.TempDir(), "absent", "f.yaml"), s, discardLog(), nil); err == nil {
			t.Fatal("Watch of a missing directory returned nil")
		}
		gone(t, s)
	})
	t.Run("shutting down", func(t *testing.T) {
		busy, release := make(chan struct{}, 2), make(chan struct{})
		r := &reloadRig{path: filepath.Join(t.TempDir(), "freesbc.yaml"), logs: &syncBuffer{}}
		r.write(t, minimalYAML)
		s := NewStore(initial)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		// Asked before Watch runs: it waits for the watcher.
		first := make(chan ReloadStatus, 1)
		go func() { first <- askReload(t, s) }()
		go func() {
			defer close(done)
			_ = Watch(ctx, r.path, s, discardLog(), func(*Config, bool) (func(), error) {
				busy <- struct{}{}
				<-release
				return nil, nil
			})
		}()
		<-busy
		second := make(chan error, 1)
		go func() {
			_, err := s.AskReload(context.Background())
			second <- err
		}()
		cancel()
		close(release)
		// The watcher may take the second one before it sees the cancel.
		<-done
		if st := <-first; st.LastError != "" {
			t.Errorf("the accepted request: %+v", st)
		}
		if err := <-second; err != nil && !errors.Is(err, ErrNotWatching) {
			t.Errorf("the waiting request = %v", err)
		}
		gone(t, s)
	})
}

// A refused request is not undone by the event for the same bytes that is
// still pending when it is made: that event checks them as the request did.
// Other bytes load as any edit does, and so do these once the cause is gone.
func TestAskReloadRefusalOutlivesFileEvent(t *testing.T) {
	var gone atomic.Bool
	gone.Store(true)
	checks := make(chan bool, 16) // whether each load had to check
	r := startReloadRig(t, minimalYAML, nil, func(_ *Config, check bool) (func(), error) {
		checks <- check
		if check && gone.Load() {
			return nil, errors.New("a file it names is gone")
		}
		return nil, nil
	})
	running := r.store.Current()
	edited := minimalYAML + "shield: { ban: 99m }\n"

	// Asked inside the debounce.
	r.write(t, edited)
	first := askReload(t, r.store)
	if first.LastError == "" || first.FailedSHA256 != Sum([]byte(edited)) || !<-checks {
		t.Fatalf("status = %+v", first)
	}
	// The event is handled next. It leaves the state as the answer gave it.
	if !<-checks {
		t.Error("the pending event loaded the refused bytes unchecked")
	}
	st := r.wait(t, func(st ReloadStatus) bool { return st.LastError == "" || st.LastErrorAt.After(first.LastErrorAt) })
	if st.LastError == "" || st.SHA256 != first.SHA256 || r.store.Current() != running {
		t.Fatalf("the pending event published the refused bytes: %+v", st)
	}

	// The cause is gone: the same bytes, written again, load.
	gone.Store(false)
	r.write(t, edited)
	r.wait(t, func(st ReloadStatus) bool { return st.LastError == "" && st.SHA256 == Sum([]byte(edited)) })

	// The running bytes refused stay refused over a touch.
	gone.Store(true)
	for len(checks) > 0 {
		<-checks
	}
	second := askReload(t, r.store)
	<-checks
	r.write(t, edited)
	if !<-checks {
		t.Error("a touch loaded the refused bytes unchecked")
	}
	r.wait(t, func(st ReloadStatus) bool { return st.LastError != "" && st.LastErrorAt.After(second.LastErrorAt) })

	// Other bytes are an edit like any other.
	other := minimalYAML + "shield: { ban: 98m }\n"
	r.write(t, other)
	r.wait(t, func(st ReloadStatus) bool { return st.LastError == "" && st.SHA256 == Sum([]byte(other)) })
	if <-checks {
		t.Error("an event for other bytes had to check")
	}
}
