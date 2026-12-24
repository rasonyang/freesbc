package config

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Store publishes immutable *Config snapshots. Readers call Current and use
// that snapshot for the lifetime of one call/request (lock-free).
type Store struct {
	p atomic.Pointer[Config]

	rmu    sync.Mutex
	reload ReloadStatus

	// asks carries AskReload's requests to Watch, which answers each on the
	// channel it received. stopped is closed when Watch returns.
	asks     chan chan ReloadStatus
	stopped  chan struct{}
	stopOnce sync.Once
}

// ErrNotWatching is AskReload's answer once Watch has returned.
var ErrNotWatching = errors.New("the config watcher is not running")

// AskReload asks Watch to load its file again, whether or not it changed, and
// returns once Watch has taken the request. result then gets the ReloadStatus
// as that load left it: the outcome of this request and of no other. A request
// made before Watch is ready waits for it. It returns ErrNotWatching when
// Watch has returned, and ctx's error when ctx ends first; neither leaves a
// request behind.
func (s *Store) AskReload(ctx context.Context) (result <-chan ReloadStatus, err error) {
	reply := make(chan ReloadStatus, 1)
	select {
	case s.asks <- reply:
		return reply, nil
	case <-s.stopped:
		return nil, ErrNotWatching
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ReloadStatus is what the file watcher last did and which file the current
// snapshot came from. It is not persisted.
type ReloadStatus struct {
	// LastOK is when the last reload was published; zero until one happens.
	LastOK time.Time
	// RestartRequired is the sorted RestartOnlyChanges(boot, current) after
	// the last successful reload: restart-only keys whose file value the
	// running process does not use yet. Never nil.
	RestartRequired []string
	// SHA256 is the Sum of the file bytes behind the current snapshot, set at
	// startup too; empty for a store built without one (NewStore).
	SHA256 string
	// Watching is true while Watch is running with its watch in place.
	Watching bool
	// LastError and LastErrorAt describe the last reload that failed to load
	// or validate, or that a pre-publish hook refused; both are zero after the
	// next successful reload. A failure leaves RestartRequired as it was,
	// since the snapshot did not change. A reload published whose hook's
	// apply then panicked sets LastOK and RestartRequired, then these.
	LastError   string
	LastErrorAt time.Time
	// Partial says that the failure above is of a published reload, so the
	// snapshot holds what the plane may only partly run until a restart.
	// SHA256 equal to FailedSHA256 alone does not say it: a refused AskReload
	// of the running bytes gives the same.
	Partial bool
	// FailedSHA256 is the Sum of the bytes that failed reload read, empty
	// when it could not read the file. Problems is what it found, password
	// hashes masked; LastError is built from them and carries no file
	// excerpt. Both are zero whenever LastError is.
	FailedSHA256 string
	Problems     []Problem
}

// ReloadStatus returns a copy of the watcher's last outcome. Safe for
// concurrent use.
func (s *Store) ReloadStatus() ReloadStatus {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	st := s.reload
	st.RestartRequired = slices.Clone(st.RestartRequired)
	if st.RestartRequired == nil {
		st.RestartRequired = []string{}
	}
	st.Problems = slices.Clone(st.Problems)
	return st
}

// The three recorders below are called only by Watch. Each writes a whole
// outcome under one lock, so a reader never sees one reload's hash with
// another's result.

func (s *Store) reloadOK(at time.Time, sum string, restartRequired []string) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.reload = ReloadStatus{
		LastOK: at, RestartRequired: slices.Clone(restartRequired),
		SHA256: sum, Watching: s.reload.Watching,
	}
}

func (s *Store) reloadFailed(at time.Time, sum, text string, problems []Problem) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.setFailure(at, sum, text, problems)
}

// reloadPartial records a reload that was published and then failed, so sum
// is both the current file and the failed one.
func (s *Store) reloadPartial(at time.Time, sum string, restartRequired []string, text string, problems []Problem) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.reload = ReloadStatus{
		LastOK: at, RestartRequired: slices.Clone(restartRequired),
		SHA256: sum, Watching: s.reload.Watching,
	}
	s.setFailure(at, sum, text, problems)
	s.reload.Partial = true
}

// setFailure writes the failure members; the caller holds rmu.
func (s *Store) setFailure(at time.Time, sum, text string, problems []Problem) {
	s.reload.Partial = false
	s.reload.LastError = text
	s.reload.LastErrorAt = at
	s.reload.FailedSHA256 = sum
	s.reload.Problems = slices.Clone(problems)
}

func (s *Store) setWatching(on bool) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.reload.Watching = on
}

// stop is Watch's last act: no request can be taken from here on.
func (s *Store) stop() { s.stopOnce.Do(func() { close(s.stopped) }) }

func NewStore(c *Config) *Store {
	s := &Store{asks: make(chan chan ReloadStatus), stopped: make(chan struct{})}
	s.p.Store(c)
	return s
}

// NewFileStore is NewStore for a snapshot whose file bytes hash to sum
// (LoadSnapshot).
func NewFileStore(c *Config, sum string) *Store {
	s := NewStore(c)
	s.reload.SHA256 = sum
	return s
}

// Current returns the active config snapshot. Never nil.
func (s *Store) Current() *Config { return s.p.Load() }

// Replace swaps in a new validated config. In-flight calls keep the snapshot
// they hold.
func (s *Store) Replace(c *Config) { s.p.Store(c) }
