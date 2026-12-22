package config

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Store publishes immutable *Config snapshots. Readers call Current and use
// that snapshot for the lifetime of one call/request (lock-free). The
// hot-reload path calls Replace.
type Store struct {
	p atomic.Pointer[Config]

	rmu    sync.Mutex
	reload ReloadStatus
}

// ReloadStatus is what the file watcher last did and which file the current
// snapshot came from, kept for the life of the
// process (no persistence) so the admin surface can tell an operator whether
// the running process and the file on disk still agree.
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

// reloadOK records a published reload of the bytes hashing to sum.
func (s *Store) reloadOK(at time.Time, sum string, restartRequired []string) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.reload = ReloadStatus{
		LastOK: at, RestartRequired: slices.Clone(restartRequired),
		SHA256: sum, Watching: s.reload.Watching,
	}
}

// reloadFailed records a rejected reload, keeping the rest.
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
}

// setFailure writes the failure members; the caller holds rmu.
func (s *Store) setFailure(at time.Time, sum, text string, problems []Problem) {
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

func NewStore(c *Config) *Store {
	s := &Store{}
	s.p.Store(c)
	return s
}

// NewFileStore is NewStore for a snapshot loaded from a file whose bytes
// hash to sum (LoadSnapshot).
func NewFileStore(c *Config, sum string) *Store {
	s := NewStore(c)
	s.reload.SHA256 = sum
	return s
}

// Current returns the active config snapshot. Never nil.
func (s *Store) Current() *Config { return s.p.Load() }

// Replace atomically swaps in a new validated config. In-flight calls keep
// the snapshot they hold.
func (s *Store) Replace(c *Config) { s.p.Store(c) }
