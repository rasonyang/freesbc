package admin

import (
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// AuditType is the kind of admin event an audit entry records.
type AuditType string

const (
	// AuditLoginOK is the first successful verification of a credential
	// from a source, or a successful POST /api/login. Requests that hit the
	// verified-credentials cache or carry a session cookie are not logged.
	AuditLoginOK AuditType = "login_ok"
	// AuditLoginFailed is a request with Basic credentials, or a POST
	// /api/login, that did not verify. A request with no Authorization header
	// is not an event.
	AuditLoginFailed AuditType = "login_failed"
	// AuditLoginLimited is a request answered 429 by the per-source
	// auth-failure limiter.
	AuditLoginLimited AuditType = "login_limited"
	// AuditLogout is a POST /api/logout that dropped a live session. A
	// logout with no cookie or an unknown one is not an event.
	AuditLogout AuditType = "logout"
	// AuditDrainOn is a POST /api/drain, on either door, that moved the edge
	// into drain mode. One that changes nothing is not an event.
	AuditDrainOn AuditType = "drain_on"
	// AuditDrainOff is the same for DELETE /api/drain.
	AuditDrainOff AuditType = "drain_off"
	// AuditReload is a POST /api/reload that the config watcher took,
	// whatever the load gave.
	AuditReload AuditType = "reload"
)

// AuditResult is the outcome recorded with an event.
type AuditResult string

const (
	AuditResultOK             AuditResult = "ok"
	AuditResultBadCredentials AuditResult = "bad_credentials"
	AuditResultRateLimited    AuditResult = "rate_limited"
)

// authFailureReasons are the labels of freesbc_admin_auth_failures_total,
// exported from zero.
var authFailureReasons = []AuditResult{AuditResultBadCredentials, AuditResultRateLimited}

// auditRingSize is how many events the ring keeps; the oldest is dropped first.
const auditRingSize = 256

// AuditEvent is one entry of the admin audit log. It never carries a
// username, password, Authorization header or hash.
type AuditEvent struct {
	Time   time.Time   `json:"time"`
	Type   AuditType   `json:"type"`
	Source string      `json:"source"` // remoteIP of an HTTP request (the proxy's address behind a proxy), or unix:uid=<n> on the control socket
	Result AuditResult `json:"result"`
}

// auditLog is a bounded ring of events plus the failure counters. The zero
// value is usable (nil logger discards the structured line).
type auditLog struct {
	mu    sync.Mutex
	ring  ring[AuditEvent]
	fails map[AuditResult]uint64
	log   *slog.Logger
	now   func() time.Time
}

// count adds one to the failure counter for res. It is separate from record
// because the counter sees every failure while the ring and log see only some
// (login_limited is recorded once per lockout window).
func (a *auditLog) count(res AuditResult) {
	a.mu.Lock()
	if a.fails == nil {
		a.fails = make(map[AuditResult]uint64)
	}
	a.fails[res]++
	a.mu.Unlock()
}

func (a *auditLog) record(t AuditType, source string, res AuditResult) {
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	ev := AuditEvent{Time: now().UTC(), Type: t, Source: source, Result: res}
	a.mu.Lock()
	a.ring.push(ev, auditRingSize)
	a.mu.Unlock()
	if a.log != nil {
		a.log.Info("admin audit", "type", string(t), "source", source, "result", string(res), "at", ev.Time.Format(time.RFC3339))
	}
}

// snapshot returns the events newest first; never nil.
func (a *auditLog) snapshot() []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ring.newestFirst()
}

// ring keeps the last events pushed to it. The zero value is empty and ready
// to use; the owner's mutex guards it.
type ring[T any] struct {
	buf   []T
	start int // index of the oldest event
}

// push appends ev, dropping the oldest event once size are held.
func (r *ring[T]) push(ev T, size int) {
	if len(r.buf) < size {
		r.buf = append(r.buf, ev)
		return
	}
	r.buf[r.start] = ev
	r.start = (r.start + 1) % size
}

// newestFirst copies the events; never nil.
func (r *ring[T]) newestFirst() []T {
	out := make([]T, 0, len(r.buf))
	for i := len(r.buf) - 1; i >= 0; i-- {
		out = append(out, r.buf[(r.start+i)%len(r.buf)])
	}
	return out
}

func (a *auditLog) failures() map[AuditResult]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[AuditResult]uint64, len(a.fails))
	for k, v := range a.fails {
		out[k] = v
	}
	return out
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, s.audit.snapshot())
}
