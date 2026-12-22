package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// writeJSON encodes v as the JSON response body.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// StatusPorts is the "ports" object of /api/status.
type StatusPorts struct {
	InUse int `json:"in_use"`
	Total int `json:"total"`
}

// StatusReload is the "reload" object of /api/status. Times are RFC3339 UTC;
// last_ok, last_error and last_error_at are null until they apply,
// restart_required and problems are always arrays, and sha256 and
// failed_sha256 are left out without a value.
type StatusReload struct {
	LastOK          *string  `json:"last_ok"`
	RestartRequired []string `json:"restart_required"`
	LastError       *string  `json:"last_error"`
	LastErrorAt     *string  `json:"last_error_at"`
	// SHA256 is the hex SHA-256 of the file behind the running config;
	// FailedSHA256 that of the file the last failed reload read.
	SHA256       string          `json:"sha256,omitempty"`
	FailedSHA256 string          `json:"failed_sha256,omitempty"`
	Problems     []ReloadProblem `json:"problems"`
	Watching     bool            `json:"watching"`
}

// ReloadProblem is one entry of reload.problems: a config.Problem of the last
// failed reload. Line is set for a decode error.
type ReloadProblem struct {
	Code    string `json:"code"`
	Key     string `json:"key,omitempty"`
	Message string `json:"message"`
	Line    int    `json:"line,omitempty"`
}

// StatusResponse is the /api/status response, shared by the server handler and
// ControlClient.
type StatusResponse struct {
	PID        int    `json:"pid"`
	ConfigPath string `json:"config_path"`
	Version    string `json:"version"`
	// Started is the instant UptimeSeconds counts from, RFC3339 UTC.
	Started       string       `json:"started"`
	Ready         bool         `json:"ready"`
	UptimeSeconds int          `json:"uptime_seconds"`
	ActiveCalls   int          `json:"active_calls"`
	Ports         StatusPorts  `json:"ports"`
	Listeners     []string     `json:"listeners"`
	ListenerInfo  []Listener   `json:"listener_info"`
	Reload        StatusReload `json:"reload"`
}

func reloadResponse(st config.ReloadStatus) StatusReload {
	b := StatusReload{
		RestartRequired: append([]string{}, st.RestartRequired...),
		SHA256:          st.SHA256,
		FailedSHA256:    st.FailedSHA256,
		Problems:        []ReloadProblem{},
		Watching:        st.Watching,
	}
	for _, p := range st.Problems {
		b.Problems = append(b.Problems, ReloadProblem{Code: p.Code, Key: p.Key, Message: p.Message, Line: p.Line})
	}
	if !st.LastOK.IsZero() {
		t := st.LastOK.UTC().Format(time.RFC3339)
		b.LastOK = &t
	}
	if st.LastError != "" {
		at := st.LastErrorAt.UTC().Format(time.RFC3339)
		b.LastError, b.LastErrorAt = &st.LastError, &at
	}
	return b
}

// Listener is one bound SIP socket and the address advertised for it.
// Private marks the separate switch-facing socket; Shared marks the one udp
// socket that serves both sides when private.ip equals public.bind, in which
// case no Private listener exists.
type Listener struct {
	Transport  string `json:"transport"`
	Bind       string `json:"bind"`
	Advertised string `json:"advertised"`
	Private    bool   `json:"private"`
	Shared     bool   `json:"shared"`
}

// handleStatus reports process/service-level status: pid, config_path, version,
// uptime, active call count, media port usage, and the SIP listeners the
// running planes bound (not the hot-reloaded config's, which may name sockets
// nothing is bound to: the listener set is restart-only).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var inUse, total int
	if s.deps.Ports != nil {
		inUse, total = s.deps.Ports()
	}
	var activeCalls int
	if s.deps.ActiveCalls != nil {
		activeCalls = s.deps.ActiveCalls()
	}
	listeners := []string{}
	if s.deps.Listeners != nil {
		listeners = append(listeners, s.deps.Listeners()...)
	}
	details := []Listener{}
	if s.deps.ListenerInfos != nil {
		details = append(details, s.deps.ListenerInfos()...)
	}
	var rs config.ReloadStatus
	if s.deps.Reload != nil {
		rs = s.deps.Reload()
	}
	var ready bool
	if s.deps.Ready != nil {
		ready = s.deps.Ready()
	}
	writeJSON(w, StatusResponse{
		PID:           os.Getpid(),
		ConfigPath:    s.cfgPath,
		Version:       s.deps.Version,
		Started:       s.started.UTC().Format(time.RFC3339),
		Ready:         ready,
		UptimeSeconds: int(time.Since(s.started).Seconds()),
		ActiveCalls:   activeCalls,
		Ports:         StatusPorts{InUse: inUse, Total: total},
		Listeners:     listeners,
		ListenerInfo:  details,
		Reload:        reloadResponse(rs),
	})
}

// handleCalls lists currently active calls. Always writes a JSON array
// (never null) even when there are no active calls.
func (s *Server) handleCalls(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	out := []map[string]any{}
	if s.deps.Calls != nil {
		for _, c := range s.deps.Calls() {
			start := time.Unix(0, c.StartUnixNano)
			out = append(out, map[string]any{
				"id":               c.ID,
				"call_id":          c.CallID,
				"from":             c.FromPeer,
				"to":               c.ToPeer,
				"started":          start.Format(time.RFC3339),
				"duration_seconds": int(now.Sub(start).Seconds()),
			})
		}
	}
	writeJSON(w, out)
}

// handleConfigGet returns the running configuration with secrets redacted.
// See redact.go: redactConfig never returns a live secret value.
func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, redactConfig(s.store.Current()))
}

// handleConfig serves /api/config: GET returns the redacted running config
// (handleConfigGet). The API is read-only; every other method is rejected.
// Editing means changing the file, running `freesbc check` and letting the
// watcher reload it; POST /api/config/validate checks a candidate.
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.handleConfigGet(w, r)
}

// DrainResponse is the /api/drain response, shared by the server handler and
// ControlClient. Since is null when not draining.
type DrainResponse struct {
	Draining    bool    `json:"draining"`
	Since       *string `json:"since"`
	ActiveCalls int     `json:"active_calls"`
}

// drainResponse renders the current drain state.
func (s *Server) drainResponse() DrainResponse {
	on, since := s.deps.DrainState()
	var activeCalls int
	if s.deps.ActiveCalls != nil {
		activeCalls = s.deps.ActiveCalls()
	}
	b := DrainResponse{Draining: on, ActiveCalls: activeCalls}
	if on && !since.IsZero() {
		t := since.UTC().Format(time.RFC3339)
		b.Since = &t
	}
	return b
}

// handleDrain serves /api/drain: GET reports the drain state, POST enters
// drain mode and DELETE leaves it; both mutations are idempotent and answer
// with the same body as GET. On the TCP door, auth, Host and (for POST and
// DELETE) Origin checks run before it; on the control socket, peer-credential
// auth runs before it. The state is runtime only (edge drain.go). Each actual
// change is logged and audited (drain_on, drain_off, audit.go). A request that
// changes nothing records nothing.
func (s *Server) handleDrain(w http.ResponseWriter, r *http.Request) {
	if s.deps.DrainState == nil || s.deps.SetDraining == nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost, http.MethodDelete:
		on := r.Method == http.MethodPost
		if s.deps.SetDraining(on) {
			msg, typ := "admin: edge drain left", AuditDrainOff
			if on {
				msg, typ = "admin: edge drain entered", AuditDrainOn
			}
			src := requestSource(r)
			s.audit.record(typ, src, AuditResultOK)
			remote := r.RemoteAddr
			if info, ok := peerCredFromContext(r.Context()); ok && info.ok {
				remote = src
			}
			var activeCalls int
			if s.deps.ActiveCalls != nil {
				activeCalls = s.deps.ActiveCalls()
			}
			s.log.Info(msg, "remote", remote, "active_calls", activeCalls)
		}
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, s.drainResponse())
}
