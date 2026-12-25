package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/edge"
)

// The use case of `freesbc diag`: the local evidence of what is wrong, from
// the config file, the host and, when one answers, the running process. It
// sends nothing on the network and writes nothing.

const (
	// diagResultLimit keeps the printed JSON line within 16 KiB: the rest is
	// the envelope and its warning.
	diagResultLimit = 16*1024 - 1024
	diagTextLimit   = 200

	diagMaxFindings    = 20
	diagMaxProblems    = 5
	diagMaxSockets     = 2
	diagMaxNotes       = 2
	diagMaxKeys        = 10
	diagMaxConditions  = 10
	diagMaxEvents      = 5
	diagMaxSwitchNodes = 10
	diagMaxCarriers    = 10
	diagMaxSeries      = 5

	// diagWithheld stands for text of the process that may hold a ${VAR}
	// value this command cannot find, and so cannot hide.
	diagWithheld = "(left out: cannot tell its ${VAR} values: the process does not run the file as read here, or a ${VAR} has no value)"

	condReloadFailed    = "config_reload_failed"
	condRestartRequired = "config_restart_required"
)

// What DiagResult.RuntimePart says about the runtime member.
const (
	DiagRuntimeComplete   = "complete"
	DiagRuntimeIncomplete = "incomplete"
	DiagRuntimeMissing    = "missing"
)

// diagCounters are the /metrics counters the report shows. A counter runs
// since the process started, so it is evidence and never a finding.
var diagCounters = []string{
	"freesbc_edge_admission_drops_total",
	"freesbc_edge_invite_rejects_total",
	"freesbc_edge_invite_failures_total",
	"freesbc_edge_calls_ended_total",
	"freesbc_shield_drops_total",
	"freesbc_edge_register_breaker_rejects_total",
	"freesbc_edge_register_auth_failures_total",
	"freesbc_rtp_packets_rejected_total",
	"freesbc_sip_parse_failures_total",
	"freesbc_sip_peer_errors_total",
}

// DiagOptions configures Diag. Wait of RuntimeOptions is not used.
type DiagOptions struct {
	RuntimeOptions
	EnvFile string
}

// DiagList is a list of the report, which may be cut: Total counts what there
// is, Returned what Items holds.
type DiagList[T any] struct {
	Total     int  `json:"total"`
	Returned  int  `json:"returned"`
	Truncated bool `json:"truncated"`
	Items     []T  `json:"items"`
}

func diagList[T any](all []T, most int) DiagList[T] {
	n := min(len(all), most)
	return DiagList[T]{Total: len(all), Returned: n, Truncated: n < len(all), Items: append([]T{}, all[:n]...)}
}

func (l *DiagList[T]) count() int { return len(l.Items) }
func (l *DiagList[T]) size() int  { return jsonSize(l.Items) }
func (l *DiagList[T]) drop() {
	l.Items = l.Items[:len(l.Items)-1]
	l.Returned, l.Truncated = len(l.Items), true
}

// DiagFinding is one thing that is wrong now. Code is an error code of the
// CLI or the id of a health condition.
type DiagFinding struct {
	Severity string `json:"severity"` // "critical" or "degraded"
	Code     string `json:"code"`
	Message  string `json:"message"`
	Key      string `json:"key,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

// DiagProblem is one problem of the config file.
type DiagProblem struct {
	Code    string `json:"code"`
	Key     string `json:"key,omitempty"`
	Message string `json:"message"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
}

// DiagConfig is what `check` says about the file.
type DiagConfig struct {
	Path     string                `json:"path"`
	Problems DiagList[DiagProblem] `json:"problems"`
}

// DiagSocket is one control socket path tried. The one that answered has no
// code.
type DiagSocket struct {
	Path    string `json:"path"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// DiagNote is a fact about the host.
type DiagNote struct {
	Key     string `json:"key"`
	Message string `json:"message"`
}

// DiagReload is the reload state of the process.
type DiagReload struct {
	InSync          bool                  `json:"in_sync"`
	Watching        bool                  `json:"watching"`
	LastOK          string                `json:"last_ok,omitempty"`
	RestartRequired DiagList[string]      `json:"restart_required"`
	Problems        DiagList[DiagProblem] `json:"problems"`
}

// DiagCondition is one active health condition; its message is the finding.
type DiagCondition struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Since    string `json:"since"`
	Detail   string `json:"detail,omitempty"`
}

// DiagEvent is one entry of the health history.
type DiagEvent struct {
	Time     string `json:"time"`
	ID       string `json:"id"`
	Event    string `json:"event"`
	Severity string `json:"severity"`
	Message  string `json:"message,omitempty"`
}

// DiagSwitchNode is a switch node that is cooling down.
type DiagSwitchNode struct {
	Address         string `json:"address"`
	CooldownSeconds int    `json:"cooldown_remaining_seconds"`
	LastFailure     string `json:"last_failure,omitempty"`
	Draining        bool   `json:"draining"`
	Retiring        bool   `json:"retiring"`
}

// DiagCarrier is a carrier whose DNS lookup is failing.
type DiagCarrier struct {
	Name      string `json:"name"`
	Host      string `json:"host,omitempty"`
	Transport string `json:"transport"`
	Addresses int    `json:"address_count"`
	ExpiresAt string `json:"expires_at,omitempty"` // the next retry
	LastError string `json:"last_error,omitempty"`
}

// DiagTLS is the expiry of the served certificate. Only Loaded is set when
// there is none.
type DiagTLS struct {
	Loaded       bool   `json:"loaded"`
	NotAfter     string `json:"not_after,omitempty"`
	Expired      *bool  `json:"expired,omitempty"`
	ExpiringSoon *bool  `json:"expiring_soon,omitempty"`
	DiskDiffers  *bool  `json:"disk_differs,omitempty"`
	DiskError    string `json:"disk_error,omitempty"`
}

// DiagSeries is one non-zero label set of a counter.
type DiagSeries struct {
	Labels map[string]string `json:"labels,omitempty"`
	Value  uint64            `json:"value"`
}

// DiagCounter is a counter with its largest label sets.
type DiagCounter struct {
	Name string `json:"name"`
	DiagList[DiagSeries]
}

// DiagRuntime is what the running process says. A member that was not read is
// left out.
type DiagRuntime struct {
	Version       string                    `json:"version"`
	PID           int                       `json:"pid"`
	Started       string                    `json:"started,omitempty"`
	UptimeSeconds int                       `json:"uptime_seconds"`
	ConfigPath    string                    `json:"config_path"`
	Ready         bool                      `json:"ready"`
	ActiveCalls   int                       `json:"active_calls"`
	Ports         admin.StatusPorts         `json:"ports"`
	Draining      *bool                     `json:"draining,omitempty"`
	Registrations *int                      `json:"registrations,omitempty"`
	Health        string                    `json:"health,omitempty"`
	Reload        DiagReload                `json:"reload"`
	Conditions    *DiagList[DiagCondition]  `json:"conditions,omitempty"`
	Events        *DiagList[DiagEvent]      `json:"events,omitempty"`
	SwitchNodes   *DiagList[DiagSwitchNode] `json:"switch_nodes,omitempty"`
	Carriers      *DiagList[DiagCarrier]    `json:"carriers,omitempty"`
	TLS           *DiagTLS                  `json:"tls,omitempty"`
	Counters      *DiagList[DiagCounter]    `json:"counters,omitempty"`
}

// DiagResult is the result of `freesbc diag`. Findings come first.
type DiagResult struct {
	Findings    DiagList[DiagFinding] `json:"findings"`
	Version     string                `json:"version"` // of this binary
	RuntimePart string                `json:"runtime_part"`
	Config      DiagConfig            `json:"config"`
	Sockets     DiagList[DiagSocket]  `json:"sockets"`
	UDPBuffers  DiagList[DiagNote]    `json:"udp_buffers"`
	Runtime     *DiagRuntime          `json:"runtime,omitempty"`
}

// diagnosis collects one report.
type diagnosis struct {
	opts     DiagOptions
	res      DiagResult
	findings []DiagFinding
	warnings []Warning
	// redact hides the ${VAR} values of the file in text of the process; nil
	// when the values that text may hold are not known.
	redact func(string) string
}

// Diag reports what is wrong, or that FreeSBC sees nothing wrong. Whatever it
// cannot read is itself a finding, so there is always a report. binary is the
// CLI's own version.
func Diag(ctx context.Context, o DiagOptions, binary string) (DiagResult, []Warning) {
	d := &diagnosis{opts: o}
	d.res.Version = clean(binary)
	d.res.Config.Path = clean(o.ConfigPath)

	st, sock, answered := d.probe(ctx)
	problems, envFileBroken := d.check()
	var refused, inSync, readable bool
	var sum string // of the file; empty when it cannot be read
	data, err := config.ReadFile(o.ConfigPath)
	if err == nil {
		readable, sum = true, config.Sum(data)
		inSync = answered && loaded(st.Reload, sum)
	}
	// The values text of the process may hold are those of the file only
	// while it runs these bytes and none of them waits for a restart. A
	// reload it refused leaves that so; one it applied in part does not.
	runs := answered && sum != "" && st.Reload.SHA256 == sum && !partlyApplied(st, binary)
	if runs && len(st.Reload.RestartRequired) == 0 {
		lookup, lerr := LoadEnvLookup(o.EnvFile)
		if lerr != nil {
			// What the shell has need not be what the process has.
			lookup = func(string) (string, bool) { return "", false }
		}
		if redact, ok := config.EnvRedactor(data, lookup); ok {
			d.redact = redact
		}
	}

	// env_undefined alone means the file was not validated.
	invalid := len(problems) > 0 && !allEnvUndefined(problems)

	d.res.RuntimePart = DiagRuntimeMissing
	if answered {
		refused = d.runtime(ctx, st, sock, sum, inSync, invalid, binary)
	}

	switch {
	case invalid && !refused:
		// A refused file is the config_reload_failed finding already.
		d.fileFinding(problems, answered)
	case len(problems) > 0 && !invalid && !envFileBroken:
		d.add(DiagFinding{Severity: string(admin.HealthDegraded), Code: CodeEnvUndefined,
			Message: fmt.Sprintf("this command has no value for %d ${VAR} reference(s), so it did not validate the file; config.problems names them", len(problems)),
			Hint:    problems[0].Hint})
	}
	if answered && readable && !inSync && !invalid && !refused {
		f := DiagFinding{Severity: string(admin.HealthDegraded), Code: CodeNotInSync,
			Message: "the process has not loaded the file on disk",
			Hint:    "freesbc reload with the same -c loads the file and says how that went"}
		if !st.Reload.Watching {
			f.Hint = "its file watcher is not running: only a restart loads the file"
		}
		d.add(f)
	}

	_, notes := udpBufferFindings(runtime.GOOS, os.ReadFile)
	var udp []DiagNote
	for _, n := range notes {
		udp = append(udp, DiagNote{Key: n.Key, Message: clean(n.Message)})
	}
	d.res.UDPBuffers = diagList(udp, diagMaxNotes)

	slices.SortStableFunc(d.findings, func(a, b DiagFinding) int {
		return cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity))
	})
	d.res.Findings = diagList(d.findings, diagMaxFindings)
	d.res.fit(diagResultLimit)
	return d.res, d.warnings
}

func (d *diagnosis) add(f DiagFinding) {
	f.Code, f.Message, f.Key, f.Hint = clean(f.Code), clean(f.Message), clean(f.Key), clean(f.Hint)
	d.findings = append(d.findings, f)
}

// socketCandidates are the paths probe tries; a test sets it.
var socketCandidates = admin.ControlSocketCandidates

// probe asks each socket path once for the status, so a process that accepts
// and never answers costs one timeout for each path. It returns the first
// that answers for this config file. A path that does not answer is a finding
// even when another one does, or belongs to another instance: the process
// behind it may be the one asked about.
func (d *diagnosis) probe(ctx context.Context) (st admin.StatusResponse, sock string, ok bool) {
	var (
		tried      []DiagSocket
		best, hung *admin.ControlError
	)
	for _, path := range socketCandidates(d.opts.Socket, d.opts.ConfigPath) {
		o := d.opts.RuntimeOptions
		o.Socket = path
		err := o.client().Get(ctx, "/api/status", &st)
		if err == nil {
			tried = append(tried, DiagSocket{Path: clean(path)})
			sock, ok = path, true
			break
		}
		ae := AsErrors(runtimeError(err))[0]
		tried = append(tried, DiagSocket{Path: clean(path), Code: ae.Code, Message: clean(ae.Message)})
		var ce *admin.ControlError
		if !errors.As(err, &ce) {
			continue
		}
		if ce.Code == admin.ControlErrNoResponse {
			hung = ce
		}
		if best == nil || admin.ControlErrorRank(ce.Code) > admin.ControlErrorRank(best.Code) {
			best = ce
		}
	}
	d.res.Sockets = diagList(tried, diagMaxSockets)
	switch {
	case hung != nil:
		best = hung
	case ok:
		return st, sock, true
	}

	f := DiagFinding{Severity: string(admin.HealthCritical), Code: CodeNotRunning,
		Message: "freesbc is not running: no control socket answers; sockets lists each path tried",
		Hint:    "the service log says why it stopped, or why it has no control socket"}
	switch {
	case len(tried) == 0:
		f.Message = "no control socket path to try: FREESBC_CONTROL_SOCKET is off"
		f.Hint = "pass --socket PATH"
	case best == nil || best.Code == admin.ControlErrNotRunning:
	case best.Code == admin.ControlErrNoResponse:
		f.Code, f.Message = CodeNoResponse, "a process accepts the control socket and does not answer: "+best.Message
		f.Hint = "read the service log; --timeout gives a busy process longer"
	case best.Code == admin.ControlErrPermissionDenied:
		f.Severity, f.Code, f.Message = string(admin.HealthDegraded), CodePermissionDenied, best.Message
		f.Hint = "run as root or as the user freesbc runs as"
	case best.Code == admin.ControlErrInstanceMismatch:
		f.Severity, f.Code, f.Message = string(admin.HealthDegraded), CodeInstanceMismatch, best.Message
		f.Hint = "give -c the file the process runs"
	}
	d.add(f)
	return st, sock, ok
}

// check is `check` on the file: its problems, and whether --env-file itself
// could not be read.
func (d *diagnosis) check() (problems []Error, envFileBroken bool) {
	envFile := d.opts.EnvFile
	if _, err := LoadEnvLookup(envFile); err != nil {
		e := AsErrors(err)[0]
		d.add(DiagFinding{Severity: string(admin.HealthDegraded), Code: e.Code,
			Message: "--env-file was not read: " + e.Message})
		envFile, envFileBroken = "", true
	}
	_, err := CheckConfig(CheckOptions{Path: d.opts.ConfigPath, EnvFile: envFile})
	problems = AsErrors(err)
	var list []DiagProblem
	for _, p := range problems {
		list = append(list, DiagProblem{Code: p.Code, Key: clean(p.Key), Message: clean(p.Message), Line: p.Line, Column: p.Column})
	}
	d.res.Config.Problems = diagList(list, diagMaxProblems)
	return problems, envFileBroken
}

// fileFinding is the one finding for a file that does not validate or cannot
// be read: critical when no process runs it, degraded while one still runs
// the previous config.
func (d *diagnosis) fileFinding(problems []Error, running bool) {
	first := problems[0]
	f := DiagFinding{Severity: string(admin.HealthCritical), Code: first.Code, Key: first.Key, Message: first.Message}
	if running {
		f.Severity = string(admin.HealthDegraded)
	}
	if first.Code != CodeReadFailed {
		f.Message = fmt.Sprintf("the config file does not validate (%d in config.problems): %s", len(problems), first.Message)
	}
	d.add(f)
}

// runtime adds what the process on sock says. After the first request that
// gets no answer it asks nothing more. It reports whether the process says it
// refused the file as it is now, the bytes hashing to sum. invalid says that
// config.problems names what is wrong with the file.
func (d *diagnosis) runtime(ctx context.Context, st admin.StatusResponse, sock, sum string, inSync, invalid bool, binary string) (refused bool) {
	o := d.opts.RuntimeOptions
	o.Socket = sock
	cli := o.client()

	d.res.RuntimePart = DiagRuntimeComplete
	rl := reloadSummary(st.Reload, inSync)
	rt := &DiagRuntime{
		Version:       clean(st.Version),
		PID:           st.PID,
		Started:       clean(st.Started),
		UptimeSeconds: st.UptimeSeconds,
		ConfigPath:    clean(st.ConfigPath),
		Ready:         st.Ready,
		ActiveCalls:   st.ActiveCalls,
		Ports:         st.Ports,
		Reload:        DiagReload{InSync: rl.InSync, Watching: rl.Watching, LastOK: clean(rl.LastOK)},
	}
	d.res.Runtime = rt
	for i := range rl.RestartRequired {
		rl.RestartRequired[i] = clean(rl.RestartRequired[i])
	}
	rt.Reload.RestartRequired = diagList(rl.RestartRequired, diagMaxKeys)
	var problems []DiagProblem
	for _, p := range st.Reload.Problems {
		problems = append(problems, DiagProblem{Code: clean(p.Code), Key: clean(p.Key), Message: d.free(p.Message), Line: p.Line})
	}
	rt.Reload.Problems = diagList(problems, diagMaxProblems)

	if st.Version != binary {
		d.warnings = append(d.warnings, Warning{Code: WarnVersionMismatch,
			Message: clean(fmt.Sprintf("the process runs version %s, this binary is %s: a restart starts the binary on disk", st.Version, binary))})
	}
	if !st.Ready {
		d.add(DiagFinding{Severity: string(admin.HealthCritical), Code: CodeFailed,
			Message: "the process is not ready: not every SIP socket is bound and served"})
	}

	gone := false
	// read runs one request and says whether its answer is there.
	read := func(path string, ask func() error) bool {
		if gone {
			return false
		}
		err := ask()
		if err == nil {
			return true
		}
		d.res.RuntimePart = DiagRuntimeIncomplete
		var ce *admin.ControlError
		if !errors.As(err, &ce) {
			d.add(DiagFinding{Severity: string(admin.HealthDegraded), Code: CodeFailed,
				Message: "the runtime part is incomplete: GET " + path + " failed: " + d.free(err.Error())})
			return false
		}
		gone = true
		severity := admin.HealthDegraded
		if ce.Code == admin.ControlErrNotRunning || ce.Code == admin.ControlErrNoResponse {
			severity = admin.HealthCritical
		}
		d.add(DiagFinding{Severity: string(severity), Code: string(ce.Code),
			Message: "the process stopped answering, so the runtime part is incomplete: " + ce.Message})
		return false
	}
	get := func(path string, out any) bool {
		return read(path, func() error { return cli.Get(ctx, path, out) })
	}

	var drain admin.DrainResponse
	if get("/api/drain", &drain) {
		rt.Draining = &drain.Draining
	}

	var health admin.HealthResponse
	if get("/api/health", &health) {
		rt.Health = clean(health.Status)
		var conds []DiagCondition
		for _, c := range health.Conditions {
			msg := d.free(c.Message)
			var hint string
			switch c.ID {
			case condReloadFailed:
				// Its message is free text that can quote the file.
				refused = sum != "" && st.Reload.FailedSHA256 == sum
				msg = reloadFailedMessage(st.Reload, partlyApplied(st, binary), refused, invalid)
				if st.Reload.FailedSHA256 == "" {
					hint = "the service user has to read the config file: check its owner and mode"
				}
			case condRestartRequired:
				// A restart is pending, so the message would be withheld.
				msg = "the config file changes settings that need a restart; runtime.reload.restart_required names them"
			}
			severity := admin.HealthDegraded
			if c.Severity == admin.HealthCritical {
				severity = admin.HealthCritical
			}
			d.add(DiagFinding{Severity: string(severity), Code: c.ID, Message: msg, Hint: hint})
			conds = append(conds, DiagCondition{ID: clean(c.ID), Severity: string(severity),
				Since: c.Since.UTC().Format(time.RFC3339), Detail: d.free(c.Detail)})
		}
		list := diagList(conds, diagMaxConditions)
		rt.Conditions = &list
	}

	var regs admin.RegistrationsResponse
	if get("/api/registrations?limit=1", &regs) {
		rt.Registrations = &regs.Total
	}

	var history admin.HealthHistoryResponse
	if get("/api/health/history", &history) {
		var events []DiagEvent
		for _, e := range history.Events {
			ev := DiagEvent{Time: e.Time.UTC().Format(time.RFC3339), ID: clean(e.ID),
				Event: clean(string(e.Event)), Severity: clean(string(e.Severity))}
			if e.ID != condReloadFailed {
				ev.Message = d.free(e.Message)
			}
			events = append(events, ev)
		}
		list := diagList(events, diagMaxEvents)
		rt.Events = &list
	}

	var nodes []admin.SwitchNodeItem
	if get("/api/switch-nodes", &nodes) {
		var cooling []DiagSwitchNode
		for _, n := range nodes {
			if n.State != edge.NodeCoolingDown {
				continue
			}
			cooling = append(cooling, DiagSwitchNode{Address: clean(n.Address), CooldownSeconds: n.CooldownRemaining,
				LastFailure: clean(deref(n.LastFailure)), Draining: n.Draining, Retiring: n.Retiring})
		}
		list := diagList(cooling, diagMaxSwitchNodes)
		rt.SwitchNodes = &list
	}

	var carriers []admin.CarrierItem
	if get("/api/carriers", &carriers) {
		var failing []DiagCarrier
		for _, c := range carriers {
			if !c.Failing {
				continue
			}
			host := d.free(c.Host)
			if host == diagWithheld {
				host = ""
			}
			failing = append(failing, DiagCarrier{Name: clean(c.Name), Host: host, Transport: clean(c.Transport),
				Addresses: len(c.Addresses), ExpiresAt: clean(deref(c.ExpiresAt)), LastError: d.free(c.LastError)})
		}
		list := diagList(failing, diagMaxCarriers)
		rt.Carriers = &list
	}

	var tls admin.TLSResponse
	if get("/api/tls", &tls) {
		rt.TLS = &DiagTLS{Loaded: tls.Loaded}
		if tls.Loaded {
			rt.TLS = &DiagTLS{Loaded: true, NotAfter: clean(tls.NotAfter), Expired: &tls.Expired, ExpiringSoon: &tls.ExpiringSoon, DiskDiffers: &tls.DiskDiffers,
				DiskError: d.free(tls.DiskError)}
		}
	}

	read("/metrics", func() error {
		body, err := cli.GetText(ctx, "/metrics")
		if err != nil {
			return err
		}
		counters, err := nonZeroCounters(body)
		if err != nil {
			return err
		}
		list := diagList(counters, len(diagCounters))
		rt.Counters = &list
		return nil
	})
	return refused
}

// partlyApplied reports whether the process published a config and did not
// apply all of it. A process of another version may not send partial: from
// it, a failure on the bytes it runs means the same.
func partlyApplied(st admin.StatusResponse, binary string) bool {
	rl := st.Reload
	return rl.Partial || st.Version != binary && rl.SHA256 != "" && rl.SHA256 == rl.FailedSHA256
}

// reloadFailedMessage is the finding for a failed reload. aboutFile says the
// failure is about the bytes now on disk, and checked that config.problems
// names what is wrong with them.
func reloadFailedMessage(rl admin.StatusReload, partial, aboutFile, checked bool) string {
	switch {
	case partial && aboutFile:
		return "the process loaded the config file but did not apply all of it; a restart applies it"
	case partial:
		return "the process did not apply all of an earlier version of the config file; a restart applies what it loaded"
	case rl.FailedSHA256 == "":
		// No hash says which state of the file that was.
		return "the process could not read the config file when it last tried to load it; the previous configuration still runs"
	case !aboutFile:
		return "the last reload failed on an earlier state of the config file, not on what is on disk now; the previous configuration still runs"
	case rl.SHA256 == rl.FailedSHA256:
		// The bytes it runs, refused over a file they name.
		return "the process could not load the config file again and keeps what it runs; runtime.reload.problems says why"
	case checked:
		return "the process refused the config file and keeps the previous configuration; config.problems says why"
	default:
		return "the process refused the config file and keeps the previous configuration; runtime.reload.problems has the code and key"
	}
}

// nonZeroCounters reads diagCounters from a /metrics body, with the label
// sets of each that are not zero, the largest first.
func nonZeroCounters(body []byte) ([]DiagCounter, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("read /metrics: %w", err)
	}
	var out []DiagCounter
	for _, name := range diagCounters {
		var series []DiagSeries
		for _, m := range families[name].GetMetric() {
			v := m.GetCounter().GetValue()
			if v == 0 {
				continue
			}
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[clean(l.GetName())] = clean(l.GetValue())
			}
			series = append(series, DiagSeries{Labels: labels, Value: uint64(v)})
		}
		if len(series) == 0 {
			continue
		}
		slices.SortFunc(series, func(a, b DiagSeries) int {
			// fmt prints a map in key order.
			return cmp.Or(cmp.Compare(b.Value, a.Value), strings.Compare(fmt.Sprint(a.Labels), fmt.Sprint(b.Labels)))
		})
		out = append(out, DiagCounter{Name: name, DiagList: diagList(series, diagMaxSeries)})
	}
	return out, nil
}

// free is text of the process as the report may show it.
func (d *diagnosis) free(s string) string {
	switch {
	case s == "":
		return ""
	case d.redact == nil:
		return diagWithheld
	}
	return clean(d.redact(s))
}

// clean masks password hashes in s and cuts it at diagTextLimit bytes, on a
// character boundary.
func clean(s string) string {
	s = maskHashes(strings.ToValidUTF8(s, "?"))
	if len(s) <= diagTextLimit {
		return s
	}
	const more = "..."
	n := diagTextLimit - len(more)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + more
}

// cuttable is a list fit can shorten.
type cuttable interface {
	count() int
	size() int
	drop()
}

// fit drops entries until the report encodes within limit bytes: from the
// largest list of evidence first, the findings after them.
func (r *DiagResult) fit(limit int) {
	lists := []cuttable{&r.Config.Problems, &r.Sockets, &r.UDPBuffers}
	var counters cuttable
	if rt := r.Runtime; rt != nil {
		lists = append(lists, &rt.Reload.RestartRequired, &rt.Reload.Problems)
		if rt.Conditions != nil {
			lists = append(lists, rt.Conditions)
		}
		if rt.Events != nil {
			lists = append(lists, rt.Events)
		}
		if rt.SwitchNodes != nil {
			lists = append(lists, rt.SwitchNodes)
		}
		if rt.Carriers != nil {
			lists = append(lists, rt.Carriers)
		}
		if rt.Counters != nil {
			for i := range rt.Counters.Items {
				lists = append(lists, &rt.Counters.Items[i].DiagList)
			}
			counters = rt.Counters
		}
	}
	// largest is the biggest list with more than keep entries, or nil.
	largest := func(keep int) cuttable {
		var best cuttable
		for _, l := range lists {
			if l.count() > keep && (best == nil || l.size() > best.size()) {
				best = l
			}
		}
		return best
	}
	for jsonSize(r) > limit {
		l := largest(1)
		if l == nil && r.Findings.count() > 1 {
			l = &r.Findings
		}
		if l == nil {
			l = largest(0)
		}
		if l == nil && counters != nil && counters.count() > 0 {
			l = counters
		}
		if l == nil {
			return
		}
		l.drop()
	}
}

// jsonSize is the length of v as the CLI prints it.
func jsonSize(v any) int {
	line, _ := JSONLine(v)
	return len(line)
}

// JSONLine is v as the CLI prints it: one line of JSON in which every
// character that is not printable (strconv.IsPrint) is escaped, because a
// remote party chose some of the text and a terminal could act on it.
func JSONLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	in := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	out := make([]byte, 0, len(in)+1)
	for len(in) > 0 {
		r, n := utf8.DecodeRune(in)
		switch {
		case r == utf8.RuneError && n == 1:
			out = append(out, `\ufffd`...) // what a parser reads for the byte
		case strconv.IsPrint(r):
			out = append(out, in[:n]...)
		// Only a string holds such a character, so the escape is valid here.
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		in = in[n:]
	}
	return append(out, '\n'), nil
}

func severityOrder(severity string) int {
	if severity == string(admin.HealthCritical) {
		return 0
	}
	return 1
}

func allEnvUndefined(problems []Error) bool {
	return !slices.ContainsFunc(problems, func(p Error) bool { return p.Code != CodeEnvUndefined })
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
