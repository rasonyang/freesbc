package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// The use cases of the commands that ask a running process, over its local
// control socket.

const WarnVersionMismatch = "version_mismatch"

const (
	// runtimePoll is how often --wait asks again.
	runtimePoll         = 200 * time.Millisecond
	maxStatusConditions = 10
)

// RuntimeOptions name the running process a runtime command talks to and how
// long it may take.
type RuntimeOptions struct {
	ConfigPath string
	Socket     string        // empty applies the path rule of docs/cli.md
	Timeout    time.Duration // one request
	Wait       time.Duration // polling; 0 asks once
}

// ReloadSummary says whether the process has loaded the file on disk.
type ReloadSummary struct {
	InSync          bool     `json:"in_sync"`
	Watching        bool     `json:"watching"`
	LastOK          string   `json:"last_ok,omitempty"`
	RestartRequired []string `json:"restart_required"`
}

// HealthSummary is the overall health and the worst active conditions.
type HealthSummary struct {
	Status     string   `json:"status"`
	Conditions []string `json:"conditions"`
}

type StatusResult struct {
	Version       string            `json:"version"`
	BinaryVersion string            `json:"binary_version,omitempty"`
	PID           int               `json:"pid"`
	Started       string            `json:"started,omitempty"`
	UptimeSeconds int               `json:"uptime_seconds"`
	ConfigPath    string            `json:"config_path"`
	Ready         bool              `json:"ready"`
	Draining      bool              `json:"draining"`
	ActiveCalls   int               `json:"active_calls"`
	Ports         admin.StatusPorts `json:"ports"`
	Registrations int               `json:"registrations"`
	Health        HealthSummary     `json:"health"`
	Reload        ReloadSummary     `json:"reload"`
}

type DrainResult struct {
	Draining    bool   `json:"draining"`
	Since       string `json:"since,omitempty"`
	ActiveCalls int    `json:"active_calls"`
}

// Status reports the running process. With Wait it first waits for the
// process to answer and be ready; the rest is read under Timeout alone, so a
// process that turns ready as the wait ends is not a failure. binary is the
// CLI's own version.
func Status(ctx context.Context, o RuntimeOptions, binary string) (StatusResult, []Warning, error) {
	waitCtx, cancel := o.bound(ctx)
	defer cancel()
	cli := o.client()

	var inSync bool
	st, ready, err := await(waitCtx, o.Wait, func() (admin.StatusResponse, error) {
		var st admin.StatusResponse
		err := cli.Get(waitCtx, "/api/status", &st)
		return st, err
	}, func(st admin.StatusResponse) bool { return o.Wait <= 0 || st.Ready })
	if err != nil {
		return StatusResult{}, nil, runtimeError(err)
	}
	if !ready {
		return StatusResult{}, nil, &Error{Code: CodeWaitTimeout,
			Message: fmt.Sprintf("the process answers but is not ready after %s", o.Wait)}
	}
	if data, err := config.ReadFile(o.ConfigPath); err == nil {
		inSync = loaded(st.Reload, config.Sum(data))
	}

	var (
		drain  admin.DrainResponse
		health admin.HealthResponse
		regs   admin.RegistrationsResponse
	)
	for _, q := range []struct {
		path string
		out  any
	}{
		{"/api/drain", &drain},
		{"/api/health", &health},
		{"/api/registrations?limit=1", &regs},
	} {
		if err := cli.Get(ctx, q.path, q.out); err != nil {
			return StatusResult{}, nil, runtimeError(err)
		}
	}

	res := StatusResult{
		Version:       st.Version,
		PID:           st.PID,
		Started:       st.Started,
		UptimeSeconds: st.UptimeSeconds,
		ConfigPath:    st.ConfigPath,
		Ready:         st.Ready,
		Draining:      drain.Draining,
		ActiveCalls:   st.ActiveCalls,
		Ports:         st.Ports,
		Registrations: regs.Total,
		Health:        HealthSummary{Status: health.Status, Conditions: []string{}},
		Reload:        reloadSummary(st.Reload, inSync),
	}
	for _, c := range health.Conditions[:min(len(health.Conditions), maxStatusConditions)] {
		res.Health.Conditions = append(res.Health.Conditions, c.ID)
	}
	var warnings []Warning
	if st.Version != binary {
		res.BinaryVersion = binary
		warnings = append(warnings, Warning{Code: WarnVersionMismatch,
			Message: fmt.Sprintf("the process runs version %s, this binary is %s: a restart starts the binary on disk", st.Version, binary)})
	}
	return res, warnings, nil
}

// Reload asks the running process to load its config file again, carrier
// certificates included, and reports that load. Wait bounds the whole
// command: until then a process that cannot be reached is tried again, and a
// request that may have reached one is never sent twice.
func Reload(ctx context.Context, o RuntimeOptions) (ReloadSummary, []Warning, error) {
	ctx, cancel := o.bound(ctx)
	defer cancel()
	cli := o.client()

	rl, _, err := await(ctx, o.Wait, func() (admin.StatusReload, error) { return cli.Reload(ctx) },
		func(admin.StatusReload) bool { return true })
	var (
		status *admin.ControlStatusError
		ce     *admin.ControlError
	)
	switch {
	case errors.As(err, &status) && status.Status == http.StatusNotFound:
		return ReloadSummary{}, nil, &Error{Code: CodeFailed,
			Message: fmt.Sprintf("the running process (version %s) cannot reload on request; nothing was loaded", status.Version),
			Hint:    "a saved edit of the YAML still loads; a restart, with a person's agreement, starts the binary on disk and drops every call"}
	case errors.As(err, &ce) && ce.Sent:
		return ReloadSummary{}, nil, &Error{Code: CodeNotInSync,
			Message: "the process was asked to load the file and did not answer; it may still load it: " + ce.Message,
			Hint:    "freesbc reload with the same -c and a longer --wait loads it again and says how that went; reload.in_sync of freesbc status covers the YAML, not a renewed certificate"}
	case err != nil:
		return ReloadSummary{}, nil, runtimeError(err)
	case !rl.Watching:
		return ReloadSummary{}, nil, &Error{Code: CodeNotInSync,
			Message: "the process loaded nothing: it does not watch its config file",
			Hint:    "its file watcher is not running: only a restart loads the file"}
	}
	data, readErr := config.ReadFile(o.ConfigPath)
	if rl.LastError != nil {
		// Lines are those of the bytes the process read, and no others.
		if readErr != nil || config.Sum(data) != rl.FailedSHA256 {
			data = nil
		}
		return ReloadSummary{}, nil, reloadRefused(rl, data, "the file on disk")
	}
	if readErr != nil {
		return ReloadSummary{}, nil, ConfigErrors(readErr, "")
	}
	if rl.SHA256 != config.Sum(data) {
		return ReloadSummary{}, nil, &Error{Code: CodeNotInSync,
			Message: "the process loaded the file, and it has changed since",
			Hint:    "freesbc reload with the same -c loads the file as it is now"}
	}
	res := reloadSummary(rl, true)
	return res, restartPending(res.RestartRequired), nil
}

func restartPending(keys []string) []Warning {
	if len(keys) == 0 {
		return nil
	}
	return []Warning{{Code: WarnRestartPending,
		Message: "the file is loaded, but these keys take effect only after a restart: " + strings.Join(keys, ", ")}}
}

// reloadRefused puts reload_failed first, then the process's problems. data
// is the file the process read, and file what to call it.
func reloadRefused(rl admin.StatusReload, data []byte, file string) error {
	msg := "the process refused " + file + " and keeps the previous configuration"
	switch {
	case rl.Partial:
		msg = "the process loaded " + file + " but did not apply all of it; a restart applies it"
	case rl.SHA256 == rl.FailedSHA256:
		// The bytes it runs, refused over a file they name.
		msg = "the process could not load " + file + " again and keeps what it runs"
	}
	list := []Error{{Code: CodeReloadFailed, Message: msg}}
	for _, p := range rl.Problems {
		list = append(list, Error{Code: p.Code, Key: p.Key, Message: p.Message, Line: p.Line})
	}
	return withLines(&Errors{List: list}, data)
}

// applier is the --apply side of one edit.
type applier struct {
	opts      RuntimeOptions
	cli       *admin.ControlClient
	data      []byte   // the file the edit leaves; the process is judged on these bytes alone
	keys      []string // what the command names
	old, next *config.Config
	before    admin.StatusReload // before the write
}

// precheck asks the process once, before anything is written, and refuses
// what it cannot take without a restart. src is the file on disk. It returns
// res unless the process was not reached.
func (a *applier) precheck(res EditResult, src []byte) (EditResult, error) {
	var st admin.StatusResponse
	if err := a.cli.Get(context.Background(), "/api/status", &st); err != nil {
		list := AsErrors(runtimeError(err))
		hint := "nothing was written; without --apply the command needs no running process"
		if list[0].Hint != "" {
			hint += "; " + list[0].Hint
		}
		list[0].Hint = hint
		return EditResult{}, &Errors{List: list}
	}
	rl, sum := st.Reload, config.Sum(src)
	a.before = rl
	res.Reload.Apply.RestartRequired = append([]string{}, rl.RestartRequired...)
	// A process that has not loaded src yet reports on an older file; then
	// confirm finds the keys that wait.
	if loaded(rl, sum) {
		if err := a.waiting(rl, src); err != nil {
			return res, err
		}
	}
	if !rl.Watching && (res.Changed || rl.SHA256 != sum && rl.FailedSHA256 != sum) {
		return res, &Error{Code: CodeApplyNeedsRestart,
			Message: "the process does not watch its config file, so only a restart loads it; nothing was written",
			Hint:    "run without --apply to write a change, then restart with a person's agreement: a restart drops every call"}
	}
	return res, nil
}

// waiting is the error for the named keys that rl says wait for a restart, or
// nil.
func (a *applier) waiting(rl admin.StatusReload, src []byte) error {
	var keys []string
	for _, r := range rl.RestartRequired {
		if slices.ContainsFunc(a.keys, func(k string) bool {
			return k == r || strings.HasPrefix(k, r+".") || strings.HasPrefix(r, k+".")
		}) {
			keys = append(keys, r)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return &Errors{List: needsRestart(keys, src, "an earlier change to it waits for a restart; nothing was written",
		"restart with a person's agreement: a restart drops every call")}
}

// needsRestart is one apply_needs_restart for each key, the hint on the first.
func needsRestart(keys []string, src []byte, msg, hint string) []Error {
	var list []Error
	for _, k := range keys {
		list = append(list, Error{Code: CodeApplyNeedsRestart, Key: k, Message: msg, Line: labelLine(src, k), Hint: hint})
		hint = ""
	}
	return list
}

// confirm waits, without the file's lock, until the process has loaded or
// refused a.data, and completes res. After a write every failure is of the
// class not_applied: the file stays as written.
func (a *applier) confirm(res *EditResult) error {
	ctx, cancel := a.opts.bound(context.Background())
	defer cancel()
	sum := config.Sum(a.data)
	rl, decided, err := await(ctx, a.opts.Wait, func() (admin.StatusReload, error) {
		var st admin.StatusResponse
		err := a.cli.Get(ctx, "/api/status", &st)
		return st.Reload, err
	}, func(rl admin.StatusReload) bool {
		if rl.FailedSHA256 != sum {
			return rl.SHA256 == sum
		}
		// The process may have refused the same bytes before this write, for
		// a reason that is gone. Its answer to this write is a later one.
		return !res.Written || a.before.FailedSHA256 != sum || !sameTime(rl.LastErrorAt, a.before.LastErrorAt)
	})
	file, state := "the file on disk", "nothing was written"
	if res.Written {
		file, state = "the file this command wrote", "the file is written"
	}
	if err != nil {
		return a.notInSync(state+", but the process did not confirm that it runs it: "+err.Error(), true)
	}
	res.Reload.Apply.RestartRequired = append([]string{}, rl.RestartRequired...)
	switch {
	case rl.FailedSHA256 == sum:
		list := AsErrors(reloadRefused(rl, a.data, file))
		for i := range list {
			list[i].Message = a.next.RedactEnv(a.old.RedactEnv(list[i].Message))
		}
		list[0].Message += "; " + state
		if !rl.Partial {
			list[0].Hint = "if the cause is fixed outside the YAML, freesbc reload with the same -c loads the file again"
		}
		return &Errors{List: list}
	case !decided:
		return a.notInSync(fmt.Sprintf("%s, but the process has not loaded it after %s", state, a.opts.Wait), rl.Watching)
	}
	if err := a.waiting(rl, a.data); err != nil {
		if !res.Written {
			return err
		}
		var keys []string
		for _, e := range AsErrors(err) {
			keys = append(keys, e.Key)
		}
		return &Error{Code: CodeNotInSync, Key: keys[0],
			Message: "the file is written and loaded, but an earlier change waits for a restart: " + strings.Join(keys, ", "),
			Hint:    "restart with a person's agreement: a restart drops every call"}
	}
	res.Reload.Apply.Applied = true
	res.Warnings = append(res.Warnings, restartPending(rl.RestartRequired)...)
	return nil
}

func (a *applier) notInSync(msg string, watching bool) error {
	e := &Error{Code: CodeNotInSync, Message: msg, Hint: "freesbc reload with the same -c loads the file and says how that went"}
	if now, err := config.ReadFile(a.opts.ConfigPath); err != nil || !bytes.Equal(now, a.data) {
		e.Hint = "another writer changed the file after this command: freesbc reload, with the same -c, loads the current file and answers for it"
	} else if !watching {
		e.Hint = "its file watcher is not running: only a restart loads the file"
	}
	return e
}

func sameTime(a, b *string) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// Drain reports the drain state.
func Drain(ctx context.Context, o RuntimeOptions) (DrainResult, error) {
	var d admin.DrainResponse
	if err := o.client().Get(ctx, "/api/drain", &d); err != nil {
		return DrainResult{}, runtimeError(err)
	}
	return drainResult(d), nil
}

func DrainOff(ctx context.Context, o RuntimeOptions) (DrainResult, error) {
	var d admin.DrainResponse
	if err := o.client().Delete(ctx, "/api/drain", &d); err != nil {
		return DrainResult{}, runtimeError(err)
	}
	return drainResult(d), nil
}

// DrainOn enters drain mode. With Wait it then polls until no call is active;
// when the time runs out, the drain stays on.
func DrainOn(ctx context.Context, o RuntimeOptions) (DrainResult, error) {
	ctx, cancel := o.bound(ctx)
	defer cancel()
	cli := o.client()

	var posted admin.DrainResponse
	if err := cli.Post(ctx, "/api/drain", &posted); err != nil {
		return DrainResult{}, runtimeError(err)
	}
	if o.Wait <= 0 {
		return drainResult(posted), nil
	}
	first := &posted
	d, done, err := await(ctx, o.Wait, func() (admin.DrainResponse, error) {
		if first != nil {
			d := *first
			first = nil
			return d, nil
		}
		var d admin.DrainResponse
		err := cli.Get(ctx, "/api/drain", &d)
		return d, err
	}, func(d admin.DrainResponse) bool { return !d.Draining || d.ActiveCalls == 0 })
	switch {
	case err != nil:
		return DrainResult{}, runtimeError(err)
	case !d.Draining:
		return DrainResult{}, &Error{Code: CodeFailed,
			Message: "the process left drain mode while waiting: someone ran drain off, or it restarted"}
	case !done:
		return DrainResult{}, &Error{Code: CodeWaitTimeout,
			Message: fmt.Sprintf("%d call(s) still active after %s", d.ActiveCalls, o.Wait),
			Hint:    "the drain stays on; freesbc drain off, with the same -c, leaves it"}
	}
	return drainResult(d), nil
}

// await asks until done accepts an answer (ok), or, without wait, once. With
// wait it asks again every runtimePoll, through failures to reach the
// process, until ctx ends; a request that may have reached it is not sent
// again. last and err are the last outcome; an ask that the end of the wait
// cut short says nothing and is not it, unless it was the only one or it may
// have reached the process.
func await[T any](ctx context.Context, wait time.Duration, ask func() (T, error), done func(T) bool) (last T, ok bool, err error) {
	for asked := false; ; asked = true {
		v, e := ask()
		var unreachable *admin.ControlError
		sent := errors.As(e, &unreachable) && unreachable.Sent
		if e != nil && asked && ctx.Err() != nil && !sent {
			return last, false, err
		}
		last, err = v, e
		if e == nil && done(v) {
			return v, true, nil
		}
		if wait <= 0 || sent || (e != nil && unreachable == nil) {
			return last, false, err
		}
		select {
		case <-ctx.Done():
			return last, false, err
		case <-time.After(runtimePoll):
		}
	}
}

func (o RuntimeOptions) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	if o.Wait <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, o.Wait)
}

func (o RuntimeOptions) client() *admin.ControlClient {
	cli := admin.DialControl(o.ConfigPath, o.Socket)
	cli.Timeout = o.Timeout
	return cli
}

const (
	// noSocketHint goes with CodeNotRunning, which says only that no control
	// socket answered: a healthy process can have none. It fits diagTextLimit.
	noSocketHint = "freesbc may still run (systemctl is-active freesbc): a version up to v0.9.7 has no control socket, " +
		"nor has one whose log says \"cannot bind control socket\"; if it stopped, the log says why"
	// noSocketPathHint is for FREESBC_CONTROL_SOCKET=off: no path was tried.
	noSocketPathHint = "pass --socket PATH"
)

func runtimeError(err error) error {
	var ce *admin.ControlError
	if !errors.As(err, &ce) {
		return &Error{Code: CodeFailed, Message: err.Error(), cause: err}
	}
	e := &Error{Code: string(ce.Code), Message: ce.Message, cause: err}
	switch ce.Code {
	case admin.ControlErrPermissionDenied:
		e.Hint = "run as root or as the user freesbc runs as"
	case admin.ControlErrNotRunning:
		e.Hint = noSocketHint
		if ce.Socket == "" {
			e.Hint = noSocketPathHint
		}
	}
	return e
}

// loaded reports whether a process whose reload state is rl has loaded the
// bytes hashing to sum. A missing sum is never equal to one.
func loaded(rl admin.StatusReload, sum string) bool {
	return rl.SHA256 == sum && rl.FailedSHA256 != sum
}

func reloadSummary(rl admin.StatusReload, inSync bool) ReloadSummary {
	s := ReloadSummary{InSync: inSync, Watching: rl.Watching, RestartRequired: append([]string{}, rl.RestartRequired...)}
	if rl.LastOK != nil {
		s.LastOK = *rl.LastOK
	}
	return s
}

func drainResult(d admin.DrainResponse) DrainResult {
	r := DrainResult{Draining: d.Draining, ActiveCalls: d.ActiveCalls}
	if d.Since != nil {
		r.Since = *d.Since
	}
	return r
}
