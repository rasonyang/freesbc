package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// This file holds the use cases of the commands that ask a running process,
// over its local control socket. None of them parses the config file: it
// names the instance, and its bytes are hashed to compare them with what the
// process loaded.

// Warning code of a runtime command.
const WarnVersionMismatch = "version_mismatch"

const (
	// runtimePoll is how often --wait asks again.
	runtimePoll = 200 * time.Millisecond
	// maxStatusConditions bounds health.conditions of a status.
	maxStatusConditions = 10
)

// RuntimeOptions name the running process a runtime command talks to and how
// long it may take.
type RuntimeOptions struct {
	ConfigPath string
	Socket     string        // empty applies the path rule of docs/cli.md
	Timeout    time.Duration // one request
	Wait       time.Duration // the whole command, polling; 0 asks once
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

// StatusResult is the result of `freesbc status`.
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

// DrainResult is the result of `freesbc drain`.
type DrainResult struct {
	Draining    bool   `json:"draining"`
	Since       string `json:"since,omitempty"`
	ActiveCalls int    `json:"active_calls"`
}

// Status reports the running process. With Wait it first waits for the
// process to answer and be ready. binary is the CLI's own version.
func Status(ctx context.Context, o RuntimeOptions, binary string) (StatusResult, []Warning, error) {
	ctx, cancel := o.bound(ctx)
	defer cancel()
	cli := o.client()

	var inSync bool
	st, ready, err := await(ctx, o.Wait, func() (admin.StatusResponse, error) {
		var st admin.StatusResponse
		err := cli.Get(ctx, "/api/status", &st)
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
			if ctx.Err() != nil {
				return StatusResult{}, nil, &Error{Code: CodeWaitTimeout,
					Message: fmt.Sprintf("the status was not read within %s", o.Wait)}
			}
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

// Reload reports whether the process has loaded the file on disk. It
// triggers nothing: the watcher loads the file when it changes. With Wait it
// polls until the process has loaded or refused those bytes.
func Reload(ctx context.Context, o RuntimeOptions) (ReloadSummary, []Warning, error) {
	ctx, cancel := o.bound(ctx)
	defer cancel()
	cli := o.client()

	type answer struct {
		rl      admin.StatusReload
		data    []byte // the file, read after the status
		sum     string
		readErr error
	}
	a, decided, err := await(ctx, o.Wait, func() (answer, error) {
		var st admin.StatusResponse
		if err := cli.Get(ctx, "/api/status", &st); err != nil {
			return answer{}, err
		}
		a := answer{rl: st.Reload}
		if a.data, a.readErr = config.ReadFile(o.ConfigPath); a.readErr == nil {
			a.sum = config.Sum(a.data)
		}
		return a, nil
	}, func(a answer) bool {
		return a.readErr != nil || a.rl.FailedSHA256 == a.sum || a.rl.SHA256 == a.sum
	})
	switch {
	case err != nil:
		return ReloadSummary{}, nil, runtimeError(err)
	case a.readErr != nil:
		return ReloadSummary{}, nil, ConfigErrors(a.readErr, "")
	case !decided:
		e := &Error{Code: CodeNotInSync, Message: "the process has not loaded the file on disk"}
		switch {
		case !a.rl.Watching:
			e.Hint = "its file watcher is not running: only a restart loads the file"
		case o.Wait <= 0:
			e.Hint = "freesbc reload with the same -c and --wait 5s waits for the watcher"
		}
		return ReloadSummary{}, nil, e
	case a.rl.FailedSHA256 == a.sum:
		// Before the success test: a reload published but not fully
		// applied gives the file as both.
		return ReloadSummary{}, nil, reloadRefused(a.rl, a.data)
	}
	res := reloadSummary(a.rl, true)
	var warnings []Warning
	if len(res.RestartRequired) > 0 {
		warnings = append(warnings, Warning{Code: WarnRestartPending,
			Message: "the file is loaded, but these keys take effect only after a restart: " + strings.Join(res.RestartRequired, ", ")})
	}
	return res, warnings, nil
}

// reloadRefused is the failure of a reload of data: reload_failed first, then
// the process's problems, with the line of each key in data.
func reloadRefused(rl admin.StatusReload, data []byte) error {
	msg := "the process refused the file on disk and keeps the previous configuration"
	if rl.SHA256 == rl.FailedSHA256 {
		msg = "the process loaded the file on disk but did not apply all of it; a restart applies it"
	}
	list := []Error{{Code: CodeReloadFailed, Message: msg}}
	for _, p := range rl.Problems {
		list = append(list, Error{Code: p.Code, Key: p.Key, Message: p.Message, Line: p.Line})
	}
	return withLines(&Errors{List: list}, data)
}

// Drain reports the drain state.
func Drain(ctx context.Context, o RuntimeOptions) (DrainResult, error) {
	var d admin.DrainResponse
	if err := o.client().Get(ctx, "/api/drain", &d); err != nil {
		return DrainResult{}, runtimeError(err)
	}
	return drainResult(d), nil
}

// DrainOff leaves drain mode.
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
// process, until ctx ends. last and err are the last outcome; an ask that the
// end of the wait cut short says nothing and is not it, unless it was the only
// one.
func await[T any](ctx context.Context, wait time.Duration, ask func() (T, error), done func(T) bool) (last T, ok bool, err error) {
	for asked := false; ; asked = true {
		v, e := ask()
		if e != nil && asked && ctx.Err() != nil {
			return last, false, err
		}
		last, err = v, e
		if e == nil && done(v) {
			return v, true, nil
		}
		var unreachable *admin.ControlError
		if wait <= 0 || (e != nil && !errors.As(e, &unreachable)) {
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

// runtimeError turns a failure to get an answer into an *Error.
func runtimeError(err error) error {
	var ce *admin.ControlError
	if !errors.As(err, &ce) {
		return &Error{Code: CodeFailed, Message: err.Error(), cause: err}
	}
	e := &Error{Code: string(ce.Code), Message: ce.Message, cause: err}
	if ce.Code == admin.ControlErrPermissionDenied {
		e.Hint = "run as root or as the user freesbc runs as"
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
