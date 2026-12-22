package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// The use cases of the commands that ask a running process, over its local
// control socket. None of them parses the config file: it names the instance,
// and its bytes are hashed to compare them with what the process loaded.

// Warning code of a runtime command.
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
		return ReloadSummary{}, nil, reloadRefused(a.rl, a.data, "the file on disk")
	}
	res := reloadSummary(a.rl, true)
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
	if rl.SHA256 == rl.FailedSHA256 {
		msg = "the process loaded " + file + " but did not apply all of it; a restart applies it"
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
		return EditResult{}, withHint(&Errors{List: AsErrors(runtimeError(err))},
			"nothing was written; without --apply the command needs no running process")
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
	if err := a.switchSocketWaiting(&rl, sum, src); err != nil {
		var ce *admin.ControlError
		if errors.As(err, &ce) {
			return EditResult{}, withHint(&Errors{List: AsErrors(runtimeError(err))},
				"nothing was written; without --apply the command needs no running process")
		}
		res.Reload.Apply.RestartRequired = append([]string{}, rl.RestartRequired...)
		return res, err
	}
	a.before = rl
	res.Reload.Apply.RestartRequired = append([]string{}, rl.RestartRequired...)
	return res, nil
}

// switchSocketWaiting is the error when a staged move of the private SIP
// socket would make the process refuse a.next for changing the switch nodes
// (config.ValidateSwitchSocket), or nil. When the process has not loaded src
// it asks /api/config for what the process actually runs, so undoing a switch
// change the process refused still goes through.
func (a *applier) switchSocketWaiting(rl *admin.StatusReload, sum string, src []byte) error {
	if len(rl.PrivateSocketRestart) == 0 {
		return nil
	}
	if loaded(*rl, sum) {
		if config.SameSwitches(a.old, a.next) {
			return nil
		}
	} else {
		var cur liveConfigView
		if err := a.cli.Get(context.Background(), "/api/config", &cur); err != nil {
			var ce *admin.ControlError
			if errors.As(err, &ce) {
				return err
			}
			return nil
		}
		var after admin.StatusResponse
		if err := a.cli.Get(context.Background(), "/api/status", &after); err != nil {
			return err
		}
		if after.Reload.SHA256 != rl.SHA256 {
			*rl = after.Reload
			if len(rl.PrivateSocketRestart) == 0 || !loaded(*rl, sum) || config.SameSwitches(a.old, a.next) {
				return nil
			}
		} else {
			priv, ok := cur.privateAddr()
			if !ok || priv != a.next.PrivateAddr() {
				return nil
			}
			same, ok := cur.sameSwitches(a.next)
			if !ok || same {
				return nil
			}
		}
	}
	return &Errors{List: needsRestart(rl.PrivateSocketRestart, src,
		"an earlier change to it moves the private SIP socket only at a restart, so the switch nodes cannot change until then; nothing was written",
		"restart with a person's agreement (a restart drops every call), or take back the staged change without --apply")}
}

// liveConfigView is the slice of GET /api/config that switchSocketWaiting
// compares with a candidate when the process has not loaded the file on disk.
type liveConfigView struct {
	Public struct {
		IP   string `json:"ip"`
		Bind string `json:"bind"`
	} `json:"public"`
	Private struct {
		IP string `json:"ip"`
	} `json:"private"`
	Edge struct {
		Switch            []string `json:"switch"`
		SwitchCarrierPort int      `json:"switch_carrier_port"`
		Listen            struct {
			UDP int `json:"udp"`
		} `json:"listen"`
	} `json:"edge"`
}

func (v liveConfigView) privateAddr() (netip.AddrPort, bool) {
	priv, err := netip.ParseAddr(v.Private.IP)
	if err != nil {
		return netip.AddrPort{}, false
	}
	priv = priv.Unmap()
	port := config.PrivateSIPPort
	bindStr := v.Public.Bind
	if bindStr == "" {
		bindStr = v.Public.IP
	}
	if bind, err := netip.ParseAddr(bindStr); err == nil && !bind.IsUnspecified() && bind.Unmap() == priv && v.Edge.Listen.UDP != 0 {
		port = v.Edge.Listen.UDP
	}
	return netip.AddrPortFrom(priv, uint16(port)), true
}

func (v liveConfigView) sameSwitches(next *config.Config) (same, ok bool) {
	if len(v.Edge.Switch) == 0 {
		return false, false
	}
	live := map[netip.AddrPort]int{}
	for _, s := range v.Edge.Switch {
		ap, valid := config.ParseSwitchNode(s)
		if !valid {
			return false, false
		}
		if live[ap] = v.Edge.SwitchCarrierPort; live[ap] == 0 {
			live[ap] = int(ap.Port())
		}
	}
	want := map[netip.AddrPort]int{}
	for _, ap := range next.Switches() {
		if want[ap] = next.Edge.SwitchCarrierPort; want[ap] == 0 {
			want[ap] = int(ap.Port())
		}
	}
	return maps.Equal(live, want), true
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
	e := &Error{Code: CodeNotInSync, Message: msg, Hint: "freesbc reload with the same -c and --wait 5s asks again"}
	if now, err := config.ReadFile(a.opts.ConfigPath); err != nil || !bytes.Equal(now, a.data) {
		e.Hint = "another writer changed the file after this command: freesbc reload, with the same -c, answers for the current file"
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
