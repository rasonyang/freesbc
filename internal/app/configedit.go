package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

// Warning codes of an edit (docs/cli.md). A confirmed risk is a warning under
// its own code.
const (
	WarnRestartPending = "restart_pending"
	WarnBaseInvalid    = "base_invalid"
	WarnReloadRejected = "reload_rejected"
)

// Reload classes of an edit.
const (
	ReloadNone    = "none"
	ReloadHot     = "hot"
	ReloadRestart = "restart"
	ReloadUnknown = "unknown" // the file did not validate before the edit
)

// EditOptions are the inputs every edit of the config file shares.
type EditOptions struct {
	Path        string
	EnvFile     string
	DryRun      bool
	ConfirmRisk []string // risk codes let through as warnings
	// Apply, when set, names the running process that must load the new file.
	// Its Wait bounds the wait for that; its ConfigPath is not used.
	Apply *RuntimeOptions
}

// EditReload says what a running process does with the edited file.
type EditReload struct {
	Class string
	Keys  []string // the restart-only keys; empty unless Class is restart
	Apply *EditApply
}

// EditApply is what an edit with EditOptions.Apply learned from the process.
type EditApply struct {
	// Applied: the process has loaded the file this edit leaves, and no key
	// the command names waits for a restart.
	Applied         bool     `json:"applied"`
	RestartRequired []string `json:"restart_required"` // empty when the process was not asked
}

// EditResult is the outcome of an edit. It is also set, with Path, beside the
// error of an edit that a guardrail blocked, that failed after the rename, or
// that the process it reached did not confirm.
type EditResult struct {
	Changed   bool
	Written   bool
	Path      string // absolute, symlinks kept
	EntryName string // what the command edited, under the name it has in the result
	Entry     any
	Reload    EditReload
	Diff      string // with DryRun, or when a guardrail blocked the edit
	Warnings  []Warning
}

type editPlan struct {
	ops       []yamledit.Op // none is a no-op
	entryName string
	entry     any
	keys      []string // what the command names; a command whose keys are all hot leaves it nil
	warnings  []Warning
}

// editFunc decides an edit on the bytes read under the lock. old is nil when
// they do not validate. lookup is the ${VAR} lookup of the edit.
type editFunc func(src []byte, old *config.Config, lookup envLookup) (editPlan, error)

// lockWait bounds the whole wait for the file's lock.
var lockWait = 5 * time.Second

// testHookBeforeCommit runs when the new file is complete and before the file
// on disk is compared with the one that was read.
var testHookBeforeCommit func()

// editConfig is the one transaction through which the CLI changes the config
// file. The running process takes no part; its watcher sees one rename. With
// Apply the process is asked before the write, and again, once the file is
// unlocked, until it has loaded the new bytes.
func editConfig(opts EditOptions, edit editFunc) (res EditResult, err error) {
	defer func() { res.maskHashes() }()
	var a *applier
	if opts.Apply != nil {
		o := *opts.Apply
		o.ConfigPath = opts.Path
		a = &applier{opts: o, cli: o.client()}
	}
	res, err = editLocked(opts, edit, a)
	if err != nil || a == nil || opts.DryRun {
		return res, err
	}
	err = a.confirm(&res)
	return res, err
}

// editLocked is the part of editConfig that holds the file's lock.
func editLocked(opts EditOptions, edit editFunc, a *applier) (res EditResult, err error) {
	if err := checkRiskCodes(opts.ConfirmRisk); err != nil {
		return EditResult{}, err
	}
	lookup, err := LoadEnvLookup(opts.EnvFile)
	if err != nil {
		return EditResult{}, err
	}
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return EditResult{}, editError(CodeReadFailed, err)
	}
	locked, err := lockConfig(path)
	if err != nil {
		return EditResult{}, err
	}
	defer locked.Close()
	src, err := io.ReadAll(locked)
	if err != nil {
		return EditResult{}, editError(CodeReadFailed, err)
	}

	old, oldErr := config.ParseWithEnv(src, lookup)
	if oldErr != nil {
		oldErr = withLines(ConfigErrors(oldErr, opts.EnvFile), src)
		if a != nil {
			return EditResult{}, withHint(oldErr, "nothing was written: repair the file without --apply first")
		}
	}
	plan, err := edit(src, old, lookup)
	if err != nil {
		return EditResult{}, yamlError(err, oldErr)
	}
	out, err := applyOps(src, plan.ops)
	if err != nil {
		return EditResult{}, yamlError(err, oldErr)
	}
	res = EditResult{
		Path:      path,
		EntryName: plan.entryName,
		Entry:     plan.entry,
		Reload:    EditReload{Class: ReloadNone, Keys: []string{}},
		Warnings:  plan.warnings,
	}
	if a != nil {
		res.Reload.Apply = &EditApply{RestartRequired: []string{}}
		a.data, a.keys, a.old, a.next = out, plan.keys, old, old
	}
	if bytes.Equal(src, out) {
		if a != nil {
			return a.precheck(res, src)
		}
		return res, nil
	}
	res.Changed = true
	hunks := diffLines(splitLines(src), splitLines(out))

	next, err := config.ParseWithEnv(out, lookup)
	if err != nil {
		return EditResult{}, candidateErrors(err, opts.EnvFile, src, out, hunks)
	}
	blocked := res.evaluateRisks(old, next, opts.ConfirmRisk, func(key string) int { return diskLine(src, out, hunks, key) })
	res.classify(old, next)
	if a != nil && res.Reload.Class == ReloadRestart {
		blocked = append(blocked, needsRestart(res.Reload.Keys, src, "takes effect only at a restart; nothing was written",
			"run without --apply to write the change, then restart with a person's agreement: a restart drops every call")...)
	}
	if len(blocked) > 0 || opts.DryRun {
		res.Diff = renderDiff(hunks, src, out)
	}
	if len(blocked) > 0 {
		return res, &Errors{List: blocked}
	}
	if opts.DryRun {
		return res, nil
	}
	if a != nil {
		a.next = next
		if checked, err := a.precheck(res, src); err != nil {
			if checked.Changed {
				checked.Diff = renderDiff(hunks, src, out)
			}
			return checked, err
		}
	}

	if res.Written, err = replaceFile(path, locked, src, out); err != nil {
		if res.Written {
			return res, err
		}
		return EditResult{}, err
	}
	return res, nil
}

// maskHashes masks a password hash that was given to the wrong key. AsErrors
// does the same for errors.
func (res *EditResult) maskHashes() {
	for i := range res.Warnings {
		res.Warnings[i].Message = maskHashes(res.Warnings[i].Message)
	}
	// The entry can be of any type, so its JSON is masked.
	if b, err := json.Marshal(res.Entry); err == nil {
		if masked := maskHashes(string(b)); masked != string(b) {
			res.Entry = json.RawMessage(masked)
		}
	}
}

// applyOps applies ops in order. A refusal names the line of src, not of the
// text an earlier op of the same edit has already shifted.
func applyOps(src []byte, ops []yamledit.Op) ([]byte, error) {
	cur := src
	for _, op := range ops {
		next, err := yamledit.Apply(cur, op)
		if err != nil {
			var refused *yamledit.RefusalError
			if errors.As(err, &refused) {
				refused.Line = oldLine(diffLines(splitLines(src), splitLines(cur)), refused.Line)
			}
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

func checkRiskCodes(codes []string) error {
	var known []string
	for _, r := range config.RiskRules {
		known = append(known, r.Code)
	}
	for _, c := range codes {
		if slices.Contains(known, c) {
			continue
		}
		return &Error{
			Code:    CodeUsage,
			Message: fmt.Sprintf("--confirm-risk: unknown risk code %q", c),
			Hint:    "known codes: " + strings.Join(known, ", "),
		}
	}
	return nil
}

// evaluateRisks adds the warnings of the edit to res, confirmed risks
// included, and returns the risks nobody confirmed. line gives the
// line of a key of next in the file on disk.
func (res *EditResult) evaluateRisks(old, next *config.Config, confirmed []string, line func(key string) int) (blocked []Error) {
	raised, warnings := config.EditRisks(old, next)
	for _, r := range raised {
		msg := next.RedactEnv(r.Message)
		if slices.Contains(confirmed, r.Code) {
			res.Warnings = append(res.Warnings, Warning{Code: r.Code, Message: msg, Key: r.Key})
			continue
		}
		blocked = append(blocked, Error{
			Code: CodeRisk, Message: msg, Key: r.Key, Line: line(r.Key), Confirm: r.Code,
		})
	}
	for _, w := range warnings {
		// A warning about what is gone names a value of the old config.
		res.Warnings = append(res.Warnings, Warning{Code: w.Code, Message: next.RedactEnv(old.RedactEnv(w.Message)), Key: w.Key})
	}
	return blocked
}

func (res *EditResult) classify(old, next *config.Config) {
	if old == nil {
		res.Reload.Class = ReloadUnknown
		res.Warnings = append(res.Warnings, Warning{
			Code:    WarnBaseInvalid,
			Message: "the file did not validate before this edit, so what a running process still has to take from it is unknown",
		})
		return
	}
	if keys := config.RestartOnlyChanges(old, next); len(keys) > 0 {
		res.Reload.Class, res.Reload.Keys = ReloadRestart, keys
		verb := "takes"
		if len(keys) > 1 {
			verb = "take"
		}
		res.Warnings = append(res.Warnings, Warning{
			Code:    WarnRestartPending,
			Message: fmt.Sprintf("%s %s effect at the next restart; a restart drops every call", strings.Join(keys, ", "), verb),
		})
		if err := reloadRefusal(old, next); err != nil {
			reason := strings.ReplaceAll(strings.ReplaceAll(err.Error(), ":\n", ": "), "\n", "; ")
			res.Warnings = append(res.Warnings, Warning{
				Code: WarnReloadRejected,
				Message: "a process that started with the previous file refuses this one as a whole: until it restarts or the edit is undone, nothing in this edit or in a later one takes effect, shield keys included. Reason: " +
					next.RedactEnv(old.RedactEnv(reason)),
			})
		}
		return
	}
	if !config.SameSettings(old, next) {
		res.Reload.Class = ReloadHot
	}
}

// reloadRefusal is why a process that started with old fails the reload of
// next, or nil. It makes the checks of edge.Server.PrepareReload that need
// only the two configs.
func reloadRefusal(old, next *config.Config) error {
	switches := !config.SameSwitches(old, next)
	if !switches && slices.Equal(old.CarrierList(), next.CarrierList()) && slices.Equal(old.CarrierSourceNets(), next.CarrierSourceNets()) {
		return nil
	}
	if err := config.ValidateReload(old, next); err != nil {
		return err
	}
	if switches {
		return config.ValidateSwitchSocket(old, next)
	}
	return nil
}

// candidateErrors reports why the edited text does not validate, with lines
// of the file on disk: the candidate itself is never written.
func candidateErrors(err error, envFile string, src, out []byte, hunks []hunk) error {
	err = ConfigErrors(err, envFile)
	var es *Errors
	if errors.As(err, &es) {
		for i := range es.List {
			if e := &es.List[i]; e.Line > 0 {
				if e.Line = oldLine(hunks, e.Line); e.Line == 0 {
					e.Column = 0
				}
			} else {
				e.Line = diskLine(src, out, hunks, e.Key)
			}
		}
	}
	return err
}

// diskLine is the line in src, the file on disk, of a key of the edited text
// out, or 0 when src does not have it. An edit of a list moves its items, so
// edge.switch[1] can name another item in out than it does in src.
func diskLine(src, out []byte, hunks []hunk, key string) int {
	was, wasErr := yamledit.LocateLabel(src, key)
	is, isErr := yamledit.LocateLabel(out, key)
	if isErr == nil && is.Found {
		if line := oldLine(hunks, is.Line); line > 0 {
			return line
		}
		if n := len(is.Matched); wasErr == nil && was.Found && is.Matched[n-1].IsIndex {
			a, _ := yamledit.Get(src, was.Matched)
			if b, _ := yamledit.Get(out, is.Matched); a != b {
				return 0
			}
		}
	}
	return labelLine(src, key)
}

// yamlError translates an error of package yamledit; any other error passes
// through. base is what is wrong with the file as read: when that is its
// syntax, it says more than the editor does. The editor's own text can quote
// the file and is never shown.
func yamlError(err, base error) error {
	var refused *yamledit.RefusalError
	isRefusal := errors.As(err, &refused)
	if !isRefusal && !errors.Is(err, yamledit.ErrInvalidYAML) {
		return err
	}
	if errors.Is(err, yamledit.ErrInvalidYAML) || errors.Is(err, yamledit.ErrTabIndentation) {
		if base != nil && AsErrors(base)[0].Code == CodeYAMLSyntax {
			return base
		}
	}
	e := &Error{
		Code:    CodeUnsupportedYAML,
		Message: "the file uses YAML that cannot be edited safely",
		Hint:    "edit the file by hand and run freesbc check",
		cause:   err,
	}
	if isRefusal {
		e.Message = strings.TrimPrefix(refused.Err.Error(), "yamledit: ")
		if refused.Detail != "" {
			e.Message += ": " + refused.Detail
		}
		e.Key = refused.Path.String()
		if refused.Line > 0 {
			e.Line, e.Column = refused.Line, refused.Column
		}
	}
	return e
}

func editError(code string, err error) *Error {
	return &Error{Code: code, Message: err.Error(), cause: err}
}

func (e *Error) permissionHint(hint string) *Error {
	if errors.Is(e.cause, fs.ErrPermission) {
		e.Hint = hint
	}
	return e
}

// openConfig opens the regular file path names, following symlinks. The
// returned file's Name is the resolved path. It never blocks: a FIFO at path
// is refused, not waited for.
func openConfig(path string) (*os.File, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, editError(CodeReadFailed, err)
	}
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, editError(CodeReadFailed, err)
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, editError(CodeReadFailed, err)
	}
	return f, nil
}

// lockConfig opens the config file and takes an exclusive lock on it. An edit
// replaces the file, so a lock can turn out to be on a file path no longer
// names; then it starts over on the new one.
func lockConfig(path string) (*os.File, error) {
	deadline := time.Now().Add(lockWait)
	for {
		f, err := openConfig(path)
		if err != nil {
			return nil, err
		}
		for {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if (err != syscall.EWOULDBLOCK && err != syscall.EINTR) || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err == nil && sameFile(path, f) {
			return f, nil
		}
		f.Close()
		switch {
		case err != nil && err != syscall.EWOULDBLOCK && err != syscall.EINTR:
			return nil, editError(CodeWriteFailed, fmt.Errorf("lock %s: %w", path, err))
		case time.Now().After(deadline):
			return nil, &Error{
				Code:    CodeLockTimeout,
				Message: fmt.Sprintf("%s stayed locked by another edit for %s", path, lockWait),
				Hint:    "run the command again",
			}
		}
	}
}

// sameFile reports whether path still names f.
func sameFile(path string, f *os.File) bool {
	now, err := os.Stat(path)
	if err != nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && os.SameFile(now, fi)
}

// checkUnchanged fails unless path still names the locked file and it still
// holds src. An editor does not take the lock, and its save can be a rename
// the locked descriptor would never see.
func checkUnchanged(path string, locked *os.File, src []byte) error {
	changed := &Error{
		Code:    CodeFileChanged,
		Message: fmt.Sprintf("%s changed while it was being edited; nothing was written", path),
		Hint:    "run the command again",
	}
	f, err := openConfig(path)
	if err != nil {
		changed.cause = err
		return changed
	}
	defer f.Close()
	now, err := io.ReadAll(f)
	if err != nil || f.Name() != locked.Name() || !sameFile(f.Name(), locked) || !bytes.Equal(now, src) {
		changed.cause = err
		return changed
	}
	return nil
}

// replaceFile renames a new file holding data over the locked one, with its
// mode, owner and group, so a service user that could read the file still
// can. The check that path still holds src comes last, right before the
// rename: a save by an editor between those two is lost, and nothing can be
// done to see it. written reports whether the rename happened, which an error
// after it does not undo. A signal that would end the process is held until
// then: before the rename it cancels the edit, after it the edit is done.
func replaceFile(path string, locked *os.File, src, data []byte) (written bool, err error) {
	const dirHint = "writing needs write access to the config file's directory (root in the packaged layout)"
	target := locked.Name()
	dir := filepath.Dir(target)
	interrupted := make(chan os.Signal, 1)
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) { // nohup
			signal.Notify(interrupted, sig)
		}
	}
	defer signal.Stop(interrupted)
	removeStaleFiles(dir, filepath.Base(target))
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*.tmp")
	if err != nil {
		return false, editError(CodeWriteFailed, err).permissionHint(dirHint)
	}
	defer func() {
		tmp.Close()
		if !written {
			os.Remove(tmp.Name())
		}
	}()
	if err := copyOwnerAndMode(tmp, locked); err != nil {
		return false, editError(CodeWriteFailed, err).permissionHint(
			"the new file must keep the owner and group of the old one: run as root, or as a user who can give a file both")
	}
	if _, err := tmp.Write(data); err != nil {
		return false, editError(CodeWriteFailed, err)
	}
	if err := tmp.Sync(); err != nil {
		return false, editError(CodeWriteFailed, err)
	}
	if testHookBeforeCommit != nil {
		testHookBeforeCommit()
	}
	if err := checkUnchanged(path, locked, src); err != nil {
		return false, err
	}
	select {
	case sig := <-interrupted:
		return false, &Error{Code: CodeFailed, Message: fmt.Sprintf("interrupted by signal %q; nothing was written", sig)}
	default:
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return false, editError(CodeWriteFailed, err).permissionHint(dirHint)
	}
	if err := syncDir(dir); err != nil {
		return true, editError(CodeWriteFailed, fmt.Errorf("the new file is in place, but a crash of the host could still undo it: %w", err))
	}
	return true, nil
}

// removeStaleFiles removes the temporary files of edits of base that were
// killed. The caller holds the lock, so no other edit is using one.
func removeStaleFiles(dir, base string) {
	stale := regexp.MustCompile(`^\.` + regexp.QuoteMeta(base) + `\.[0-9]+\.tmp$`)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Type().IsRegular() && stale.MatchString(e.Name()) {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func copyOwnerAndMode(tmp, old *os.File) error {
	want, err := old.Stat()
	if err != nil {
		return err
	}
	have, err := tmp.Stat()
	if err != nil {
		return err
	}
	w, h := want.Sys().(*syscall.Stat_t), have.Sys().(*syscall.Stat_t)
	if w.Uid != h.Uid || w.Gid != h.Gid {
		if err := tmp.Chown(int(w.Uid), int(w.Gid)); err != nil {
			return err
		}
	}
	return tmp.Chmod(want.Mode().Perm())
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
