package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/app"
)

// applyNote holds for every command that takes mutationFlags.
const applyNote = "        every command that edits the file also takes --apply [--apply-timeout DURATION] [--socket PATH] [--timeout DURATION]:\n" +
	"        exit 0 only when the running process has loaded the change and none of it waits for a restart\n"

type reloadJSON struct {
	Class string   `json:"class"`
	Keys  []string `json:"keys"`
	*app.EditApply
}

// configFileFlags are the flags of a command that reads the config file and
// does not change it.
func configFileFlags(fs *flag.FlagSet) (path, envFile *string) {
	return fs.String("c", "freesbc.yaml", "path to config file"),
		fs.String("env-file", "", "load KEY=VALUE variables for ${VAR} expansion from FILE")
}

type mutationOptions struct {
	app.EditOptions
	fs      *flag.FlagSet
	apply   bool
	process app.RuntimeOptions
}

func mutationFlags(fs *flag.FlagSet) *mutationOptions {
	opts := &mutationOptions{fs: fs}
	fs.StringVar(&opts.Path, "c", "freesbc.yaml", "path to config file")
	fs.StringVar(&opts.EnvFile, "env-file", "", "load KEY=VALUE variables for ${VAR} expansion from FILE")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "print the change as a diff and write nothing")
	fs.Func("confirm-risk", "let the risks named by `CODE[,CODE]` through", func(s string) error {
		for _, code := range strings.Split(s, ",") {
			if code = strings.TrimSpace(code); code != "" {
				opts.ConfirmRisk = append(opts.ConfirmRisk, code)
			}
		}
		return nil
	})
	fs.BoolVar(&opts.apply, "apply", false, "succeed only when the running process has loaded the change")
	fs.DurationVar(&opts.process.Wait, "apply-timeout", 5*time.Second, "with --apply: time the process has to load the file")
	controlFlags(fs, &opts.process)
	return opts
}

// applyUsage is what is wrong with the --apply flags, or "".
func (o *mutationOptions) applyUsage() (msg string) {
	if !o.apply {
		o.fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "apply-timeout", "socket", "timeout":
				msg = "--" + f.Name + " needs --apply"
			}
		})
		return msg
	}
	switch {
	case o.DryRun:
		return "--apply and --dry-run exclude each other"
	case o.process.Wait <= 0:
		return "--apply-timeout must be positive"
	case o.process.Timeout <= 0:
		return "--timeout must be positive"
	}
	return ""
}

func (c *cliCtx) runMutation(opts *mutationOptions, edit func(app.EditOptions) (app.EditResult, error)) int {
	if msg := opts.applyUsage(); msg != "" {
		return c.usageError(msg, "")
	}
	if opts.apply {
		opts.Apply = &opts.process
	}
	res, err := edit(opts.EditOptions)
	var result map[string]any
	if err == nil || res.Path != "" {
		result = map[string]any{
			"changed":     res.Changed,
			"written":     res.Written,
			"path":        res.Path,
			res.EntryName: res.Entry,
			"reload":      reloadJSON{res.Reload.Class, res.Reload.Keys, res.Reload.Apply},
		}
		if res.Diff != "" {
			result["diff"] = res.Diff
		}
	}
	if !c.JSON {
		fmt.Fprint(c.Stdout, res.Diff)
		for _, w := range res.Warnings {
			fmt.Fprintf(c.Stderr, "warning: %s\n", withKey(w.Key, w.Message))
		}
	}
	if err != nil {
		// A nil map in an interface would be printed as "result":null.
		if result == nil {
			return c.failed(err, nil, nil)
		}
		return c.failed(err, result, res.Warnings)
	}
	return c.Out.ok(result, res.Warnings, func(stdout io.Writer) {
		reload := res.Reload.Class
		if len(res.Reload.Keys) > 0 {
			reload += ": " + strings.Join(res.Reload.Keys, ", ")
		}
		live := ""
		if opts.apply {
			live = ", loaded by the running process"
		}
		switch {
		case !res.Changed:
			fmt.Fprintf(stdout, "%s: nothing to change%s\n", res.Path, live)
		case !res.Written:
			fmt.Fprintf(stdout, "%s: dry run, nothing written (reload %s)\n", res.Path, reload)
		default:
			fmt.Fprintf(stdout, "%s: written (reload %s)%s\n", res.Path, reload, live)
		}
	})
}

// failed prints err from its structured entries only: the text of a config
// error can quote lines of the file.
func (c *cliCtx) failed(err error, result any, warnings []app.Warning) int {
	errs := app.AsErrors(err)
	return c.Out.fail(errs, result, warnings, func(_, stderr io.Writer) {
		for _, e := range errs {
			msg := withKey(e.Key, e.Message)
			if e.Line > 0 {
				msg += fmt.Sprintf(" (line %d)", e.Line)
			}
			fmt.Fprintf(stderr, "freesbc %s: %s\n", c.Command, msg)
			if e.Confirm != "" {
				fmt.Fprintf(stderr, "  to accept this risk: --confirm-risk %s\n", e.Confirm)
			}
			if e.Hint != "" {
				fmt.Fprintf(stderr, "  hint: %s\n", e.Hint)
			}
		}
	})
}

func (c *cliCtx) usageError(msg, hint string) int {
	return c.failed(&app.Error{Code: app.CodeUsage, Message: msg, Hint: hint}, nil, nil)
}

func withKey(key, msg string) string {
	if key == "" {
		return msg
	}
	return key + ": " + msg
}
