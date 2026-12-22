package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/app"
)

func init() {
	registerCommand(&command{
		Name:  "status",
		Order: 36,
		Usage: "  freesbc status [-c freesbc.yaml] [--wait DURATION]\n" +
			"        is the running process ready, in sync with the file, draining, healthy\n",
		AllowJSON: true,
		Run:       statusCmd,
	})
	registerCommand(&command{
		Name:  "reload",
		Order: 37,
		Usage: "  freesbc reload [-c freesbc.yaml] [--wait DURATION]\n" +
			"        has the running process loaded the file on disk (it reloads by itself)\n",
		AllowJSON: true,
		Run:       reloadCmd,
	})
	registerCommand(&command{
		Name:  "drain",
		Order: 38,
		Usage: "  freesbc drain [status|on|off] [-c freesbc.yaml]   refuse new carrier calls, or stop refusing\n" +
			"        [--wait DURATION]   with on: wait until no call is active\n" +
			"        status, reload and drain also take [--socket PATH] [--timeout DURATION]\n",
		AllowJSON:   true,
		DefaultVerb: "status",
		Verbs: []*command{
			{Name: "status", AllowJSON: true, Run: drainStatusCmd},
			{Name: "on", AllowJSON: true, Run: drainOnCmd},
			{Name: "off", AllowJSON: true, Run: drainOffCmd},
		},
	})
}

// runtimeFlags registers the flags every command that talks to the running
// process takes, and returns the options they fill.
func runtimeFlags(fs *flag.FlagSet) *app.RuntimeOptions {
	o := &app.RuntimeOptions{}
	fs.StringVar(&o.ConfigPath, "c", "freesbc.yaml", "path to the config file the process runs")
	fs.StringVar(&o.Socket, "socket", "", "`PATH` of the process's control socket")
	fs.DurationVar(&o.Timeout, "timeout", 5*time.Second, "time one request may take")
	return o
}

// parseRuntime parses the flags of a runtime command, which takes no
// positional argument, and checks the durations.
func (c *cliCtx) parseRuntime(fs *flag.FlagSet, o *app.RuntimeOptions) (exit int, ok bool) {
	pos, exit, ok := c.parseFlags(fs)
	switch {
	case !ok:
		return exit, false
	case len(pos) > 0:
		return c.usageError(fmt.Sprintf("unexpected argument %q (the config file is given with -c)", pos[0]), ""), false
	case o.Timeout <= 0:
		return c.usageError("--timeout must be positive", ""), false
	case o.Wait < 0:
		return c.usageError("--wait must not be negative", ""), false
	}
	return ExitOK, true
}

func warnText(stderr io.Writer, warnings []app.Warning) {
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", withKey(w.Key, w.Message))
	}
}

func statusCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	o := runtimeFlags(fs)
	fs.DurationVar(&o.Wait, "wait", 0, "wait this long for the process to answer and be ready")
	if exit, ok := ctx.parseRuntime(fs, o); !ok {
		return exit
	}
	res, warnings, err := app.Status(context.Background(), *o, version)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(res, warnings, func(stdout io.Writer) {
		ready := "ready"
		if !res.Ready {
			ready = "not ready"
		}
		fmt.Fprintf(stdout, "freesbc %s: %s, pid %d, up %s\n", res.Version, ready, res.PID, time.Duration(res.UptimeSeconds)*time.Second)
		file := "in sync"
		if !res.Reload.InSync {
			file = "NOT in sync (freesbc reload, with the same -c, says why)"
		}
		if !res.Reload.Watching {
			file += ", not watched"
		}
		fmt.Fprintf(stdout, "config:        %s, %s\n", res.ConfigPath, file)
		if len(res.Reload.RestartRequired) > 0 {
			fmt.Fprintf(stdout, "restart for:   %s\n", strings.Join(res.Reload.RestartRequired, ", "))
		}
		fmt.Fprintf(stdout, "draining:      %s\n", yesNo(res.Draining))
		fmt.Fprintf(stdout, "active calls:  %d\n", res.ActiveCalls)
		fmt.Fprintf(stdout, "rtp ports:     %d of %d in use\n", res.Ports.InUse, res.Ports.Total)
		fmt.Fprintf(stdout, "registrations: %d\n", res.Registrations)
		health := res.Health.Status
		if len(res.Health.Conditions) > 0 {
			health += ": " + strings.Join(res.Health.Conditions, ", ")
		}
		fmt.Fprintf(stdout, "health:        %s\n", health)
		warnText(ctx.Stderr, warnings)
	})
}

func reloadCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	o := runtimeFlags(fs)
	fs.DurationVar(&o.Wait, "wait", 0, "wait this long for the process to load or refuse the file")
	if exit, ok := ctx.parseRuntime(fs, o); !ok {
		return exit
	}
	res, warnings, err := app.Reload(context.Background(), *o)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(res, warnings, func(stdout io.Writer) {
		fmt.Fprintf(stdout, "%s: loaded by the running process\n", o.ConfigPath)
		warnText(ctx.Stderr, warnings)
	})
}

func drainStatusCmd(ctx *cliCtx) int { return ctx.runDrain(app.Drain, false) }

func drainOffCmd(ctx *cliCtx) int { return ctx.runDrain(app.DrainOff, false) }

func drainOnCmd(ctx *cliCtx) int { return ctx.runDrain(app.DrainOn, true) }

// runDrain runs one drain verb; only "on" has something to wait for.
func (c *cliCtx) runDrain(do func(context.Context, app.RuntimeOptions) (app.DrainResult, error), waits bool) int {
	fs := c.newFlagSet()
	o := runtimeFlags(fs)
	if waits {
		fs.DurationVar(&o.Wait, "wait", 0, "wait this long until no call is active")
	}
	if exit, ok := c.parseRuntime(fs, o); !ok {
		return exit
	}
	res, err := do(context.Background(), *o)
	if err != nil {
		return c.failed(err, nil, nil)
	}
	return c.Out.ok(res, nil, func(stdout io.Writer) {
		draining := yesNo(res.Draining)
		if res.Since != "" {
			draining += " since " + res.Since
		}
		fmt.Fprintf(stdout, "draining: %s, active calls: %d\n", draining, res.ActiveCalls)
	})
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
