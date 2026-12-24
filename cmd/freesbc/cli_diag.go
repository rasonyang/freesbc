package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/app"
)

func init() {
	registerCommand(&command{
		Name:  "diag",
		Order: 39,
		Usage: "  freesbc diag [-c freesbc.yaml] [--env-file FILE] [--socket PATH] [--timeout DURATION]\n" +
			"        what is wrong: one bounded report of the file, the host and the running process\n",
		AllowJSON: true,
		Run:       diagCmd,
	})
}

func diagCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	runtimeOpts := runtimeFlags(fs)
	envFile := fs.String("env-file", "", "load KEY=VALUE variables for ${VAR} expansion from FILE")
	if exit, ok := ctx.parseRuntime(fs, runtimeOpts); !ok {
		return exit
	}
	res, warnings := app.Diag(context.Background(), app.DiagOptions{RuntimeOptions: *runtimeOpts, EnvFile: *envFile}, version)
	return ctx.Out.ok(res, warnings, func(stdout io.Writer) {
		writeDiag(stdout, res)
		warnText(ctx.Stderr, warnings)
	})
}

// writeDiag is the report as text.
func writeDiag(w io.Writer, r app.DiagResult) {
	if r.Findings.Total == 0 {
		fmt.Fprintln(w, "findings:      none, FreeSBC sees nothing wrong")
	} else {
		fmt.Fprintln(w, "findings:")
		for _, f := range r.Findings.Items {
			fmt.Fprintf(w, "  %-9s %s: %s\n", f.Severity, f.Code, withKey(f.Key, f.Message))
			if f.Hint != "" {
				fmt.Fprintf(w, "            %s\n", f.Hint)
			}
		}
		writeCut(w, r.Findings.Returned, r.Findings.Total)
	}

	fmt.Fprintf(w, "config:        %s, %d problem(s)\n", r.Config.Path, r.Config.Problems.Total)
	writeProblems(w, r.Config.Problems)
	for _, s := range r.Sockets.Items {
		answer := "answers"
		if s.Code != "" {
			answer = s.Code + ": " + s.Message
		}
		fmt.Fprintf(w, "socket:        %s: %s\n", s.Path, answer)
	}
	for _, n := range r.UDPBuffers.Items {
		fmt.Fprintf(w, "host:          %s\n", n.Message)
	}

	rt := r.Runtime
	if rt == nil {
		fmt.Fprintf(w, "The report of the process is %s.\n", r.RuntimePart)
		return
	}
	ready := "ready"
	if !rt.Ready {
		ready = "not ready"
	}
	fmt.Fprintf(w, "process:       %s, %s, pid %d, up %s\n", rt.Version, ready, rt.PID, time.Duration(rt.UptimeSeconds)*time.Second)
	if rt.Draining != nil {
		fmt.Fprintf(w, "draining:      %s\n", yesNo(*rt.Draining))
	}
	fmt.Fprintf(w, "active calls:  %d\n", rt.ActiveCalls)
	fmt.Fprintf(w, "rtp ports:     %d of %d in use\n", rt.Ports.InUse, rt.Ports.Total)
	if rt.Registrations != nil {
		fmt.Fprintf(w, "registrations: %d\n", *rt.Registrations)
	}
	if rt.Health != "" {
		fmt.Fprintf(w, "health:        %s\n", rt.Health)
	}
	sync := "in sync"
	if !rt.Reload.InSync {
		sync = "NOT in sync"
	}
	if !rt.Reload.Watching {
		sync += ", not watched"
	}
	fmt.Fprintf(w, "reload:        %s\n", sync)
	if keys := rt.Reload.RestartRequired; keys.Total > 0 {
		fmt.Fprintf(w, "restart for:   %s\n", strings.Join(keys.Items, ", "))
		writeCut(w, keys.Returned, keys.Total)
	}
	writeProblems(w, rt.Reload.Problems)
	if l := rt.SwitchNodes; l != nil {
		for _, n := range l.Items {
			fmt.Fprintf(w, "switch node:   %s cooling down, %ds left\n", n.Address, n.CooldownSeconds)
		}
		writeCut(w, l.Returned, l.Total)
	}
	if l := rt.Carriers; l != nil {
		for _, c := range l.Items {
			fmt.Fprintf(w, "carrier:       %s failing, %d address(es): %s\n", c.Name, c.Addresses, c.LastError)
		}
		writeCut(w, l.Returned, l.Total)
	}
	if t := rt.TLS; t != nil && t.Loaded {
		fmt.Fprintf(w, "certificate:   not after %s\n", t.NotAfter)
	}
	if l := rt.Events; l != nil {
		for _, e := range l.Items {
			fmt.Fprintf(w, "event:         %s %s %s\n", e.Time, e.Event, e.ID)
		}
		writeCut(w, l.Returned, l.Total)
	}
	if l := rt.Counters; l != nil {
		for _, c := range l.Items {
			for _, s := range c.Items {
				var labels []string
				for _, k := range slices.Sorted(maps.Keys(s.Labels)) {
					labels = append(labels, k+"="+s.Labels[k])
				}
				name := c.Name
				if len(labels) > 0 {
					name += "{" + strings.Join(labels, ",") + "}"
				}
				fmt.Fprintf(w, "counter:       %s %d\n", name, s.Value)
			}
			writeCut(w, c.Returned, c.Total)
		}
		writeCut(w, l.Returned, l.Total)
	}
	if r.RuntimePart != app.DiagRuntimeComplete {
		fmt.Fprintf(w, "The report of the process is %s.\n", r.RuntimePart)
	}
}

func writeProblems(w io.Writer, l app.DiagList[app.DiagProblem]) {
	for _, p := range l.Items {
		s := withKey(p.Key, p.Message)
		if p.Line > 0 {
			s = fmt.Sprintf("line %d: %s", p.Line, s)
		}
		fmt.Fprintf(w, "  %s\n", s)
	}
	writeCut(w, l.Returned, l.Total)
}

func writeCut(w io.Writer, returned, total int) {
	if returned < total {
		fmt.Fprintf(w, "  (%d of %d shown)\n", returned, total)
	}
}
