package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/freesbc/freesbc/internal/app"
)

const defaultListLimit = 20

func init() {
	registerCommand(&command{
		Name:      "calls",
		Order:     39,
		Usage:     "  freesbc calls [-c freesbc.yaml] [--limit N]           confirmed calls, longest first\n",
		AllowJSON: true,
		Run:       callsCmd,
	})
	registerCommand(&command{
		Name:      "registrations",
		Order:     40,
		Usage:     "  freesbc registrations [-c freesbc.yaml] [--limit N]   client bindings\n",
		AllowJSON: true,
		Run:       registrationsCmd,
	})
	registerCommand(&command{
		Name:  "bans",
		Order: 41,
		Usage: "  freesbc bans [-c freesbc.yaml] [--limit N]            shield bans, newest first\n",
		// No Note at the three: their flag lists say the same.
		PageNote: "        these three print 20 entries without --limit, and also take\n" +
			"        [--socket PATH] [--timeout DURATION]\n",
		AllowJSON: true,
		Run:       bansCmd,
	})
}

func callsCmd(ctx *cliCtx) int {
	return runList(ctx, app.Calls, []string{"CALL-ID", "FROM", "TO", "STARTED", "DURATION"},
		func(c app.CallItem) []string {
			return []string{c.CallID, c.From, c.To, c.Started, seconds(c.DurationSeconds)}
		})
}

func registrationsCmd(ctx *cliCtx) int {
	return runList(ctx, app.Registrations, []string{"AOR", "USER", "TRANSPORT", "SOURCE", "CLIENT", "EXPIRES IN"},
		func(r app.RegistrationItem) []string {
			return []string{r.AOR, r.User, r.Transport, r.Source, r.Client, seconds(r.ExpiresInSeconds)}
		})
}

func bansCmd(ctx *cliCtx) int {
	return runList(ctx, app.Bans, []string{"SOURCE", "KIND", "REASON", "SINCE", "REMAINING"},
		func(b app.BanItem) []string {
			return []string{b.Source, b.Kind, b.Reason, b.Since, seconds(b.RemainingSeconds)}
		})
}

func runList[T any](ctx *cliCtx, list func(context.Context, app.RuntimeOptions, int) (app.ListResult[T], error),
	head []string, row func(T) []string) int {
	fs := ctx.newFlagSet()
	o := runtimeFlags(fs)
	limit := fs.Int("limit", defaultListLimit, "print at most `N` entries")
	if exit, ok := ctx.parseRuntime(fs, o); !ok {
		return exit
	}
	if *limit <= 0 {
		return ctx.usageError("--limit must be positive", "")
	}
	res, err := list(context.Background(), *o, *limit)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(res, nil, func(stdout io.Writer) {
		if res.Returned > 0 {
			w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, strings.Join(head, "\t"))
			for _, item := range res.Items {
				cells := row(item)
				for i, c := range cells {
					cells[i] = cell(c)
				}
				fmt.Fprintln(w, strings.Join(cells, "\t"))
			}
			_ = w.Flush()
		}
		fmt.Fprintf(stdout, "%d of %d %s", res.Returned, res.Total, ctx.Command)
		if res.Truncated {
			fmt.Fprint(stdout, " (--limit N prints more)")
		}
		fmt.Fprintln(stdout)
	})
}

func seconds(n int) string { return (time.Duration(n) * time.Second).String() }

// cell is one table cell of text a remote party may have chosen: whatever a
// terminal could act on is escaped.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	// A printable string stays as it is, quotes and backslashes included.
	if utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) < 0 {
		return s
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}
