package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/freesbc/freesbc/internal/app"
)

func init() {
	registerCommand(&command{
		Name:      "run",
		Order:     10,
		Usage:     "  freesbc run   [-c freesbc.yaml]   start the SBC\n",
		AllowJSON: false,
		Run:       runCmd,
	})
}

func runCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	cfgPath := fs.String("c", "freesbc.yaml", "path to config file")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) > 0 {
		msg := fmt.Sprintf("unexpected argument %q (the config file is given with -c)", pos[0])
		return ctx.Out.usage(msg, fmt.Sprintf("freesbc run: %s\n\n%s", msg, buildUsage()))
	}
	opts := app.Options{
		ConfigPath: *cfgPath,
		Log:        slog.New(slog.NewTextHandler(ctx.Stderr, nil)),
		Version:    version,
	}
	err := withSignals(func(runCtx context.Context) error { return app.Run(runCtx, opts) })
	if err != nil {
		fmt.Fprintf(ctx.Stderr, "freesbc: %v\n", err)
		return ExitFailed
	}
	return ExitOK
}
