package main

import (
	"fmt"
	"io"
	"runtime"
)

func init() {
	registerCommand(&command{
		Name:      "version",
		Order:     45,
		Usage:     "  freesbc version                   print the version and exit\n",
		AllowJSON: true,
		Run:       versionCmd,
	})
	registerCommand(&command{
		Name:  "hash-password",
		Order: 50,
		Usage: "  freesbc hash-password             print a bcrypt hash for admin.password_hash\n" +
			"                                    (prompts on a terminal, else reads one line of stdin)\n",
		AllowJSON: false,
		Run:       hashPasswordCLI,
	})
	registerCommand(&command{
		Name:      "skill",
		Order:     60,
		Usage:     "  freesbc skill                     print the SKILL.md for a coding agent operating this build\n",
		AllowJSON: false,
		Run: func(ctx *cliCtx) int {
			if len(ctx.Args) == 1 && wantsHelp(ctx.Args) {
				fmt.Fprint(ctx.Stdout, ctx.Help)
				return ExitOK
			}
			return skillCmd(ctx.Args, ctx.Stdout, ctx.Stderr)
		},
	})
}

type versionJSONResult struct {
	Version string `json:"version"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

func versionCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) > 0 {
		msg := fmt.Sprintf("unexpected argument %q (version takes no arguments)", pos[0])
		return ctx.Out.usage(msg, fmt.Sprintf("freesbc version: %s\n\n%s", msg, buildUsage()))
	}
	res := versionJSONResult{
		Version: version,
		Go:      runtime.Version(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	}
	return ctx.Out.ok(res, nil, func(stdout io.Writer) {
		fmt.Fprintln(stdout, versionLine())
	})
}
