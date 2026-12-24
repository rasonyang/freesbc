package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

func init() {
	registerCommand(&command{
		Name:  "config",
		Order: 35,
		Usage: "  freesbc config get KEY [-c freesbc.yaml]   print one key of the config file, or its default\n" +
			"  freesbc config set KEY=VALUE... [-c freesbc.yaml] [--dry-run] [--confirm-risk CODE[,CODE]]\n" +
			"        change keys: the result is validated, then replaces the file atomically\n" +
			"        (KEY=- reads the value from one line of stdin)\n" +
			"  freesbc config unset KEY... [-c freesbc.yaml] [--if-exists] [--dry-run]\n" +
			"        [--confirm-risk CODE[,CODE]]   remove keys or sections the same way\n" +
			"        every command that edits the file also takes --apply [--apply-timeout DURATION] [--socket PATH] [--timeout DURATION]:\n" +
			"        exit 0 only when the running process has loaded the change and none of it waits for a restart\n",
		AllowJSON: true,
		Verbs: []*command{
			{Name: "get", AllowJSON: true, Run: configGetCmd},
			{Name: "set", AllowJSON: true, Run: configSetCmd},
			{Name: "unset", AllowJSON: true, Run: configUnsetCmd},
		},
	})
}

func configGetCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	path, envFile := configFileFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) != 1 {
		return ctx.usageError(fmt.Sprintf("want one KEY, got %d arguments", len(pos)), "")
	}
	res, err := app.ConfigGet(*path, *envFile, pos[0])
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	v := res.Value
	if !res.Set {
		v = res.Default
	}
	text, err := valueText(v)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	return ctx.Out.ok(res, res.Warnings, func(stdout io.Writer) {
		if !res.Set {
			note := "not in the file, and it has no fixed default"
			switch {
			case len(res.Warnings) > 0:
				note = "not in the file; " + res.Warnings[0].Message
			case v != nil:
				note = "not in the file; this is the default"
			}
			fmt.Fprintf(ctx.Stderr, "%s: %s\n", res.Key, note)
		}
		_, _ = stdout.Write(text)
	})
}

func valueText(v any) ([]byte, error) {
	switch v := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []byte(v + "\n"), nil
	}
	line, err := app.JSONLine(v)
	if err != nil {
		e := encodeError(err)
		return nil, &e
	}
	return line, nil
}

const passwordHashKey = "admin.password_hash"

// maxValueLine bounds the value KEY=- reads from stdin.
const maxValueLine = 4096

func configSetCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want KEY=VALUE", "")
	}
	var pairs []app.KeyValue
	fromStdin := -1
	for i, arg := range pos {
		key, value, ok := strings.Cut(arg, "=")
		if !ok {
			// Not repeated: it can be a hash written apart from its key.
			return ctx.usageError(fmt.Sprintf("argument %d is not KEY=VALUE", i+1), "")
		}
		switch {
		case value == "-":
			if fromStdin >= 0 {
				return ctx.usageError("only one key can be read from stdin", "")
			}
			fromStdin = i
		case key == passwordHashKey && !config.IsEnvRef(value):
			return ctx.usageError(passwordHashKey+" is not accepted on the command line, where other users and the shell history can see it",
				"pipe the hash to "+passwordHashKey+"=-, or give a ${VAR} reference")
		}
		pairs = append(pairs, app.KeyValue{Key: key, Value: value})
	}
	if fromStdin >= 0 {
		if stdinIsTerminal(ctx.Stdin) {
			return ctx.usageError(pairs[fromStdin].Key+"=- reads one line of stdin, and stdin is a terminal", "pipe the value in")
		}
		value, err := readValueLine(ctx.Stdin)
		if err != nil {
			return ctx.usageError(pairs[fromStdin].Key+"=-: "+err.Error(), "")
		}
		pairs[fromStdin].Value = value
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.ConfigSet(o, pairs) })
}

// readValueLine reads one line and strips its ending, nothing else.
func readValueLine(in io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(in, maxValueLine+int64(len("\r\n")))).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	if line == "" {
		return "", errors.New("stdin is empty")
	}
	value := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(value) > maxValueLine {
		return "", fmt.Errorf("the value on stdin is longer than %d bytes", maxValueLine)
	}
	return value, nil
}

func configUnsetCmd(ctx *cliCtx) int {
	fs := ctx.newFlagSet()
	opts := mutationFlags(fs)
	ifExists := fs.Bool("if-exists", false, "accept a key the file does not have")
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok {
		return exit
	}
	if len(pos) == 0 {
		return ctx.usageError("want KEY", "")
	}
	return ctx.runMutation(opts, func(o app.EditOptions) (app.EditResult, error) { return app.ConfigUnset(o, pos, *ifExists) })
}
