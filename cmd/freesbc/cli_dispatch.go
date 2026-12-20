package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
)

// command describes one CLI command or nested verb registered in the command
// table. Command files (cli_<group>.go) register their own entries via
// registerCommand in init().
type command struct {
	Name        string
	Order       int
	Usage       string
	AllowJSON   bool
	DefaultVerb string
	Verbs       []*command
	Run         func(ctx *cliCtx) int
}

type helpJSONResult struct {
	Usage string `json:"usage"`
}

var registeredCommands []*command

func registerCommand(c *command) {
	registeredCommands = append(registeredCommands, c)
}

func findCommand(list []*command, name string) *command {
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// buildUsage constructs the top-level usage text from the registered command
// table, ordered by (Order, Name).
func buildUsage() string {
	sorted := make([]*command, len(registeredCommands))
	copy(sorted, registeredCommands)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Order != sorted[j].Order {
			return sorted[i].Order < sorted[j].Order
		}
		return sorted[i].Name < sorted[j].Name
	})
	var b strings.Builder
	b.WriteString("FreeSBC — SIP/WebRTC edge session border controller\n\nUsage:\n")
	for _, c := range sorted {
		if c.Usage == "" {
			continue
		}
		b.WriteString(c.Usage)
		if !strings.HasSuffix(c.Usage, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// cliCtx carries the resolved command, streams, parsed mode and writer into a
// command handler.
type cliCtx struct {
	Command   string
	AllowJSON bool
	Args      []string
	JSON      bool
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	Out       *cliWriter
}

// newFlagSet builds a FlagSet for this command, automatically registering
// --json when AllowJSON is true. Output suppression for JSON mode is applied
// in parseFlags once all command flags are registered.
func (c *cliCtx) newFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet(c.Command, flag.ContinueOnError)
	fs.SetOutput(c.Stderr)
	if c.AllowJSON {
		var unused bool
		fs.BoolVar(&unused, "json", false, "output one line of compact JSON")
	}
	return fs
}

// parseFlags parses flags that may appear before or after positional arguments
// using stdlib flag. It determines JSON mode using the registered FlagSet so a
// value-taking flag like `-c --json` is never misread as the --json flag. On
// flag error it writes the error (JSON envelope or already-printed FlagSet
// output) and returns ok=false with the exit code.
func (c *cliCtx) parseFlags(fs *flag.FlagSet) (pos []string, exit int, ok bool) {
	c.JSON = c.AllowJSON && hasJSONFlag(fs, c.Args)
	if c.Out != nil {
		c.Out.json = c.JSON
	}
	if c.JSON {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(c.Stderr)
	}
	flagArgs, posArgs := splitFlagsAndPos(fs, c.Args)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if c.JSON {
				var buf bytes.Buffer
				fs.SetOutput(&buf)
				fs.Usage()
				return nil, c.Out.ok(helpJSONResult{Usage: buf.String()}, nil, nil), false
			}
			return nil, ExitOK, false
		}
		if c.JSON {
			return nil, c.Out.usage(err.Error(), ""), false
		}
		return nil, ExitUsage, false
	}
	return posArgs, ExitOK, true
}

// hasJSONFlag scans args (before "--") for --json or -json as an actual flag,
// skipping values that belong to value-taking flags registered in fs (such as
// `-c --json`). Like stdlib flag, the last occurrence wins.
func hasJSONFlag(fs *flag.FlagSet, args []string) bool {
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if len(a) <= 1 || a[0] != '-' {
			continue
		}
		if a == "--json" || a == "-json" {
			found = true
			continue
		}
		if v, ok := strings.CutPrefix(a, "--json="); ok {
			found = !isFalseLiteral(v)
			continue
		}
		if v, ok := strings.CutPrefix(a, "-json="); ok {
			found = !isFalseLiteral(v)
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if strings.Contains(name, "=") || name == "h" || name == "help" {
			continue
		}
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(boolFlagger); !ok || !bf.IsBoolFlag() {
				i++
			}
		}
	}
	return found
}

// wantsJSON scans argv (before any "--" terminator) for --json or -json when
// no command FlagSet is available yet (unknown command or top-level help).
func wantsJSON(args []string) bool {
	found := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" {
			found = true
			continue
		}
		if v, ok := strings.CutPrefix(a, "--json="); ok {
			found = !isFalseLiteral(v)
			continue
		}
		if v, ok := strings.CutPrefix(a, "-json="); ok {
			found = !isFalseLiteral(v)
			continue
		}
	}
	return found
}

func isFalseLiteral(v string) bool {
	switch strings.ToLower(v) {
	case "false", "0", "f":
		return true
	default:
		return false
	}
}

type boolFlagger interface {
	IsBoolFlag() bool
}

// splitFlagsAndPos separates flags (and their values) from positional
// arguments so flags can appear before or after positional arguments while
// still delegating all parsing and error formatting to stdlib flag.FlagSet.
func splitFlagsAndPos(fs *flag.FlagSet, args []string) (flagArgs, posArgs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flagArgs = append(flagArgs, a)
			name := strings.TrimPrefix(a, "-")
			name = strings.TrimPrefix(name, "-")
			if strings.Contains(name, "=") || name == "h" || name == "help" {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return flagArgs, posArgs
}

// dispatch resolves the command (and any verbs) from args and executes it.
func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, buildUsage())
		return ExitUsage
	}
	first := args[0]
	if first == "-h" || first == "--help" || first == "help" {
		if wantsJSON(args[1:]) {
			w := &cliWriter{command: "freesbc", json: true, stdout: stdout, stderr: stderr}
			return w.ok(helpJSONResult{Usage: buildUsage()}, nil, nil)
		}
		fmt.Fprint(stdout, buildUsage())
		return ExitOK
	}

	cmd := findCommand(registeredCommands, first)
	if cmd == nil {
		if wantsJSON(args) {
			w := &cliWriter{command: "freesbc", json: true, stdout: stdout, stderr: stderr}
			// What follows "=" can be a secret typed without its command.
			first, _, _ := strings.Cut(first, "=")
			msg := fmt.Sprintf("unknown command %q", first)
			if strings.HasPrefix(first, "-") {
				msg = fmt.Sprintf("missing command (unexpected flag %q)", first)
			}
			return w.usage(msg, "")
		}
		fmt.Fprint(stderr, buildUsage())
		return ExitUsage
	}

	cmdName := cmd.Name
	rest := args[1:]

	for len(cmd.Verbs) > 0 {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			if cmd.DefaultVerb != "" {
				v := findCommand(cmd.Verbs, cmd.DefaultVerb)
				if v != nil {
					cmdName += " " + v.Name
					cmd = v
					continue
				}
			}
			if len(rest) > 0 && (rest[0] == "-h" || rest[0] == "--help") {
				if cmd.AllowJSON && wantsJSON(rest) {
					w := &cliWriter{command: cmdName, json: true, stdout: stdout, stderr: stderr}
					return w.ok(helpJSONResult{Usage: buildUsage()}, nil, nil)
				}
				fmt.Fprint(stdout, buildUsage())
				return ExitOK
			}
			jsonMode := cmd.AllowJSON && wantsJSON(rest)
			w := &cliWriter{command: cmdName, json: jsonMode, stdout: stdout, stderr: stderr}
			msg := fmt.Sprintf("missing verb for %s", cmdName)
			return w.usage(msg, fmt.Sprintf("freesbc %s: %s\n\n%s", cmdName, msg, buildUsage()))
		}
		v := findCommand(cmd.Verbs, rest[0])
		if v == nil {
			jsonMode := cmd.AllowJSON && wantsJSON(rest)
			w := &cliWriter{command: cmdName, json: jsonMode, stdout: stdout, stderr: stderr}
			// The argument is not repeated: it can be a KEY=VALUE with a secret.
			var verbs []string
			for _, v := range cmd.Verbs {
				verbs = append(verbs, v.Name)
			}
			msg := fmt.Sprintf("unknown verb for %s: want %s", cmdName, strings.Join(verbs, ", "))
			return w.usage(msg, fmt.Sprintf("freesbc %s: %s\n\n%s", cmdName, msg, buildUsage()))
		}
		cmdName += " " + v.Name
		cmd = v
		rest = rest[1:]
	}

	jsonMode := cmd.AllowJSON && wantsJSON(rest)
	w := &cliWriter{
		command: cmdName,
		json:    jsonMode,
		stdout:  stdout,
		stderr:  stderr,
	}
	ctx := &cliCtx{
		Command:   cmdName,
		AllowJSON: cmd.AllowJSON,
		Args:      rest,
		JSON:      jsonMode,
		Stdin:     stdin,
		Stdout:    stdout,
		Stderr:    stderr,
		Out:       w,
	}
	return cmd.Run(ctx)
}
