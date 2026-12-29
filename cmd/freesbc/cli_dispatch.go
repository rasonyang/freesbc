package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/freesbc/freesbc/internal/app"
)

// command is one CLI command or nested verb. Each cli_<group>.go registers its
// own in init().
type command struct {
	Name  string
	Order int
	// Usage is the synopsis, whole lines. A group has none: its verbs do, and
	// verbs that share one hold the same text, which is printed once.
	Usage string
	// Note holds for several commands. The help of each of them and of their
	// group prints it below the synopses.
	Note string
	// PageNote is what freesbc --help prints below the command: there a note
	// stands once, not at each command it holds for.
	PageNote    string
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
		b.WriteString(c.synopses())
		b.WriteString(c.PageNote)
	}
	return b.String()
}

// texts joins what get returns for c and everything below it, each text once.
func (c *command) texts(get func(*command) string) string {
	var seen []string
	var walk func(*command)
	walk = func(c *command) {
		if t := get(c); !slices.Contains(seen, t) {
			seen = append(seen, t)
		}
		for _, v := range c.Verbs {
			walk(v)
		}
	}
	walk(c)
	return strings.Join(seen, "")
}

func (c *command) synopses() string {
	return c.texts(func(c *command) string { return c.Usage })
}

// help is the usage of c alone: of one command, or of every verb of a group.
func (c *command) help() string {
	return "Usage:\n" + c.synopses() + c.texts(func(c *command) string { return c.Note })
}

type cliCtx struct {
	Command string
	// Help is what --help prints above the flags. It is the group's when the
	// verb was left out.
	Help      string
	AllowJSON bool
	Args      []string
	JSON      bool
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	Out       *cliWriter
}

// newFlagSet registers --json when AllowJSON is true. parseFlags sets the
// output for JSON mode, once the command's own flags are registered.
func (c *cliCtx) newFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet(c.Command, flag.ContinueOnError)
	fs.SetOutput(c.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "%s\nFlags of %s:\n", c.Help, c.Command)
		fs.PrintDefaults()
	}
	if c.AllowJSON {
		var unused bool
		fs.BoolVar(&unused, "json", false, "output one line of compact JSON")
	}
	return fs
}

// parseFlags accepts flags before and after positional arguments. JSON mode is
// read through the registered FlagSet, so the value in `-c --json` is not taken
// for the --json flag. On a flag error the message is already written, and
// ok=false comes with the exit code.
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

// hasJSONFlag looks for --json or -json before "--", skipping the values of
// value-taking flags registered in fs. Like stdlib flag, the last one wins.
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

// wantsJSON is hasJSONFlag for when no command FlagSet exists yet (unknown
// command, top-level help).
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

// wantsHelp looks for the help flag, in the spellings of stdlib flag, where no
// command FlagSet exists: behind a group whose verb is missing.
func wantsHelp(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "-h", "--h", "-help", "--help":
			return true
		}
	}
	return false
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
// arguments, because stdlib flag stops at the first positional argument.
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

// serviceHints answers the names people try for the service. They are not
// commands, and the answer leaves out the usage page: its first line is
// `freesbc run`, which beside an installed service holds the unit's ports.
var serviceHints = map[string]string{
	"start": "systemctl start freesbc; only on a host without a freesbc service: " +
		"freesbc run -c FILE, which stays in the foreground",
	"stop": "systemctl stop freesbc (ends the calls in progress); only on a host without a freesbc service: " +
		"send SIGTERM to the freesbc run process, which ends them too",
	"restart": "systemctl restart freesbc (ends the calls in progress); only on a host without a freesbc service: " +
		"send SIGTERM to the freesbc run process, which ends them too, and start freesbc run again",
}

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
		w := &cliWriter{command: "freesbc", json: wantsJSON(args), stdout: stdout, stderr: stderr}
		if hint, ok := serviceHints[first]; ok {
			msg := fmt.Sprintf("there is no %s command: FreeSBC does not control its own service", first)
			return w.fail([]app.Error{{Code: app.CodeUsage, Message: msg, Hint: hint}}, nil, nil, func(_, stderr io.Writer) {
				fmt.Fprintf(stderr, "freesbc: %s\n  hint: %s\n", msg, hint)
			})
		}
		// The argument is not repeated: it can be a secret typed without its
		// command.
		msg := "unknown command: freesbc --help lists the commands"
		if strings.HasPrefix(first, "-") {
			msg = "missing command: it comes before every flag"
		}
		return w.usage(msg, fmt.Sprintf("freesbc: %s\n\n%s", msg, buildUsage()))
	}

	cmdName := cmd.Name
	rest := args[1:]
	help := cmd.help()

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
			jsonMode := cmd.AllowJSON && wantsJSON(rest)
			w := &cliWriter{command: cmdName, json: jsonMode, stdout: stdout, stderr: stderr}
			if wantsHelp(rest) {
				return w.ok(helpJSONResult{Usage: help}, nil, func(stdout io.Writer) { fmt.Fprint(stdout, help) })
			}
			msg := fmt.Sprintf("missing verb for %s", cmdName)
			return w.usage(msg, fmt.Sprintf("freesbc %s: %s\n\n%s", cmdName, msg, help))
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
			return w.usage(msg, fmt.Sprintf("freesbc %s: %s\n\n%s", cmdName, msg, help))
		}
		cmdName += " " + v.Name
		cmd = v
		rest = rest[1:]
		help = cmd.help()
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
		Help:      help,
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
