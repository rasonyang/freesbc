package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/freesbc/freesbc/internal/app"
)

// walkCommands calls visit for every command, group and verb of the table.
func walkCommands(visit func(path []string, c *command)) {
	var walk func(at []string, list []*command)
	walk = func(at []string, list []*command) {
		for _, c := range list {
			path := append(slices.Clone(at), c.Name)
			visit(path, c)
			walk(path, c.Verbs)
		}
	}
	walk(nil, registeredCommands)
}

// helpOf returns the help of one command line in text, after checking that
// --json gives the same text where the command takes it.
func helpOf(t *testing.T, c *command, args ...string) string {
	t.Helper()
	code, out, errOut := runCLIWithStdin(failingReader{t}, args...)
	if code != ExitOK || (out == "") == (errOut == "") {
		t.Fatalf("%q: exit %d, stdout=%q stderr=%q", args, code, out, errOut)
	}
	text := out + errOut
	if !c.AllowJSON {
		return text
	}
	// --json also stands before --help, where a group has no FlagSet yet.
	n := len(args) - 1
	for _, args := range [][]string{append(slices.Clone(args), "--json"), slices.Insert(slices.Clone(args), n, "--json")} {
		code, out, errOut := runCLIWithStdin(failingReader{t}, args...)
		env := parseJSONLine(t, out)
		var res helpJSONResult
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatal(err)
		}
		if code != ExitOK || !env.OK || errOut != "" || res.Usage != text {
			t.Errorf("%q: exit %d, stderr=%q, usage=%q, want %q", args, code, errOut, res.Usage, text)
		}
	}
	return text
}

// synopsisPaths returns the commands that the synopses in help name, with
// add|set and [status|on|off] taken apart.
func synopsisPaths(help string, depth int) []string {
	var paths []string
	for _, l := range strings.Split(help, "\n") {
		l, ok := strings.CutPrefix(l, "  freesbc ")
		if !ok {
			continue
		}
		words := strings.Fields(l)[:depth]
		for _, name := range strings.Split(strings.Trim(words[depth-1], "[]"), "|") {
			paths = append(paths, strings.Join(append(slices.Clone(words[:depth-1]), name), " "))
		}
	}
	return paths
}

func TestEveryCommandHasASynopsis(t *testing.T) {
	page := buildUsage()
	walkCommands(func(path []string, c *command) {
		name := strings.Join(path, " ")
		if len(c.Verbs) > 0 {
			if c.Usage != "" {
				t.Errorf("%s: the synopses of a group are those of its verbs", name)
			}
			return
		}
		if !strings.HasSuffix(c.Usage, "\n") || strings.Count(c.Usage, "  freesbc ") != 1 ||
			!slices.Contains(synopsisPaths(c.Usage, len(path)), name) {
			t.Errorf("%s: want one synopsis that names it, got %q", name, c.Usage)
			return
		}
		if !strings.Contains(page, c.Usage) {
			t.Errorf("%s: freesbc --help does not have its synopsis", name)
		}
		if usageFlag.MatchString(c.Usage + c.Note + c.PageNote) {
			t.Errorf("%s: commandFlags takes a line of the synopsis for a flag: %q", name, c.Usage)
		}
	})
}

func TestCommandHelp(t *testing.T) {
	// The arguments and required flags of each command that has any.
	arguments := map[string]string{
		"config get":            " KEY ",
		"config set":            " KEY=VALUE... ",
		"config unset":          " KEY... ",
		"carrier get":           " NAME ",
		"carrier add":           " NAME --host HOST[:PORT] ",
		"carrier set":           " NAME --host HOST[:PORT] ",
		"carrier update":        " NAME ",
		"carrier delete":        " NAME ",
		"carrier source add":    " PREFIX... ",
		"carrier source set":    " PREFIX... ",
		"carrier source delete": " PREFIX... ",
		"switch get":            " IP:PORT ",
		"switch add":            " IP:PORT... ",
		"switch set":            " IP:PORT... ",
		"switch delete":         " IP:PORT... ",
		"switch drain":          " IP:PORT... ",
		"switch undrain":        " IP:PORT... ",
		"docs":                  " [PAGE [SECTION]] ",
	}
	t.Chdir(t.TempDir())
	walkCommands(func(path []string, c *command) {
		if len(c.Verbs) > 0 {
			return
		}
		name := strings.Join(path, " ")
		t.Run(name, func(t *testing.T) {
			help := helpOf(t, c, append(slices.Clone(path), "--help")...)
			if !strings.HasPrefix(help, "Usage:\n"+c.Usage) || strings.Count(help, "  freesbc ") != 1 {
				t.Errorf("help does not start with its own synopsis alone:\n%s", help)
			}
			if want, ok := arguments[name]; ok {
				synopsis, _, _ := strings.Cut(c.Usage, "\n")
				if !strings.Contains(synopsis+" ", want) {
					t.Errorf("synopsis %q does not show%q", synopsis, want)
				}
			} else if code, out, errOut := runCLI(append(slices.Clone(path), "x")...); code != ExitUsage ||
				!slices.ContainsFunc([]string{"unexpected argument", "takes no argument", "takes flags only"},
					func(refusal string) bool { return strings.Contains(errOut, refusal) }) {
				t.Errorf("it takes an argument that this test does not list: exit %d, stdout=%q stderr=%q", code, out, errOut)
			}

			flags := commandFlags(c, path)
			if (c.AllowJSON || name == "run") != strings.Contains(help, "\nFlags of "+name+":\n") {
				t.Errorf("flag list missing or unexpected:\n%s", help)
			}
			if flags["apply"] != strings.Contains(help, applyNote) {
				t.Errorf("--apply is a flag: %v, but its note does not agree:\n%s", flags["apply"], help)
			}
		})
	})
}

func TestGroupHelp(t *testing.T) {
	walkCommands(func(path []string, c *command) {
		if len(c.Verbs) == 0 {
			return
		}
		name := strings.Join(path, " ")
		t.Run(name, func(t *testing.T) {
			help := helpOf(t, c, append(slices.Clone(path), "--help")...)
			var want []string
			for _, v := range c.Verbs {
				want = append(want, name+" "+v.Name)
			}
			got := slices.Compact(synopsisPaths(help, len(path)+1))
			if !slices.Equal(got, want) {
				t.Errorf("help names %q, want %q", got, want)
			}

			synopses := c.help()
			if !strings.HasPrefix(help, synopses) {
				t.Errorf("help = %q, want it to start with %q", help, synopses)
			}
			// A flag that comes first hides neither the help nor, with a default
			// verb, the other verbs.
			if got := helpOf(t, c, append(slices.Clone(path), "-c", "none.yaml", "--help")...); got != help {
				t.Errorf("with -c first: %q, want %q", got, help)
			}

			var verbs []string
			for _, v := range c.Verbs {
				verbs = append(verbs, v.Name)
			}
			unknown := "unknown verb for " + name + ": want " + strings.Join(verbs, ", ")
			wantVerbError(t, path, []string{"admin.password_hash=" + testHash}, unknown, synopses)
			wantVerbError(t, path, []string{"foo", "--help"}, unknown, synopses)
			if c.DefaultVerb == "" {
				wantVerbError(t, path, nil, "missing verb for "+name, synopses)
			}
		})
	})
}

// wantVerbError compares the whole output, so an argument that is repeated
// fails.
func wantVerbError(t *testing.T, path, rest []string, msg, synopses string) {
	t.Helper()
	args := slices.Concat(path, rest)
	name := strings.Join(path, " ")
	code, out, errOut := runCLI(args...)
	if want := "freesbc " + name + ": " + msg + "\n\n" + synopses; code != ExitUsage || out != "" || errOut != want {
		t.Errorf("%q: exit %d, stdout=%q stderr=%q, want %q", args, code, out, errOut, want)
	}
	code, out, errOut = runCLI(append(args, "--json")...)
	env := parseJSONLine(t, out)
	if code != ExitUsage || errOut != "" || env.Command != name || len(env.Result) != 0 ||
		len(env.Errors) != 1 || env.Errors[0].Code != app.CodeUsage || env.Errors[0].Message != msg {
		t.Errorf("%q --json: exit %d, stdout=%q stderr=%q", args, code, out, errOut)
	}
}
