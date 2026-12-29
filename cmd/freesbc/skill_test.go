package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// `freesbc skill` prints exactly the embedded SKILL.md, whose frontmatter
// carries the name and description an agent loads it by.
func TestSkillPrintsEmbeddedFile(t *testing.T) {
	disk, err := os.ReadFile("skill/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := skillCmd(nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr=%q", code, errb.String())
	}
	if !bytes.Equal(out.Bytes(), disk) {
		t.Fatal("skill output differs from SKILL.md on disk")
	}
	if errb.Len() != 0 {
		t.Errorf("stderr = %q, want empty", errb.String())
	}
	s := string(disk)
	front, _, ok := strings.Cut(strings.TrimPrefix(s, "---\n"), "\n---\n")
	if !strings.HasPrefix(s, "---\n") || !ok {
		t.Fatal("SKILL.md has no YAML frontmatter")
	}
	var hasName, hasDesc bool
	for _, l := range strings.Split(front, "\n") {
		hasName = hasName || l == "name: freesbc"
		hasDesc = hasDesc || (strings.HasPrefix(l, "description: ") && len(l) > len("description: "))
	}
	if !hasName || !hasDesc {
		t.Errorf("frontmatter needs name: freesbc and a description, got %q", front)
	}
}

func TestDocumentedCommandLines(t *testing.T) {
	flags := map[string]map[string]bool{}
	for _, doc := range []string{"skill/SKILL.md", "../../docs/cli.md", "../../docs/agent-install.md"} {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		lines := commandLines(string(b))
		if len(lines) == 0 {
			t.Errorf("%s: no freesbc command line in a fenced block", doc)
		}
		for _, l := range lines {
			if err := resolveCommandLine(l, flags); err != nil {
				t.Errorf("%s: %q: %v", doc, strings.Join(l, " "), err)
			}
		}
	}
}

// commandLines returns the words after "freesbc" of every command line in a
// fenced block: one whose first word, after an optional sudo, sudo -u USER or
// path prefix, is freesbc. A trailing backslash continues a line.
func commandLines(doc string) [][]string {
	var out [][]string
	fenced, pending := false, ""
	for _, l := range strings.Split(doc, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "```") {
			fenced, pending = !fenced, ""
			continue
		}
		if !fenced {
			continue
		}
		if head, ok := strings.CutSuffix(l, `\`); ok {
			pending += head + " "
			continue
		}
		words := strings.Fields(pending + l)
		pending = ""
		if len(words) > 0 && words[0] == "sudo" {
			words = words[1:]
			if len(words) > 1 && words[0] == "-u" {
				words = words[2:]
			}
		}
		if len(words) > 0 && path.Base(words[0]) == "freesbc" {
			out = append(out, words[1:])
		}
	}
	return out
}

// resolveCommandLine checks the command, the verb and every flag of one line
// against the command table. It reads the synopsis notation of docs/cli.md
// too: [optional], a|b and word... . flags caches each command's flag set.
func resolveCommandLine(words []string, flags map[string]map[string]bool) error {
	// Cut a comment or a shell operator. Inside brackets | means "or".
	depth := 0
	for i, w := range words {
		if depth == 0 && (strings.HasPrefix(w, "#") || strings.HasPrefix(w, ">") || w == "|" || w == "&&" || w == ";") {
			words = words[:i]
			break
		}
		depth += strings.Count(w, "[") - strings.Count(w, "]")
		// A group that is neither a flag, a choice nor a placeholder is prose.
		if g := strings.Trim(w, "[]"); strings.HasPrefix(w, "[") && !strings.HasPrefix(g, "-") &&
			!strings.Contains(g, "|") && g != strings.ToUpper(g) {
			return fmt.Errorf("unreadable synopsis at %q", w)
		}
	}
	if len(words) == 0 {
		return errors.New("no command")
	}
	cmd := findCommand(registeredCommands, words[0])
	if cmd == nil {
		return fmt.Errorf("no command %q", words[0])
	}
	return resolveVerbs(cmd, []string{words[0]}, words[1:], flags)
}

func resolveVerbs(cmd *command, at, rest []string, flags map[string]map[string]bool) error {
	if len(cmd.Verbs) > 0 {
		if len(rest) > 0 && !strings.HasPrefix(strings.TrimLeft(rest[0], "["), "-") {
			for _, name := range strings.Split(strings.Trim(rest[0], "[]"), "|") {
				v := findCommand(cmd.Verbs, name)
				if v == nil {
					return fmt.Errorf("%q has no verb %q", strings.Join(at, " "), name)
				}
				if err := resolveVerbs(v, append(at[:len(at):len(at)], name), rest[1:], flags); err != nil {
					return err
				}
			}
			return nil
		}
		v := findCommand(cmd.Verbs, cmd.DefaultVerb)
		if v == nil {
			return fmt.Errorf("%q needs a verb", strings.Join(at, " "))
		}
		return resolveVerbs(v, append(at[:len(at):len(at)], v.Name), rest, flags)
	}
	name := strings.Join(at, " ")
	known, ok := flags[name]
	if !ok {
		known = commandFlags(cmd, at)
		flags[name] = known
	}
	for _, w := range rest {
		w = strings.Trim(w, "[]")
		if !strings.HasPrefix(w, "-") {
			continue
		}
		f, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
		if f != "h" && f != "help" && !known[f] {
			return fmt.Errorf("%q has no flag %q", name, w)
		}
	}
	return nil
}

// commandFlags asks the command itself: flags are registered inside Run, and
// -h prints them without doing anything else.
func commandFlags(cmd *command, at []string) map[string]bool {
	args := append(at[:len(at):len(at)], "-h")
	if cmd.AllowJSON {
		args = append(args, "--json")
	}
	var out, errw bytes.Buffer
	dispatch(args, strings.NewReader(""), &out, &errw)
	usage := errw.String()
	var env struct {
		Result struct {
			Usage string `json:"usage"`
		} `json:"result"`
	}
	if json.Unmarshal(out.Bytes(), &env) == nil {
		usage = env.Result.Usage
	}
	known := map[string]bool{}
	for _, m := range usageFlag.FindAllStringSubmatch(usage, -1) {
		known[m[1]] = true
	}
	return known
}

var usageFlag = regexp.MustCompile(`(?m)^  -([a-z0-9-]+)`)

// Every page and section the skill names is one `freesbc docs` prints: in a
// command line, as "SECTION" in `PAGE.md`, or as `PAGE.md` alone.
func TestSkillDocsCitations(t *testing.T) {
	b, err := os.ReadFile("skill/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	runDocs := func(args ...string) {
		if code, _, errOut := runCLI(append([]string{"docs"}, args...)...); code != 0 {
			t.Errorf("SKILL.md: freesbc docs %q: exit %d\n%s", args, code, errOut)
		}
	}
	commands := regexp.MustCompile(`(?m)freesbc docs ([^\s`+"`"+`]+)(?: +([^`+"`"+`\n]+))?`).FindAllStringSubmatch(string(b), -1)
	sections := regexp.MustCompile("\"([^\"\n]+)\" in `([^`\n]+\\.md)`").FindAllStringSubmatch(string(b), -1)
	pages := regexp.MustCompile("`([^`\\s]+\\.md)`").FindAllStringSubmatch(string(b), -1)
	if len(commands) == 0 || len(sections) == 0 || len(pages) < len(sections) {
		t.Fatalf("found %d commands, %d sections, %d pages", len(commands), len(sections), len(pages))
	}
	for _, m := range commands {
		if m[1] == "PAGE" {
			continue
		}
		if m[2] == "" {
			runDocs(m[1])
			continue
		}
		section, err := strconv.Unquote(m[2])
		if err != nil {
			t.Errorf("SKILL.md: %q: want one section in double quotes", m[0])
			continue
		}
		runDocs(m[1], section)
	}
	for _, m := range sections {
		runDocs(m[2], m[1])
	}
	for _, m := range pages {
		runDocs(m[1])
	}
}

func TestSkillExitCodesMatchTable(t *testing.T) {
	b, err := os.ReadFile("skill/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	code := regexp.MustCompile("`([a-z_]+)`")
	for _, l := range strings.Split(string(b), "\n") {
		cells := strings.Split(l, "|")
		if len(cells) < 4 {
			continue
		}
		exit, err := strconv.Atoi(strings.TrimSpace(cells[1]))
		if err != nil {
			continue
		}
		for _, m := range code.FindAllStringSubmatch(cells[2], -1) {
			if _, seen := got[m[1]]; seen {
				t.Errorf("SKILL.md exit table lists %s twice", m[1])
			}
			got[m[1]] = exit
		}
	}
	if !maps.Equal(got, codeExitTable) {
		t.Errorf("SKILL.md exit table = %v\ncodeExitTable = %v", got, codeExitTable)
	}
}

func TestSkillExtraArgumentIsUsageError(t *testing.T) {
	for _, args := range [][]string{{"skill", "extra"}, {"skill", "-c", "x.yaml"}} {
		if code := run(args); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
	}
	if code := run([]string{"skill", "--help"}); code != 0 {
		t.Errorf("skill --help = %d, want 0", code)
	}
}
