package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/freesbc/freesbc/internal/app"
)

// docPageNames are the pages in docs/ but the two for contributors, so a new
// page that is not embedded fails the test.
func docPageNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		if name := strings.TrimSuffix(filepath.Base(f), ".md"); name != "design" && name != "performance" {
			names = append(names, name)
		}
	}
	return names
}

// diskHeading is a heading found by the test's own scan of the file in docs/.
type diskHeading struct {
	level, off int
	text       string
}

func diskHeadings(text string) []diskHeading {
	var out []diskHeading
	fenced, off := false, 0
	for _, l := range strings.SplitAfter(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fenced = !fenced
		} else if m := regexp.MustCompile(`^(#{1,6}) (.+)\n?$`).FindStringSubmatch(l); m != nil && !fenced {
			out = append(out, diskHeading{len(m[1]), off, m[2]})
		}
		off += len(l)
	}
	return out
}

func readDoc(t *testing.T, page string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", page+".md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDocsPrintsEverySection(t *testing.T) {
	code, list, errOut := runCLI("docs")
	if code != 0 || errOut != "" {
		t.Fatalf("docs: exit %d, stderr=%q", code, errOut)
	}
	var names []string
	for _, l := range strings.Split(strings.TrimSpace(list), "\n") {
		names = append(names, strings.Fields(l)[0])
	}
	want := docPageNames(t)
	if !slices.Equal(names, want) {
		t.Errorf("pages = %q, want %q", names, want)
	}

	for _, page := range want {
		text := readDoc(t, page)
		hs := diskHeadings(text)
		if len(hs) < 2 || hs[0].level != 1 {
			t.Fatalf("%s.md: want a title and at least one section, got %v", page, hs)
		}
		code, out, _ := runCLI("docs", page)
		if code != 0 || !strings.HasPrefix(out, text[:hs[1].off]) {
			t.Errorf("docs %s: exit %d, or the text above the first section is missing", page, code)
		}
		if strings.Contains(out, text[hs[1].off:]) {
			t.Errorf("docs %s printed the whole page", page)
		}
		if _, out2, _ := runCLI("docs", page+".md"); out2 != out {
			t.Errorf("docs %s.md differs from docs %s", page, page)
		}
		var listed []string
		for _, l := range strings.Split(out[hs[1].off:], "\n") {
			if _, h, ok := strings.Cut(l, "  #"); ok {
				listed = append(listed, "#"+h)
			}
		}
		if len(listed) != len(hs)-1 {
			t.Fatalf("docs %s lists %d sections, the file has %d", page, len(listed), len(hs)-1)
		}
		for i, h := range hs[1:] {
			end := len(text)
			for _, next := range hs[i+2:] {
				if next.level <= h.level {
					end = next.off
					break
				}
			}
			want := text[h.off:end]
			// As in the file, and as copied from the list.
			for _, query := range []string{h.text, listed[i], strings.TrimLeft(listed[i], "# ")} {
				code, got, errOut := runCLI("docs", page, query)
				if code != 0 || got != want || errOut != "" {
					t.Errorf("docs %s %q: exit %d, %d bytes, want %d; stderr=%q", page, query, code, len(got), len(want), errOut)
				}
			}
		}
		if code, out, _ := runCLI("docs", page, hs[0].text); code != ExitUsage || out != "" {
			t.Errorf("docs %s %q (the title): exit %d, %d bytes on stdout", page, hs[0].text, code, len(out))
		}
	}
}

func TestParseDocFences(t *testing.T) {
	const a = "## A `x`\n\n```sh\n# no heading\n## nor this\n```\n\n- item\n\n  ~~~\n## x\n```\n  ~~~\n\n### A1\ntext\n"
	const b = "## B\n````\n```\n## still inside\n````\n``` inline ```\n"
	p := parseDoc("# Title\n\nintro\n" + a + b)
	if p.Title != "Title" || p.intro != "# Title\n\nintro\n" {
		t.Errorf("title %q, intro %q", p.Title, p.intro)
	}
	want := []docSection{
		{2, "A x", len(a), a},
		{3, "A1", len("### A1\ntext\n"), "### A1\ntext\n"},
		{2, "B", len(b), b},
	}
	if !slices.Equal(p.sections, want) {
		t.Errorf("sections = %+v\nwant %+v", p.sections, want)
	}
}

func TestDocsMatching(t *testing.T) {
	for _, tc := range []struct {
		page, query string
		want        []string // one: that section; several: the error lists them
	}{
		{"config", "SHIELD", []string{"shield"}},
		{"config", "edge", []string{"edge"}}, // exact, beside edge.switch and others
		{"config", "edge.switch", []string{"edge.switch"}},
		{"config", "edge.sw", []string{"edge.switch", "edge.switch_drain", "edge.switch_carrier_port"}},
		{"cli", "--apply: IS the change", []string{"--apply: is the change live"}},
		{"cli", "freesbc  diag", []string{"freesbc diag"}},
		{"edge", "multiple switches", []string{"Multiple switches (edge.switch)"}},
	} {
		code, out, _ := runCLI("docs", tc.page, tc.query, "--json")
		env := parseJSONLine(t, out)
		var res struct {
			docsSectionResult
			Sections []docSection `json:"sections"`
		}
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatal(err)
		}
		if len(tc.want) == 1 {
			if code != 0 || res.Heading != tc.want[0] || res.Text == "" {
				t.Errorf("docs %s %q: exit %d, heading %q, want %q", tc.page, tc.query, code, res.Heading, tc.want[0])
			}
			continue
		}
		var got []string
		for _, s := range res.Sections {
			got = append(got, s.Heading)
		}
		if code != ExitUsage || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeUsage || res.Text != "" || !slices.Equal(got, tc.want) {
			t.Errorf("docs %s %q: exit %d, errors %v, sections %q, want %q", tc.page, tc.query, code, env.Errors, got, tc.want)
		}
		code, out, errOut := runCLI("docs", tc.page, tc.query)
		if code != ExitUsage || out != "" || strings.Count(errOut, "\n") != 2+len(tc.want) {
			t.Errorf("docs %s %q: exit %d, stdout=%q, stderr=%q", tc.page, tc.query, code, out, errOut)
		}
	}
}

func TestDocsErrorsListWhatExists(t *testing.T) {
	for _, tc := range []struct {
		args []string
		list string // the command whose list the error repeats
	}{
		{[]string{"nosuch"}, "docs"},
		{[]string{"design"}, "docs"},
		{[]string{"homer", "nosuch"}, "docs homer"},
		{[]string{"homer", ""}, "docs homer"},
	} {
		args := append([]string{"docs"}, tc.args...)
		_, list, _ := runCLI(strings.Fields(tc.list)...)
		if i := strings.Index(list, "BYTES"); i > 0 {
			list = list[i:]
		}
		code, out, errOut := runCLI(args...)
		if code != ExitUsage || out != "" || !strings.HasSuffix(errOut, list) {
			t.Errorf("%q: exit %d, stdout=%q, stderr=%q", args, code, out, errOut)
		}

		_, out, _ = runCLI(append(strings.Fields(tc.list), "--json")...)
		var want, got map[string]any
		if err := json.Unmarshal(parseJSONLine(t, out).Result, &want); err != nil {
			t.Fatal(err)
		}
		delete(want, "intro")
		code, out, _ = runCLI(append(args, "--json")...)
		env := parseJSONLine(t, out)
		if err := json.Unmarshal(env.Result, &got); err != nil {
			t.Fatal(err)
		}
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(got)
		if code != ExitUsage || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeUsage || string(gotJSON) != string(wantJSON) {
			t.Errorf("%q --json: exit %d, errors %v, result %s, want %s", args, code, env.Errors, gotJSON, wantJSON)
		}
	}
	for _, args := range [][]string{{"docs", "-c", "x.yaml"}, {"docs", "homer", "HEP", "fields"}} {
		if code, out, _ := runCLI(args...); code != ExitUsage || out != "" {
			t.Errorf("%q: exit %d, stdout=%q", args, code, out)
		}
	}
}
