package main

import (
	"fmt"
	"io"
	"io/fs"
	"strings"
	"text/tabwriter"

	"github.com/freesbc/freesbc/docs"
	"github.com/freesbc/freesbc/internal/app"
)

func init() {
	registerCommand(&command{
		Name:  "docs",
		Order: 55,
		Usage: "  freesbc docs [PAGE [SECTION]]     print the docs of this build: the pages, the headings of\n" +
			"                                    one page, or one section (part of its heading is enough)\n",
		AllowJSON: true,
		Run:       docsCmd,
	})
}

type docPage struct {
	Page  string `json:"page"`
	Title string `json:"title"`

	intro    string // the text above the first section, title included
	sections []docSection
}

// docSection is a heading of level 2 or deeper and the text up to the next
// heading of the same or a higher level.
type docSection struct {
	Level   int    `json:"level"`
	Heading string `json:"heading"` // without backticks, which a shell would run
	Bytes   int    `json:"bytes"`

	text string
}

type docsPagesResult struct {
	Pages []docPage `json:"pages"`
}

type docsPageResult struct {
	Page     string       `json:"page"`
	Intro    string       `json:"intro,omitempty"`
	Sections []docSection `json:"sections"`
}

type docsSectionResult struct {
	Page    string `json:"page"`
	Heading string `json:"heading"`
	Text    string `json:"text"`
}

func docsCmd(ctx *cliCtx) int {
	// A heading can start with a dash. No flag of this command has a space in
	// it, so such an argument is a section; findSections ignores the "#".
	args := make([]string, len(ctx.Args))
	for i, a := range ctx.Args {
		if strings.HasPrefix(a, "-") && strings.Contains(a, " ") {
			a = "# " + a
		}
		args[i] = a
	}
	ctx.Args = args
	pos, exit, ok := ctx.parseFlags(ctx.newFlagSet())
	if !ok {
		return exit
	}
	if len(pos) > 2 {
		return ctx.usageError("want at most a PAGE and a SECTION", "put a section of several words in quotes")
	}
	pages, err := loadDocs(docs.Pages)
	if err != nil {
		return ctx.failed(err, nil, nil)
	}
	if len(pos) == 0 {
		return ctx.Out.ok(docsPagesResult{pages}, nil, func(w io.Writer) { writePages(w, pages) })
	}

	var page *docPage
	for i := range pages {
		if pages[i].Page == strings.TrimSuffix(pos[0], ".md") {
			page = &pages[i]
		}
	}
	if page == nil {
		return ctx.docsError("no such page; the pages are:", docsPagesResult{pages},
			func(w io.Writer) { writePages(w, pages) })
	}
	if len(pos) == 1 {
		res := docsPageResult{Page: page.Page, Intro: page.intro, Sections: page.sections}
		return ctx.Out.ok(res, nil, func(w io.Writer) {
			fmt.Fprint(w, page.intro)
			writeSections(w, page.sections)
		})
	}

	found := findSections(page.sections, pos[1])
	if len(found) == 1 {
		s := found[0]
		return ctx.Out.ok(docsSectionResult{page.Page, s.Heading, s.text}, nil, func(w io.Writer) {
			fmt.Fprint(w, s.text)
		})
	}
	msg := "several sections match:"
	if len(found) == 0 {
		msg, found = "no such section; the sections of this page are:", page.sections
	}
	return ctx.docsError(msg, docsPageResult{Page: page.Page, Sections: found},
		func(w io.Writer) { writeSections(w, found) })
}

// docsError is a usage error that lists what exists: in result with --json,
// else on stderr.
func (c *cliCtx) docsError(msg string, result any, list func(io.Writer)) int {
	errs := []app.Error{{Code: app.CodeUsage, Message: strings.TrimSuffix(msg, ":")}}
	return c.Out.fail(errs, result, nil, func(_, stderr io.Writer) {
		fmt.Fprintf(stderr, "freesbc docs: %s\n", msg)
		list(stderr)
	})
}

func writePages(w io.Writer, pages []docPage) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, p := range pages {
		fmt.Fprintf(tw, "%s\t%s\n", p.Page, p.Title)
	}
	_ = tw.Flush()
}

func writeSections(w io.Writer, sections []docSection) {
	fmt.Fprintln(w, "BYTES  SECTION")
	for _, s := range sections {
		fmt.Fprintf(w, "%5d  %s %s\n", s.Bytes, strings.Repeat("#", s.Level), s.Heading)
	}
}

func loadDocs(fsys fs.FS) ([]docPage, error) {
	names, err := fs.Glob(fsys, "*.md")
	if err != nil {
		return nil, err
	}
	pages := make([]docPage, 0, len(names))
	for _, name := range names {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		p := parseDoc(string(b))
		p.Page = strings.TrimSuffix(name, ".md")
		pages = append(pages, p)
	}
	return pages, nil
}

// parseDoc splits a page at its ATX headings. A "#" line inside a fenced code
// block is not one.
func parseDoc(text string) docPage {
	p := docPage{intro: text, sections: []docSection{}}
	var open []int // indexes of the sections the current line is in
	fence, off := "", 0
	closeFrom := func(level int) {
		for len(open) > 0 && p.sections[open[len(open)-1]].Level >= level {
			s := &p.sections[open[len(open)-1]]
			s.text = s.text[:len(s.text)-(len(text)-off)]
			s.Bytes = len(s.text)
			open = open[:len(open)-1]
		}
	}
	for line := range strings.Lines(text) {
		trimmed := strings.TrimSpace(line)
		run := fenceRun(trimmed)
		switch {
		case fence != "":
			if run == trimmed && strings.HasPrefix(run, fence) {
				fence = ""
			}
		case run != "":
			fence = run
		default:
			level := len(line) - len(strings.TrimLeft(line, "#"))
			if level < 1 || level > 6 || !strings.HasPrefix(line[level:], " ") {
				break
			}
			heading := strings.ReplaceAll(strings.TrimSpace(line[level:]), "`", "")
			closeFrom(level)
			if level == 1 {
				p.Title = heading
				break
			}
			if len(p.sections) == 0 {
				p.intro = text[:off]
			}
			open = append(open, len(p.sections))
			p.sections = append(p.sections, docSection{Level: level, Heading: heading, text: text[off:]})
		}
		off += len(line)
	}
	closeFrom(1)
	return p
}

// fenceRun is the run of three or more backticks or tildes that starts a
// fence line, or "". Backticks after the run make it inline code.
func fenceRun(line string) string {
	for _, c := range []string{"`", "~"} {
		rest := strings.TrimLeft(line, c)
		if n := len(line) - len(rest); n >= 3 && (c == "~" || !strings.Contains(rest, c)) {
			return line[:n]
		}
	}
	return ""
}

// findSections returns the sections whose heading is query, or else those
// whose heading contains it. Case, spacing, backticks and the leading "#"s of
// a copied heading line do not count.
func findSections(sections []docSection, query string) []docSection {
	norm := func(s string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " "))
	}
	q := norm(strings.TrimLeft(query, "# "))
	if q == "" {
		return nil
	}
	var exact, partial []docSection
	for _, s := range sections {
		switch h := norm(s.Heading); {
		case h == q:
			exact = append(exact, s)
		case strings.Contains(h, q):
			partial = append(partial, s)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return partial
}
