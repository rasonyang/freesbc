package app

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/freesbc/freesbc/internal/yamledit"
)

// hunk is one changed range between two files: old lines [a0,a1) became new
// lines [b0,b1), counted from 0.
type hunk struct{ a0, a1, b0, b1 int }

func splitLines(src []byte) []string {
	if len(src) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(src), "\n"), "\n")
}

// diffLines returns the changed ranges from a to b (Myers, "An O(ND)
// Difference Algorithm"). An edit changes a few lines, so it stays cheap for
// a file of any length.
func diffLines(a, b []string) []hunk {
	n, m := len(a), len(b)
	// furthest[k+off] is the furthest old line reached on diagonal k = x-y;
	// trace keeps it as it was before each step, to walk back.
	off := n + m + 1
	furthest := make([]int, 2*off+1)
	var trace [][]int
	down := func(v []int, k, d int) bool {
		return k == -d || (k != d && v[k-1+off] < v[k+1+off])
	}
search:
	for d := 0; ; d++ {
		trace = append(trace, append([]int(nil), furthest[off-d-1:off+d+2]...))
		for k := -d; k <= d; k += 2 {
			x := furthest[k-1+off] + 1
			if down(furthest, k, d) {
				x = furthest[k+1+off]
			}
			for x < n && x-k < m && a[x] == b[x-k] {
				x++
			}
			furthest[k+off] = x
			if x >= n && x-k >= m {
				break search
			}
		}
	}

	var hunks []hunk
	x, y := n, m
	for d := len(trace) - 1; d > 0; d-- {
		off = d + 1 // of the slice of furthest kept for step d
		k := x - y
		prev := k - 1
		if down(trace[d], k, d) {
			prev = k + 1
		}
		px := trace[d][prev+off]
		py := px - prev
		// The step from (px,py) is one insertion or one deletion, then equal
		// lines up to (x,y).
		h := hunk{a0: px, a1: px, b0: py, b1: py + 1}
		if prev == k-1 {
			h = hunk{a0: px, a1: px + 1, b0: py, b1: py}
		}
		if len(hunks) > 0 && hunks[0].a0 == h.a1 && hunks[0].b0 == h.b1 {
			hunks[0].a0, hunks[0].b0 = h.a0, h.b0
		} else {
			hunks = append([]hunk{h}, hunks...)
		}
		x, y = px, py
	}
	return hunks
}

// oldLine maps a 1-based line of the new file to the same line of the old
// one, or 0 when the edit wrote that line.
func oldLine(hunks []hunk, line int) int {
	shift := 0
	for _, h := range hunks {
		if line <= h.b0 {
			break
		}
		if line <= h.b1 {
			return 0
		}
		shift = h.a1 - h.b1
	}
	return line + shift
}

// renderDiff writes the changed ranges as text with every admin password hash
// masked. Masking comes after the comparison, so a changed hash still shows
// as a change.
func renderDiff(hunks []hunk, oldSrc, newSrc []byte) string {
	a, b := maskedLines(oldSrc), maskedLines(newSrc)
	var out strings.Builder
	for _, h := range hunks {
		fmt.Fprintf(&out, "@@ line %d\n", h.a0+1)
		for _, l := range a[h.a0:h.a1] {
			out.WriteString("-" + l + "\n")
		}
		for _, l := range b[h.b0:h.b1] {
			out.WriteString("+" + l + "\n")
		}
	}
	return out.String()
}

const (
	passwordHashKey = "admin.password_hash"
	secretMask      = "***"
)

// plainWord is one word of a plain YAML value that can hold a ${VAR}.
const plainWord = `(?:\$\{[^}]*\}|[^\s,}#])(?:\$\{[^}]*\}|[^\s,}])*`

var (
	passwordHashPath = yamledit.KeyPath("admin", "password_hash")

	// bcryptText matches a bcrypt hash wherever it stands, also in a comment
	// or on the command line. It stops at a backslash, so masking quoted text
	// breaks no escape.
	bcryptText = regexp.MustCompile(`\$2[a-z]?\$[^\s"',}\]\\]*`)
	// passwordHashComment matches a password_hash value in a comment, where
	// nothing says how far it goes: to the end of the line.
	passwordHashComment = regexp.MustCompile(`((?:^|\s)#.*?password_hash["']?\s*:\s*)\S.*`)
	// passwordHashText matches a password_hash value on the key's own line,
	// where the key is not at its place in the schema. A plain value can hold
	// spaces; it ends at a comment or at the next item of a flow mapping.
	passwordHashText = regexp.MustCompile(`(password_hash["']?\s*:\s*)("[^"]*"|'[^']*'|` + plainWord + `(?:\s+` + plainWord + `)*)`)
)

func maskHashes(s string) string { return bcryptText.ReplaceAllLiteralString(s, secretMask) }

// maskedLines splits src into lines that show no admin password hash.
func maskedLines(src []byte) []string {
	masked := src
	if loc, err := yamledit.Locate(src, passwordHashPath); err == nil {
		if text, err := yamledit.Get(src, passwordHashPath); err == nil && text != "" {
			// The value can be plain, quoted, in a flow mapping or on lines of
			// its own, so it is found by its text, after the key.
			start := 0
			for range loc.Line - 1 {
				start += bytes.IndexByte(src[start:], '\n') + 1
			}
			name := passwordHashPath[len(passwordHashPath)-1].Key
			start += len(string([]rune(string(src[start:]))[:loc.Column-1]))
			start += bytes.Index(src[start:], []byte(name)) + len(name)
			if i := bytes.Index(src[start:], []byte(text)); i >= 0 {
				start += i
				// One mask per line the value spans: the line count must stay.
				mask := secretMask + strings.Repeat("\n"+secretMask, strings.Count(text, "\n"))
				masked = append(append(append([]byte(nil), src[:start]...), mask...), src[start+len(text):]...)
			}
		}
	}
	lines := splitLines(masked)
	for i, l := range lines {
		l = passwordHashComment.ReplaceAllString(l, "${1}"+secretMask)
		l = passwordHashText.ReplaceAllString(l, "${1}"+secretMask)
		lines[i] = maskHashes(l)
	}
	return lines
}
