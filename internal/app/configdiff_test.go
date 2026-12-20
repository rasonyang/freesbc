package app

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// Applying the hunks to the old lines must give the new ones, and every line
// outside a hunk must map back to its equal in the old file.
func TestDiffLinesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		gen := func() []string {
			out := make([]string, rng.IntN(12))
			for i := range out {
				out[i] = string(rune('a' + rng.IntN(4)))
			}
			return out
		}
		a, b := gen(), gen()
		hunks := diffLines(a, b)
		var got []string
		at := 0
		for _, h := range hunks {
			if h.a0 < at || (h.a0 == h.a1 && h.b0 == h.b1) {
				t.Fatalf("%v -> %v: bad hunks %v", a, b, hunks)
			}
			got = append(append(got, a[at:h.a0]...), b[h.b0:h.b1]...)
			at = h.a1
		}
		got = append(got, a[at:]...)
		if !slices.Equal(got, b) {
			t.Fatalf("%v -> %v: hunks %v give %v", a, b, hunks, got)
		}
		for i := range b {
			if l := oldLine(hunks, i+1); l != 0 && a[l-1] != b[i] {
				t.Fatalf("%v -> %v: new line %d maps to old line %d", a, b, i+1, l)
			}
		}
	}
}

func TestMaskedLinesPlainText(t *testing.T) {
	for line, want := range map[string]string{
		`# old password_hash: my secret pw`:                   `# old password_hash: ***`,
		`#password_hash: "my" secret, pw`:                     `#password_hash: ***`,
		`ban: 1h # password_hash: a b, password_hash: c`:      `ban: 1h # password_hash: ***`,
		`password_hash: my secret pw # kept`:                  `password_hash: *** # kept`,
		`password_hash: ${A} b#c # kept`:                      `password_hash: *** # kept`,
		`{ password_hash: my secret pw, pprof: true } # kept`: `{ password_hash: ***, pprof: true } # kept`,
		`password_hash: # kept`:                               `password_hash: # kept`,
	} {
		if got := maskedLines([]byte("edge:\n  " + line + "\n"))[1]; got != "  "+want {
			t.Errorf("%s\n got %s\nwant   %s", line, got, want)
		}
	}
	// At its own place the value is found by the parser, and its comment stays.
	src := "admin:\n  password_hash: my secret, pw # kept\n"
	if got := maskedLines([]byte(src))[1]; got != "  password_hash: *** # kept" {
		t.Errorf("got %s", got)
	}
}

func TestRenderDiffMasksPasswordHash(t *testing.T) {
	const hash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	const other = "$2b$12$zzzzzzzzzzzzzzzzzzzzzzABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	for name, form := range map[string]string{
		"plain":             "admin:\n  password_hash: %s # x\n",
		"double quoted":     "admin:\n  password_hash: \"%s\"\n",
		"single quoted":     "admin:\n  password_hash: '%s'\n",
		"flow mapping":      "admin: { listen: 127.0.0.1:8080, password_hash: \"%s\", pprof: true }\n",
		"continuation line": "admin:\n  password_hash:\n    %s\n",
		"block scalar":      "admin:\n  password_hash: |\n    %s\n",
		"comment":           "# old hash %s\n",
		"commented out":     "# admin:\n#   password_hash: \"%s\"\n",
		"wrong section":     "edge:\n  password_hash: %s\n",
	} {
		// The second pair is not a bcrypt hash, so only its place tells.
		for _, secrets := range [][2]string{{hash, other}, {"hunter2", "hunter3"}} {
			if name == "comment" && secrets[0] != hash {
				continue
			}
			before := []byte("public: { ip: 203.0.113.7 }\n" + fmt.Sprintf(form, secrets[0]))
			after := []byte("public: { ip: 203.0.113.7 }\n" + fmt.Sprintf(form, secrets[1]))
			if name == "continuation line" || name == "block scalar" {
				after = append([]byte("# a line above\n"), after...)
			}
			diff := renderDiff(diffLines(splitLines(before), splitLines(after)), before, after)
			if strings.Contains(diff, secrets[0]) || strings.Contains(diff, secrets[1]) {
				t.Errorf("%s: the diff shows the secret:\n%s", name, diff)
			}
			if strings.Count(diff, secretMask) < 2 {
				t.Errorf("%s: the diff hides that the value changed:\n%s", name, diff)
			}
		}
	}
}
