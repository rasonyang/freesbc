package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// `freesbc skill` prints exactly the embedded SKILL.md, whose frontmatter
// carries the name and description an agent loads it by.
func TestSkillPrintsEmbeddedFile(t *testing.T) {
	disk, err := os.ReadFile("SKILL.md")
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
