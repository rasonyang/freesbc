package yamledit

import (
	"errors"
	"testing"
)

func assertRefusal(t *testing.T, err error, wantSentinel error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v", wantSentinel)
	}
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("got error %v, want errors.Is(_, %v)", err, wantSentinel)
	}
	var ref *RefusalError
	if !errors.As(err, &ref) {
		t.Fatalf("error %T (%v) is not *RefusalError", err, err)
	}
}

func TestRefusalMultiDocument(t *testing.T) {
	src := []byte("a: 1\n---\nb: 2\n")

	_, err := Apply(src, Set(KeyPath("a"), IntValue(2)))
	assertRefusal(t, err, ErrMultiDocument)

	_, err = Locate(src, KeyPath("a"))
	assertRefusal(t, err, ErrMultiDocument)

	_, err = LocateLabel(src, "a")
	assertRefusal(t, err, ErrMultiDocument)

	_, err = Get(src, KeyPath("a"))
	assertRefusal(t, err, ErrMultiDocument)
}

func TestRefusalAnchorOnPath(t *testing.T) {
	t.Run("anchor_on_target_scalar", func(t *testing.T) {
		src := []byte("a: &anc 1\nb: 2\n")
		_, err := Apply(src, Set(KeyPath("a"), IntValue(3)))
		assertRefusal(t, err, ErrAnchor)

		// Unrelated sibling succeeds.
		out, err := Apply(src, Set(KeyPath("b"), IntValue(4)))
		if err != nil {
			t.Fatalf("unrelated sibling failed: %v", err)
		}
		if string(out) != "a: &anc 1\nb: 4\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("anchor_on_ancestor_mapping", func(t *testing.T) {
		src := []byte("edge: &e\n  srtp: optional\n")
		_, err := Apply(src, Set(KeyPath("edge", "srtp"), StringValue("required")))
		assertRefusal(t, err, ErrAnchor)
	})

	t.Run("anchor_inside_deleted_subtree", func(t *testing.T) {
		src := []byte("a:\n  x: &anc 1\nb: 2\n")
		_, err := Apply(src, Delete(KeyPath("a")))
		assertRefusal(t, err, ErrAnchor)
	})
}

func TestRefusalAliasOnPath(t *testing.T) {
	src := []byte("base: &b\n  k: 1\nref: *b\nother: 2\n")

	_, err := Apply(src, Set(KeyPath("ref"), IntValue(9)))
	assertRefusal(t, err, ErrAlias)

	_, err = Apply(src, Set(KeyPath("ref", "k"), IntValue(9)))
	assertRefusal(t, err, ErrAlias)

	_, err = Apply(src, Delete(KeyPath("ref")))
	assertRefusal(t, err, ErrAlias)

	// Unrelated sibling succeeds.
	out, err := Apply(src, Set(KeyPath("other"), IntValue(3)))
	if err != nil {
		t.Fatalf("unrelated sibling failed: %v", err)
	}
	if string(out) != "base: &b\n  k: 1\nref: *b\nother: 3\n" {
		t.Fatalf("got %q", out)
	}
}

func TestRefusalMergeKeyOnPath(t *testing.T) {
	src := []byte("base: &b\n  k: 1\nsub:\n  <<: *b\n  x: 2\nother: 3\n")

	_, err := Apply(src, Set(KeyPath("sub", "x"), IntValue(9)))
	assertRefusal(t, err, ErrMergeKey)

	_, err = Apply(src, Set(KeyPath("sub", "newkey"), IntValue(9)))
	assertRefusal(t, err, ErrMergeKey)

	_, err = Apply(src, Delete(KeyPath("sub")))
	assertRefusal(t, err, ErrMergeKey)

	_, err = Locate(src, KeyPath("sub", "x"))
	assertRefusal(t, err, ErrMergeKey)

	// Unrelated sibling succeeds.
	out, err := Apply(src, Set(KeyPath("other"), IntValue(4)))
	if err != nil {
		t.Fatalf("unrelated sibling failed: %v", err)
	}
	if string(out) != "base: &b\n  k: 1\nsub:\n  <<: *b\n  x: 2\nother: 4\n" {
		t.Fatalf("got %q", out)
	}
}

func TestRefusalPathThroughScalar(t *testing.T) {
	src := []byte("edge:\n  srtp: optional\n  empty:\n")

	_, err := Apply(src, Set(KeyPath("edge", "srtp", "mode"), StringValue("on")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Apply(src, Delete(KeyPath("edge", "srtp", "mode")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Apply(src, Set(KeyPath("edge", "empty", "nested"), StringValue("x")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Locate(src, KeyPath("edge", "srtp", "mode"))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Get(src, KeyPath("edge", "srtp", "mode"))
	assertRefusal(t, err, ErrPathThroughScalar)
}

func TestRefusalBlockScalarTarget(t *testing.T) {
	src := []byte("" +
		"lit: |\n" +
		"  hello\n" +
		"  world\n" +
		"fold: >\n" +
		"  hello\n" +
		"  world\n" +
		"plain: ok\n")

	_, err := Apply(src, Set(KeyPath("lit"), StringValue("new")))
	assertRefusal(t, err, ErrBlockScalar)

	_, err = Apply(src, Delete(KeyPath("lit")))
	assertRefusal(t, err, ErrBlockScalar)

	_, err = Apply(src, Set(KeyPath("fold"), StringValue("new")))
	assertRefusal(t, err, ErrBlockScalar)

	_, err = Apply(src, Delete(KeyPath("fold")))
	assertRefusal(t, err, ErrBlockScalar)

	_, err = Apply(src, ListAppend(KeyPath("lit"), String("x")))
	assertRefusal(t, err, ErrBlockScalar)

	// Unrelated sibling in the same mapping succeeds, and adding a new key
	// after a block scalar works too.
	out, err := Apply(src, Set(KeyPath("plain"), StringValue("changed")))
	if err != nil {
		t.Fatalf("unrelated sibling failed: %v", err)
	}
	if string(out) != "lit: |\n  hello\n  world\nfold: >\n  hello\n  world\nplain: changed\n" {
		t.Fatalf("got %q", out)
	}

	// Sibling added after a trailing block scalar.
	srcTail := []byte("parent:\n  lit: |\n    line1\n    line2\n")
	out2, err := Apply(srcTail, Set(KeyPath("parent", "next"), IntValue(1)))
	if err != nil {
		t.Fatalf("add after block scalar failed: %v", err)
	}
	wantTail := "parent:\n  lit: |\n    line1\n    line2\n  next: 1\n"
	if string(out2) != wantTail {
		t.Fatalf("got:\n%s\nwant:\n%s", out2, wantTail)
	}
}

func TestRefusalTabInIndentation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		src      string
		wantLine int
		wantCol  int
	}{
		{"leading_tab", "edge:\n\tsrtp: optional\n", 2, 1},
		{"space_then_tab", "edge:\n \tsrtp: optional\n", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Apply([]byte(tc.src), Set(KeyPath("edge", "srtp"), StringValue("off")))
			assertRefusal(t, err, ErrTabIndentation)
			var ref *RefusalError
			errors.As(err, &ref)
			if ref.Line != tc.wantLine || ref.Column != tc.wantCol {
				t.Fatalf("got line=%d col=%d, want line=%d col=%d", ref.Line, ref.Column, tc.wantLine, tc.wantCol)
			}
		})
	}

	// Tabs inside comments or quoted strings are NOT indentation and must succeed.
	valid := []byte("a: \"hello\tworld\" # comment\twith\ttabs\nb: 1\n")
	out, err := Apply(valid, Set(KeyPath("b"), IntValue(2)))
	if err != nil {
		t.Fatalf("tab in comment/string refused: %v", err)
	}
	if string(out) != "a: \"hello\tworld\" # comment\twith\ttabs\nb: 2\n" {
		t.Fatalf("got %q", out)
	}
}
