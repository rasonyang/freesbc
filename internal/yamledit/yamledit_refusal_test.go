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
	src := []byte("edge:\n  srtp: optional\n  explicit_null: null\n  tilde_null: ~\n")

	_, err := Apply(src, Set(KeyPath("edge", "srtp", "mode"), StringValue("on")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Apply(src, Delete(KeyPath("edge", "srtp", "mode")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Apply(src, Set(KeyPath("edge", "explicit_null", "nested"), StringValue("x")))
	assertRefusal(t, err, ErrPathThroughScalar)

	_, err = Apply(src, Set(KeyPath("edge", "tilde_null", "nested"), StringValue("x")))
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

	// Tabs inside comments, comment-only lines, block scalar bodies, or quoted
	// strings are NOT YAML indentation and must succeed.
	valid := []byte("a: \"hello\tworld\" # comment\twith\ttabs\n  \t# indented comment with tab\nlit: |\n  \tindented block text\nb: 1\n")
	if got, err := Get(valid, KeyPath("b")); err != nil || got != "1" {
		t.Fatalf("Get with tab in comment/block scalar: got=%q err=%v", got, err)
	}
	out, err := Apply(valid, Set(KeyPath("b"), IntValue(2)))
	if err != nil {
		t.Fatalf("tab in comment/string/block scalar refused: %v", err)
	}
	want := "a: \"hello\tworld\" # comment\twith\ttabs\n  \t# indented comment with tab\nlit: |\n  \tindented block text\nb: 2\n"
	if string(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestRefusalReviewCases(t *testing.T) {
	t.Run("delete_key_sharing_line_with_sequence_dash", func(t *testing.T) {
		src := []byte("carriers:\n  - name: a\n    addr: x\n")
		_, err := Apply(src, Delete(Path{Key("carriers"), Index(0), Key("name")}))
		assertRefusal(t, err, ErrUnsupportedShape)

		// Deleting a key on its own line inside the same item still works.
		out, err := Apply(src, Delete(Path{Key("carriers"), Index(0), Key("addr")}))
		if err != nil {
			t.Fatalf("delete addr: %v", err)
		}
		if string(out) != "carriers:\n  - name: a\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("delete_nested_sequence_item_sharing_line_with_dash", func(t *testing.T) {
		src := []byte("nested:\n  - - a\n    - b\n")
		_, err := Apply(src, Delete(Path{Key("nested"), Index(0), Index(0)}))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Apply(src, ListRemove(Path{Key("nested"), Index(0)}, String("a")))
		assertRefusal(t, err, ErrUnsupportedShape)

		// Removing the second item on its own line works.
		out, err := Apply(src, ListRemove(Path{Key("nested"), Index(0)}, String("b")))
		if err != nil {
			t.Fatalf("remove b: %v", err)
		}
		if string(out) != "nested:\n  - - a\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("replace_collection_or_non_scalar_sequence_item", func(t *testing.T) {
		src := []byte("list:\n  - [a, b]\n  - plain\n")
		_, err := Apply(src, Set(Path{Key("list"), Index(0)}, StringValue("x")))
		assertRefusal(t, err, ErrUnsupportedShape)

		// Replacing scalar sequence item with a list or mapping refuses with
		// ErrUnsupportedShape (not ErrInvalidYAML).
		_, err = Apply(src, Set(Path{Key("list"), Index(1)}, ListValue(String("x"))))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Apply(src, Set(Path{Key("list"), Index(1)}, MappingValue(Field{Key: "k", Value: String("v")})))
		assertRefusal(t, err, ErrUnsupportedShape)
	})

	t.Run("out_of_range_sequence_index_returns_not_found", func(t *testing.T) {
		src := []byte("list: [a, b]\n")
		_, err := Apply(src, Set(Path{Key("list"), Index(5)}, StringValue("x")))
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	})

	t.Run("tags_refused_in_block_flow_and_sequence", func(t *testing.T) {
		// Block scalar tag
		_, err := Apply([]byte("foo: !!str bar\n"), Set(KeyPath("foo"), StringValue("x")))
		assertRefusal(t, err, ErrTag)

		// Block mapping tag
		_, err = Apply([]byte("foo: !!map\n  a: 1\n"), Set(KeyPath("foo"), StringValue("x")))
		assertRefusal(t, err, ErrTag)

		// Tag inside flow mapping
		_, err = Apply([]byte("m: {foo: !!str bar, ok: 1}\n"), Set(KeyPath("m", "foo"), StringValue("x")))
		assertRefusal(t, err, ErrTag)

		// Tag on sequence item
		_, err = Apply([]byte("list:\n  - !!str bar\n"), Set(Path{Key("list"), Index(0)}, StringValue("x")))
		assertRefusal(t, err, ErrTag)

		// Unrelated tagged sibling does not block editing another key.
		out, err := Apply([]byte("foo: !!str bar\nok: 1\n"), Set(KeyPath("ok"), IntValue(2)))
		if err != nil {
			t.Fatalf("unrelated tagged sibling failed: %v", err)
		}
		if string(out) != "foo: !!str bar\nok: 2\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("document_end_marker_refused_on_top_level_append", func(t *testing.T) {
		src := []byte("a: 1\n...\n")
		_, err := Apply(src, Set(KeyPath("b"), StringValue("x")))
		assertRefusal(t, err, ErrDocumentEnd)

		// Editing an existing key before ... still works.
		out, err := Apply(src, Set(KeyPath("a"), IntValue(2)))
		if err != nil {
			t.Fatalf("edit before ...: %v", err)
		}
		if string(out) != "a: 2\n...\n" {
			t.Fatalf("got %q", out)
		}
	})

	t.Run("multiline_flow_sequence_with_comment_refused", func(t *testing.T) {
		src := []byte("switch: [\n  \"10.0.0.1:5060\", # primary\n  \"10.0.0.2:5060\"\n]\n")
		_, err := Apply(src, ListRemove(KeyPath("switch"), String("10.0.0.2:5060")))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Apply(src, ListAppend(KeyPath("switch"), String("10.0.0.3:5060")))
		assertRefusal(t, err, ErrUnsupportedShape)
	})
}

func TestRefusalReviewRound2(t *testing.T) {
	// Rows a through j from PR #447 review of 0520193: every one must return a
	// typed *RefusalError rather than a corrupted document.
	cases := []struct {
		name string
		src  string
		op   Op
	}{
		{"a_tab_before_scalar", "a:\t1\nb: 2\n", Set(KeyPath("a"), IntValue(5))},
		{"b_tab_in_flow_map", "b: {x:\t1, y: 2}\n", Set(KeyPath("b", "y"), IntValue(7))},
		{"c_tab_in_flow_list_remove", "b: [a,\tb]\n", ListRemove(KeyPath("b"), String("b"))},
		{"d_lone_cr_in_string", "a: \"x\ry\"\nb: 2\nc: 3\n", Set(KeyPath("b"), IntValue(9))},
		{"e_lone_cr_line_breaks", "a: 1\rb: 2\r", Set(KeyPath("a"), IntValue(5))},
		{"f_implicit_null_in_flow_map", "x: {a: , c: 1}\n", Set(KeyPath("x", "a", "b"), IntValue(1))},
		{"g_implicit_null_in_flow_seq_map", "s: [{a: }]\n", Set(Path{Key("s"), Index(0), Key("a"), Key("b")}, IntValue(1))},
		{"h_implicit_map_in_flow_list_append", "s: [a, x: 1]\n", ListAppend(KeyPath("s"), String("b"))},
		{"i_implicit_map_in_flow_list_delete", "s: [x: 1, b]\n", Delete(Path{Key("s"), Index(1)})},
		{"i_implicit_map_in_flow_list_remove", "s: [x: 1, b]\n", ListRemove(KeyPath("s"), String("b"))},
		{"j_invalid_utf8_scalar", "x: \"a\"\n", Set(KeyPath("x"), StringValue("a\xffb"))},
		{"j_invalid_utf8_list_append", "x: [a]\n", ListAppend(KeyPath("x"), String("a\xffb"))},
		{"j_invalid_utf8_key", "x: 1\n", Set(KeyPath("bad\xffkey"), IntValue(1))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Apply([]byte(tc.src), tc.op)
			assertRefusal(t, err, ErrUnsupportedShape)
			if out != nil {
				t.Fatalf("expected nil output on refusal, got %q", out)
			}
		})
	}

	// Tab AFTER target token (before trailing comment) must still succeed.
	t.Run("tab_before_trailing_comment_ok", func(t *testing.T) {
		src := []byte("a: 1 \t# c\n")
		out, err := Apply(src, Set(KeyPath("a"), IntValue(5)))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if string(out) != "a: 5 \t# c\n" {
			t.Fatalf("got %q, want %q", string(out), "a: 5 \t# c\n")
		}
	})
}

func TestRefusalReviewRound3(t *testing.T) {
	t.Run("single_item_multiline_flow_list_with_comment_refused", func(t *testing.T) {
		_, err := Apply([]byte("a: [\n  x, # keep me\n]\nb: 1\n"), ListRemove(KeyPath("a"), String("x")))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Apply([]byte("a: [\n  # keep me\n  x\n]\n"), Delete(Path{Key("a"), Index(0)}))
		assertRefusal(t, err, ErrUnsupportedShape)

		// A comment outside the brackets on the same line is preserved as usual.
		out, err := Apply([]byte("a: [x] # outside\n"), ListRemove(KeyPath("a"), String("x")))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if string(out) != "a: [] # outside\n" {
			t.Fatalf("got %q, want %q", string(out), "a: [] # outside\n")
		}
	})

	t.Run("utf8_bom_refused", func(t *testing.T) {
		src := []byte("\ufeffa: 1\n")

		_, err := Apply(src, Set(KeyPath("a"), IntValue(2)))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Locate(src, KeyPath("a"))
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = LocateLabel(src, "a")
		assertRefusal(t, err, ErrUnsupportedShape)

		_, err = Get(src, KeyPath("a"))
		assertRefusal(t, err, ErrUnsupportedShape)
	})
}
