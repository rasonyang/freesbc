package yamledit

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func loadExampleYAML(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../freesbc.example.yaml")
	if err != nil {
		t.Fatalf("read freesbc.example.yaml: %v", err)
	}
	return b
}

// assertLineDiff checks that out differs from in only at the expected line
// splice: in[:keepPrefixLines] == out[:keepPrefixLines] and
// in[len(in)-keepSuffixLines:] == out[len(out)-keepSuffixLines:], and the
// replaced middle equals wantMiddle.
func assertExactSplice(t *testing.T, in, out []byte, firstChangedLine1, origEndLine1 int, wantMiddle string) {
	t.Helper()
	eol := "\n"
	if bytes.Contains(in, []byte("\r\n")) {
		eol = "\r\n"
	}
	inLines := splitLinesPreserve(string(in), eol)
	outLines := splitLinesPreserve(string(out), eol)

	prefixCount := firstChangedLine1 - 1
	suffixCount := len(inLines) - origEndLine1

	if len(outLines) < prefixCount+suffixCount {
		t.Fatalf("output has %d lines, fewer than unchanged prefix (%d) + suffix (%d)", len(outLines), prefixCount, suffixCount)
	}
	for i := 0; i < prefixCount; i++ {
		if outLines[i] != inLines[i] {
			t.Fatalf("line %d before edit changed:\ngot:  %q\nwant: %q", i+1, outLines[i], inLines[i])
		}
	}
	for i := 0; i < suffixCount; i++ {
		inIdx := len(inLines) - suffixCount + i
		outIdx := len(outLines) - suffixCount + i
		if outLines[outIdx] != inLines[inIdx] {
			t.Fatalf("suffix line (orig %d, out %d) changed:\ngot:  %q\nwant: %q", inIdx+1, outIdx+1, outLines[outIdx], inLines[inIdx])
		}
	}

	gotMiddle := strings.Join(outLines[prefixCount:len(outLines)-suffixCount], "")
	if gotMiddle != wantMiddle {
		t.Fatalf("edited slice mismatch:\ngot:\n%s\nwant:\n%s", gotMiddle, wantMiddle)
	}
}

// splitLinesPreserve splits s into lines keeping each line's terminator.
func splitLinesPreserve(s, eol string) []string {
	var lines []string
	for len(s) > 0 {
		idx := strings.Index(s, eol)
		if idx < 0 {
			lines = append(lines, s)
			break
		}
		lines = append(lines, s[:idx+len(eol)])
		s = s[idx+len(eol):]
	}
	return lines
}

func decodeAny(t *testing.T, src []byte) any {
	t.Helper()
	var v any
	if err := yaml.Unmarshal(src, &v); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\nsrc:\n%s", err, string(src))
	}
	return v
}

func TestGoldenExampleYAML(t *testing.T) {
	example := loadExampleYAML(t)

	t.Run("add_short_form_carrier", func(t *testing.T) {
		out, err := Apply(example, Set(
			KeyPath("edge", "carriers", "telco"),
			StringValue("198.51.100.50:5060"),
		))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Inserted after line 94 (# client_key:) and before line 95 (# carrier_sources:).
		assertExactSplice(t, example, out, 95, 94, "    telco: 198.51.100.50:5060\n")

		// Verify semantic diff (invariant 2).
		want := decodeAny(t, example).(map[string]any)
		want["edge"].(map[string]any)["carriers"].(map[string]any)["telco"] = "198.51.100.50:5060"
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
		// Idempotent re-apply returns identical input (invariant 3).
		again, err := Apply(out, Set(KeyPath("edge", "carriers", "telco"), StringValue("198.51.100.50:5060")))
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("re-apply should be no-op: err=%v", err)
		}
	})

	t.Run("add_mapping_form_carrier", func(t *testing.T) {
		out, err := Apply(example, Set(
			KeyPath("edge", "carriers", "trunk-tls"),
			MappingValue(
				Field{Key: "host", Value: String("sip.trunk.example")},
				Field{Key: "transport", Value: String("tls")},
				Field{Key: "srtp", Value: String("required")},
			),
		))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		wantMid := "" +
			"    trunk-tls:\n" +
			"      host: sip.trunk.example\n" +
			"      transport: tls\n" +
			"      srtp: required\n"
		assertExactSplice(t, example, out, 95, 94, wantMid)

		want := decodeAny(t, example).(map[string]any)
		want["edge"].(map[string]any)["carriers"].(map[string]any)["trunk-tls"] = map[string]any{
			"host":      "sip.trunk.example",
			"transport": "tls",
			"srtp":      "required",
		}
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
	})

	t.Run("turn_fixed_into_mapping_and_back", func(t *testing.T) {
		toMap, err := Apply(example, Set(
			KeyPath("edge", "carriers", "fixed"),
			MappingValue(
				Field{Key: "host", Value: String("198.51.100.11:16060")},
				Field{Key: "transport", Value: String("tcp")},
			),
		))
		if err != nil {
			t.Fatalf("Apply to mapping: %v", err)
		}
		// Only line 84 is replaced; trailing comment on fixed: stays.
		wantToMap := "" +
			"    fixed:    # name is stamped as X-FreeSBC-Carrier on inbound calls\n" +
			"      host: 198.51.100.11:16060\n" +
			"      transport: tcp\n"
		assertExactSplice(t, example, toMap, 84, 84, wantToMap)

		// Now turn fixed back into short-form scalar; child lines go, key line comment stays.
		back, err := Apply(toMap, Set(
			KeyPath("edge", "carriers", "fixed"),
			StringValue("198.51.100.11:16060"),
		))
		if err != nil {
			t.Fatalf("Apply back to scalar: %v", err)
		}
		wantBack := "    fixed: 198.51.100.11:16060    # name is stamped as X-FreeSBC-Carrier on inbound calls\n"
		assertExactSplice(t, example, back, 84, 84, wantBack)

		if got, want := decodeAny(t, back), decodeAny(t, example); !reflect.DeepEqual(got, want) {
			t.Fatalf("round-trip decoded tree mismatch")
		}
	})

	t.Run("delete_carrier_a_with_continuation_comments", func(t *testing.T) {
		out, err := Apply(example, Delete(KeyPath("edge", "carriers", "carrier-a")))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Lines 85, 86, 87 removed; nothing else touched.
		assertExactSplice(t, example, out, 85, 87, "")

		want := decodeAny(t, example).(map[string]any)
		delete(want["edge"].(map[string]any)["carriers"].(map[string]any), "carrier-a")
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
		// Deleting again is a no-op.
		again, err := Apply(out, Delete(KeyPath("edge", "carriers", "carrier-a")))
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("re-delete should be no-op: err=%v", err)
		}
	})

	t.Run("delete_last_carrier_secure", func(t *testing.T) {
		out, err := Apply(example, Delete(KeyPath("edge", "carriers", "secure")))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Lines 88-94 (secure block + its indented # client_cert/# client_key)
		// removed; line 95 (# carrier_sources:) stays untouched.
		assertExactSplice(t, example, out, 88, 94, "")

		want := decodeAny(t, example).(map[string]any)
		delete(want["edge"].(map[string]any)["carriers"].(map[string]any), "secure")
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
	})

	t.Run("delete_all_carriers_leaves_empty_mapping", func(t *testing.T) {
		out, err := Apply(example,
			Delete(KeyPath("edge", "carriers", "mobile")),
			Delete(KeyPath("edge", "carriers", "fixed")),
			Delete(KeyPath("edge", "carriers", "carrier-a")),
			Delete(KeyPath("edge", "carriers", "secure")),
		)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Line 82 gets ` {}` before its comment; lines 83-94 removed; line 95 stays.
		wantMid := "  carriers: {}                  # where the switch may send requests (allowlist);\n"
		assertExactSplice(t, example, out, 82, 94, wantMid)

		want := decodeAny(t, example).(map[string]any)
		want["edge"].(map[string]any)["carriers"] = map[string]any{}
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch:\ngot:  %#v\nwant: %#v", got, want)
		}
	})

	t.Run("add_and_remove_node_in_switch_flow_list", func(t *testing.T) {
		added, err := Apply(example, ListAppend(
			KeyPath("edge", "switch"),
			String("10.77.0.11:5060"),
		))
		if err != nil {
			t.Fatalf("ListAppend: %v", err)
		}
		assertExactSplice(t, example, added, 43, 43,
			"  switch: [10.77.0.10:5060, 10.77.0.11:5060]  # literal IP:port; more than one = hash-user pool\n")

		// Remove first node.
		remFirst, err := Apply(added, ListRemove(
			KeyPath("edge", "switch"),
			String("10.77.0.10:5060"),
		))
		if err != nil {
			t.Fatalf("ListRemove first: %v", err)
		}
		assertExactSplice(t, example, remFirst, 43, 43,
			"  switch: [10.77.0.11:5060]  # literal IP:port; more than one = hash-user pool\n")

		// Remove last remaining node -> leaves [].
		remLast, err := Apply(remFirst, ListRemove(
			KeyPath("edge", "switch"),
			String("10.77.0.11:5060"),
		))
		if err != nil {
			t.Fatalf("ListRemove last: %v", err)
		}
		assertExactSplice(t, example, remLast, 43, 43,
			"  switch: []  # literal IP:port; more than one = hash-user pool\n")

		// Append back into [].
		readded, err := Apply(remLast, ListAppend(
			KeyPath("edge", "switch"),
			String("10.77.0.10:5060"),
		))
		if err != nil {
			t.Fatalf("ListAppend into []: %v", err)
		}
		if !bytes.Equal(readded, example) {
			t.Fatalf("append back into [] did not restore exact original bytes")
		}
	})

	t.Run("set_switch_carrier_port", func(t *testing.T) {
		out, err := Apply(example, Set(
			KeyPath("edge", "switch_carrier_port"),
			IntValue(5090),
		))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Only line 52 changes; trailing comment and continuation lines 53-54 stay.
		assertExactSplice(t, example, out, 52, 52,
			"  switch_carrier_port: 5090  # carriers (FreeSWITCH: external profile port);\n")

		want := decodeAny(t, example).(map[string]any)
		want["edge"].(map[string]any)["switch_carrier_port"] = uint64(5090)
		if got := decodeAny(t, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
	})

	t.Run("set_shield_without_and_with_shield_section", func(t *testing.T) {
		// Without shield: section -> appended at EOF after one blank line.
		withShield, err := Apply(example, Set(
			KeyPath("shield", "ban"),
			StringValue("10m"),
		))
		if err != nil {
			t.Fatalf("Apply without shield: %v", err)
		}
		assertExactSplice(t, example, withShield, 116, 115, "\nshield:\n  ban: 10m\n")

		// With shield: section -> update existing key and add sibling key.
		updated, err := Apply(withShield,
			Set(KeyPath("shield", "ban"), StringValue("30m")),
			Set(KeyPath("shield", "rate_limit"), IntValue(100)),
		)
		if err != nil {
			t.Fatalf("Apply with shield: %v", err)
		}
		assertExactSplice(t, example, updated, 116, 115, "\nshield:\n  ban: 30m\n  rate_limit: 100\n")

		want := decodeAny(t, example).(map[string]any)
		want["shield"] = map[string]any{
			"ban":        "30m",
			"rate_limit": uint64(100),
		}
		if got := decodeAny(t, updated); !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded tree mismatch")
		}
	})

	t.Run("create_carrier_sources_keeps_commented_out_line", func(t *testing.T) {
		out, err := Apply(example, Set(
			KeyPath("edge", "carrier_sources"),
			ListValue(String("198.51.100.20"), String("203.0.113.0/28")),
		))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Inserted after carriers block (line 94), right before line 95
		// (`  # carrier_sources: ...`), which stays untouched.
		assertExactSplice(t, example, out, 95, 94,
			"  carrier_sources: [198.51.100.20, 203.0.113.0/28]\n")
		if !bytes.Contains(out, []byte("  # carrier_sources: [198.51.100.20, 192.0.2.0/28]     # extra inbound carrier IPs\n")) {
			t.Fatal("commented-out # carrier_sources line was altered or removed")
		}
	})
}

func TestBlockSequenceAppendAndRemove(t *testing.T) {
	src := []byte("" +
		"edge:\n" +
		"  switch: # primary pool\n" +
		"    - 10.77.0.10:5060 # node 1\n" +
		"                      # node 1 continuation\n" +
		"    - 10.77.0.11:5060\n" +
		"  srtp: optional\n")

	// Append to block list.
	added, err := Apply(src, ListAppend(KeyPath("edge", "switch"), String("10.77.0.12:5060")))
	if err != nil {
		t.Fatalf("ListAppend: %v", err)
	}
	assertExactSplice(t, src, added, 6, 5, "    - 10.77.0.12:5060\n")

	// Remove first item (including its continuation comment!).
	rem1, err := Apply(added, ListRemove(KeyPath("edge", "switch"), String("10.77.0.10:5060")))
	if err != nil {
		t.Fatalf("ListRemove 1: %v", err)
	}
	wantAfterRem1 := "" +
		"edge:\n" +
		"  switch: # primary pool\n" +
		"    - 10.77.0.11:5060\n" +
		"    - 10.77.0.12:5060\n" +
		"  srtp: optional\n"
	if string(rem1) != wantAfterRem1 {
		t.Fatalf("after removing item 1:\ngot:\n%s\nwant:\n%s", rem1, wantAfterRem1)
	}

	// Remove remaining two items -> leaves [].
	remAll, err := Apply(rem1,
		ListRemove(KeyPath("edge", "switch"), String("10.77.0.11:5060")),
		ListRemove(KeyPath("edge", "switch"), String("10.77.0.12:5060")),
	)
	if err != nil {
		t.Fatalf("ListRemove remaining: %v", err)
	}
	wantEmpty := "" +
		"edge:\n" +
		"  switch: [] # primary pool\n" +
		"  srtp: optional\n"
	if string(remAll) != wantEmpty {
		t.Fatalf("after removing all:\ngot:\n%s\nwant:\n%s", remAll, wantEmpty)
	}
}

func TestMultiLineFlowListFallback(t *testing.T) {
	// Multi-line flow collection: only that node's lines are re-rendered, never
	// the rest of the file.
	src := []byte("" +
		"# header comment — keep me\n" +
		"edge:\n" +
		"  switch: [\n" +
		"    10.0.0.1:5060,\n" +
		"    10.0.0.2:5060,\n" +
		"  ] # trailing\n" +
		"  srtp: optional   # keep spacing\n")

	out, err := Apply(src, ListAppend(KeyPath("edge", "switch"), String("10.0.0.3:5060")))
	if err != nil {
		t.Fatalf("ListAppend multi-line flow: %v", err)
	}
	assertExactSplice(t, src, out, 3, 6,
		"  switch: [10.0.0.1:5060, 10.0.0.2:5060, 10.0.0.3:5060] # trailing\n")
}

func TestApplyAllOrNothing(t *testing.T) {
	src := []byte("a: 1\nb: hello\n")
	out, err := Apply(src,
		Set(KeyPath("a"), IntValue(2)),
		Set(KeyPath("b", "nested"), StringValue("oops")), // path through scalar -> fails
	)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if out != nil {
		t.Fatalf("expected nil output on failure, got %q", out)
	}
	if string(src) != "a: 1\nb: hello\n" {
		t.Fatal("src slice was mutated")
	}
}

func TestEmptyFlowMapOnSeparateLineAndImplicitNullParents(t *testing.T) {
	t.Run("empty_flow_map_on_own_line", func(t *testing.T) {
		src := []byte("a:\n  {}\n")
		out, err := Apply(src, Set(KeyPath("a", "b"), StringValue("c")))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if string(out) != "a:\n  b: c\n" {
			t.Fatalf("got %q, want %q", string(out), "a:\n  b: c\n")
		}
		dec := decodeAny(t, out).(map[string]any)
		if !reflect.DeepEqual(dec, map[string]any{"a": map[string]any{"b": "c"}}) {
			t.Fatalf("decoded = %#v", dec)
		}
	})

	t.Run("empty_flow_map_on_own_line_with_parent_comment", func(t *testing.T) {
		src := []byte("a: # keep parent comment\n  {}\nother: 1\n")
		out, err := Apply(src, Set(KeyPath("a", "b"), StringValue("c")))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		want := "a: # keep parent comment\n  b: c\nother: 1\n"
		if string(out) != want {
			t.Fatalf("got %q, want %q", string(out), want)
		}
	})

	t.Run("implicit_null_parent_mapping", func(t *testing.T) {
		src := []byte("edge:\n  listen: # public ports\n  srtp: optional\n")
		out, err := Apply(src, Set(KeyPath("edge", "listen", "udp"), IntValue(5060)))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		want := "edge:\n  listen: # public ports\n    udp: 5060\n  srtp: optional\n"
		if string(out) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", out, want)
		}
	})

	t.Run("implicit_null_parent_at_eof", func(t *testing.T) {
		src := []byte("edge:\n  listen:\n")
		out, err := Apply(src, Set(KeyPath("edge", "listen", "udp"), IntValue(5060)))
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		want := "edge:\n  listen:\n    udp: 5060\n"
		if string(out) != want {
			t.Fatalf("got:\n%s\nwant:\n%s", out, want)
		}
	})

	t.Run("implicit_null_list_append_and_remove", func(t *testing.T) {
		src := []byte("carrier_sources:\n")
		// ListRemove on implicit null is a no-op.
		noop, err := Apply(src, ListRemove(KeyPath("carrier_sources"), String("198.51.100.0/24")))
		if err != nil || !bytes.Equal(noop, src) {
			t.Fatalf("ListRemove on implicit null: out=%q err=%v", noop, err)
		}
		// ListAppend turns implicit null into a flow list.
		out, err := Apply(src, ListAppend(KeyPath("carrier_sources"), String("198.51.100.0/24")))
		if err != nil {
			t.Fatalf("ListAppend on implicit null: %v", err)
		}
		want := "carrier_sources: [198.51.100.0/24]\n"
		if string(out) != want {
			t.Fatalf("got %q, want %q", string(out), want)
		}
	})

	t.Run("get_and_noop_on_mapping_inside_block_sequence", func(t *testing.T) {
		src := []byte("carriers:\n  - name: a\n    addr: x\n")
		got, err := Get(src, Path{Key("carriers"), Index(0)})
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		wantText := "name: a\naddr: x"
		if got != wantText {
			t.Fatalf("Get = %q, want %q", got, wantText)
		}
		// Setting the exact same mapping value is a no-op (invariant 3).
		out, err := Apply(src, Set(
			Path{Key("carriers"), Index(0)},
			MappingValue(
				Field{Key: "name", Value: String("a")},
				Field{Key: "addr", Value: String("x")},
			),
		))
		if err != nil {
			t.Fatalf("Apply no-op: %v", err)
		}
		if !bytes.Equal(out, src) {
			t.Fatalf("expected no-op, got %q", out)
		}
	})

	t.Run("append_colon_scalar_to_flow_list_inside_flow_map", func(t *testing.T) {
		src := []byte("a: 1\nb: {x: 1, y: 2, z: [A]}\n")
		out, err := Apply(src, ListAppend(KeyPath("b", "z"), String("0:0")))
		if err != nil {
			t.Fatalf("ListAppend 0:0: %v", err)
		}
		want := "a: 1\nb: {x: 1, y: 2, z: [A, \"0:0\"]}\n"
		if string(out) != want {
			t.Fatalf("got %q, want %q", string(out), want)
		}
		dec := decodeAny(t, out).(map[string]any)
		z := dec["b"].(map[string]any)["z"].([]any)
		if !reflect.DeepEqual(z, []any{"A", "0:0"}) {
			t.Fatalf("z decoded to %#v, want [A 0:0]", z)
		}

		// Replacing an item inside the same nested flow list also quotes 0:0.
		out2, err := Apply(src, Set(Path{Key("b"), Key("z"), Index(0)}, StringValue("0:0")))
		if err != nil {
			t.Fatalf("Set b.z[0] = 0:0: %v", err)
		}
		if string(out2) != "a: 1\nb: {x: 1, y: 2, z: [\"0:0\"]}\n" {
			t.Fatalf("got %q", string(out2))
		}
	})

	t.Run("flow_map_rerender_preserves_untouched_keys", func(t *testing.T) {
		// Integer key 1 must remain an integer key (not rewritten as "1").
		src1 := []byte("x: {1: a, 2: b}\n")
		out1, err := Apply(src1, Delete(KeyPath("x", "2")))
		if err != nil {
			t.Fatalf("Delete x.2: %v", err)
		}
		if string(out1) != "x: {1: a}\n" {
			t.Fatalf("got %q, want %q", string(out1), "x: {1: a}\n")
		}

		// Quoted key "a b" must stay quoted when sibling c is replaced.
		src2 := []byte("x: {\"a b\": 1, c: [1, 2]}\n")
		out2, err := Apply(src2, Set(KeyPath("x", "c"), ListValue(Int(3))))
		if err != nil {
			t.Fatalf("Set x.c: %v", err)
		}
		if string(out2) != "x: {\"a b\": 1, c: [3]}\n" {
			t.Fatalf("got %q, want %q", string(out2), "x: {\"a b\": 1, c: [3]}\n")
		}
	})

	t.Run("comment_only_documents", func(t *testing.T) {
		header := []byte("# header\n")

		if _, err := Locate(header, KeyPath("a")); err != ErrNotFound {
			t.Fatalf("Locate on comment-only: got %v, want ErrNotFound", err)
		}
		if _, err := Get(header, KeyPath("a")); err != ErrNotFound {
			t.Fatalf("Get on comment-only: got %v, want ErrNotFound", err)
		}
		if loc, err := LocateLabel(header, "a"); err != nil || loc.Found || loc.Ancestor {
			t.Fatalf("LocateLabel on comment-only: got %+v, %v", loc, err)
		}

		// Delete of absent key on comment-only document is a no-op.
		delOut, err := Apply(header, Delete(KeyPath("x")))
		if err != nil || !bytes.Equal(delOut, header) {
			t.Fatalf("Delete on comment-only: out=%q err=%v", delOut, err)
		}

		// Set and ListAppend on comment-only documents append after one blank line.
		setOut, err := Apply(header, Set(KeyPath("a"), IntValue(1)))
		if err != nil || string(setOut) != "# header\n\na: 1\n" {
			t.Fatalf("Set on comment-only: out=%q err=%v", setOut, err)
		}
		appOut, err := Apply(header, ListAppend(KeyPath("l"), String("v")))
		if err != nil || string(appOut) != "# header\n\nl: [v]\n" {
			t.Fatalf("ListAppend on comment-only: out=%q err=%v", appOut, err)
		}

		// Comment-only with trailing blank line and with --- document header.
		blankOut, err := Apply([]byte("# c\n\n"), Set(KeyPath("a"), IntValue(1)))
		if err != nil || string(blankOut) != "# c\n\na: 1\n" {
			t.Fatalf("Set on # c\\n\\n: out=%q err=%v", blankOut, err)
		}
		docHdrOut, err := Apply([]byte("---\n# only\n"), Set(KeyPath("a"), IntValue(1)))
		if err != nil || string(docHdrOut) != "---\n# only\n\na: 1\n" {
			t.Fatalf("Set on ---\\n# only\\n: out=%q err=%v", docHdrOut, err)
		}

		// Blank-only documents already have a blank line, so no extra one is added.
		lfBlank, err := Apply([]byte("\n"), Set(KeyPath("a"), IntValue(1)))
		if err != nil || string(lfBlank) != "\na: 1\n" {
			t.Fatalf("Set on \\n: out=%q err=%v", lfBlank, err)
		}
		crlfBlank, err := Apply([]byte("\r\n"), Set(KeyPath("a"), IntValue(1)))
		if err != nil || string(crlfBlank) != "\r\na: 1\r\n" {
			t.Fatalf("Set on \\r\\n: out=%q err=%v", crlfBlank, err)
		}
	})

	t.Run("nested_empty_flow_map", func(t *testing.T) {
		out1, err := Apply([]byte("a: {b: {}}\n"), Set(KeyPath("a", "b", "c"), IntValue(1)))
		if err != nil {
			t.Fatalf("Apply a.b.c: %v", err)
		}
		if string(out1) != "a: {b: {c: 1}}\n" {
			t.Fatalf("got %q, want %q", string(out1), "a: {b: {c: 1}}\n")
		}

		out2, err := Apply([]byte("s:\n  - {a: {}}\n"), Set(Path{Key("s"), Index(0), Key("a"), Key("b")}, IntValue(1)))
		if err != nil {
			t.Fatalf("Apply s[0].a.b: %v", err)
		}
		if string(out2) != "s:\n  - {a: {b: 1}}\n" {
			t.Fatalf("got %q, want %q", string(out2), "s:\n  - {a: {b: 1}}\n")
		}
	})
}

func TestApplyScalarTableRoundTrip(t *testing.T) {
	// End-to-end table test from issue #414 "Done when": write each string as
	// a scalar, as a list item, and as a mapping field via Apply, and decode
	// back to the exact same string.
	inputs := []struct {
		name string
		val  string
	}{
		{"ipv6_with_port", "[2001:db8::1]:5060"},
		{"hex_0x10", "0x10"},
		{"null", "null"},
		{"tilde", "~"},
		{"true", "true"},
		{"1e3", "1e3"},
		{"empty", ""},
		{"colon_space", "key: value"},
		{"space_hash", "val #comment"},
		{"leading_colon", ":0"},
	}

	base := []byte("scalar: init\nlist: []\nmap: {}\n")
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Apply(base,
				Set(KeyPath("scalar"), StringValue(tc.val)),
				ListAppend(KeyPath("list"), String(tc.val)),
				Set(KeyPath("map"), MappingValue(Field{Key: "field", Value: String(tc.val)})),
			)
			if err != nil {
				t.Fatalf("Apply(%q): %v", tc.val, err)
			}
			dec := decodeAny(t, out).(map[string]any)
			if got, ok := dec["scalar"].(string); !ok || got != tc.val {
				t.Errorf("scalar decoded to %#v (%T), want %q\nyaml:\n%s", dec["scalar"], dec["scalar"], tc.val, out)
			}
			sl, ok := dec["list"].([]any)
			if !ok || len(sl) != 1 {
				t.Fatalf("list decoded to %#v", dec["list"])
			}
			if got, ok := sl[0].(string); !ok || got != tc.val {
				t.Errorf("list[0] decoded to %#v (%T), want %q\nyaml:\n%s", sl[0], sl[0], tc.val, out)
			}
			m, ok := dec["map"].(map[string]any)
			if !ok {
				t.Fatalf("map decoded to %#v", dec["map"])
			}
			if got, ok := m["field"].(string); !ok || got != tc.val {
				t.Errorf("map.field decoded to %#v (%T), want %q\nyaml:\n%s", m["field"], m["field"], tc.val, out)
			}
		})
	}
}

// A list that ListAppendLike creates comes right after the list beside it and
// looks like it; where there is no such list it is ListAppend.
func TestListAppendLike(t *testing.T) {
	path, like := KeyPath("edge", "switch_drain"), KeyPath("edge", "switch")
	for _, tc := range []struct{ name, src, want string }{
		{"flow", "edge:\n  switch: [a, b] # pool\n  # next\n  srtp: x\n", "edge:\n  switch: [a, b] # pool\n  switch_drain: [b]\n  # next\n  srtp: x\n"},
		{"double quotes", "edge:\n  switch: [\"a\"]\n", "edge:\n  switch: [\"a\"]\n  switch_drain: [\"b\"]\n"},
		{"block", "edge:\n  switch: # pool\n    - a # one\n        # more of one\n  srtp: x\n", "edge:\n  switch: # pool\n    - a # one\n        # more of one\n  switch_drain:\n    - b\n  srtp: x\n"},
		{"dashes under the key", "edge:\n  switch:\n  - 'a'\n", "edge:\n  switch:\n  - 'a'\n  switch_drain:\n  - 'b'\n"},
		{"CRLF", "edge:\r\n  switch:\r\n    - a\r\n  srtp: x\r\n", "edge:\r\n  switch:\r\n    - a\r\n  switch_drain:\r\n    - b\r\n  srtp: x\r\n"},
		{"no trailing newline", "edge:\n  switch: [a]", "edge:\n  switch: [a]\n  switch_drain: [b]"},
		{"list exists", "edge:\n  switch:\n    - a\n  switch_drain: [c] # own\n", "edge:\n  switch:\n    - a\n  switch_drain: [c, b] # own\n"},
		{"flow parent", "edge: {switch: [a]}\n", ""},
		{"nothing beside", "edge:\n  srtp: x\n", ""},
		{"empty list beside", "edge:\n  switch: []\n  srtp: x\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				out, err := Apply([]byte(tc.src), ListAppend(path, String("b")))
				if err != nil {
					t.Fatal(err)
				}
				want = string(out)
			}
			got, err := Apply([]byte(tc.src), ListAppendLike(path, String("b"), like))
			if err != nil || string(got) != want {
				t.Errorf("got %q, %v\nwant %q", got, err, want)
			}
		})
	}
}
