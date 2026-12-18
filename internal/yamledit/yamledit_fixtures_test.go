package yamledit

import (
	"bytes"
	"os"
	"reflect"
	"testing"
)

func toCRLF(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

func assertOnlyCRLF(t *testing.T, b []byte) {
	t.Helper()
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' && (i == 0 || b[i-1] != '\r') {
			t.Fatalf("found bare LF at byte offset %d in CRLF output:\n%q", i, string(b))
		}
	}
}

func TestGoldenInitFixture(t *testing.T) {
	initLF, err := os.ReadFile("testdata/init.yaml")
	if err != nil {
		t.Fatalf("read testdata/init.yaml: %v", err)
	}

	for _, tc := range []struct {
		name string
		src  []byte
		crlf bool
	}{
		{"LF", initLF, false},
		{"CRLF", toCRLF(initLF), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eol := "\n"
			if tc.crlf {
				eol = "\r\n"
			}
			check := func(t *testing.T, out []byte) {
				t.Helper()
				if tc.crlf {
					assertOnlyCRLF(t, out)
				} else if bytes.Contains(out, []byte("\r")) {
					t.Fatalf("unexpected CR in LF output")
				}
			}

			// 1. Add short-form carrier (creates edge.carriers).
			withCarrier, err := Apply(tc.src, Set(
				KeyPath("edge", "carriers", "mobile"),
				StringValue("198.51.100.10:16060"),
			))
			if err != nil {
				t.Fatalf("add short-form carrier: %v", err)
			}
			check(t, withCarrier)
			assertExactSplice(t, tc.src, withCarrier, 14, 13,
				"  carriers:"+eol+"    mobile: 198.51.100.10:16060"+eol)

			// 2. Add mapping-form carrier.
			withTwo, err := Apply(withCarrier, Set(
				KeyPath("edge", "carriers", "secure"),
				MappingValue(
					Field{Key: "host", Value: String("sip.secure.example")},
					Field{Key: "transport", Value: String("tls")},
				),
			))
			if err != nil {
				t.Fatalf("add mapping-form carrier: %v", err)
			}
			check(t, withTwo)
			assertExactSplice(t, withCarrier, withTwo, 16, 15,
				"    secure:"+eol+"      host: sip.secure.example"+eol+"      transport: tls"+eol)

			// 3. Turn mobile into mapping form and back.
			asMap, err := Apply(withTwo, Set(
				KeyPath("edge", "carriers", "mobile"),
				MappingValue(
					Field{Key: "host", Value: String("198.51.100.10:16060")},
					Field{Key: "transport", Value: String("tcp")},
				),
			))
			if err != nil {
				t.Fatalf("mobile to mapping: %v", err)
			}
			check(t, asMap)
			backScalar, err := Apply(asMap, Set(
				KeyPath("edge", "carriers", "mobile"),
				StringValue("198.51.100.10:16060"),
			))
			if err != nil {
				t.Fatalf("mobile back to scalar: %v", err)
			}
			check(t, backScalar)
			if !bytes.Equal(backScalar, withTwo) {
				t.Fatalf("round-trip mobile mismatch:\ngot:\n%s\nwant:\n%s", backScalar, withTwo)
			}

			// 4. Delete secure (last carrier), then delete mobile (only remaining -> {}).
			noSec, err := Apply(withTwo, Delete(KeyPath("edge", "carriers", "secure")))
			if err != nil {
				t.Fatalf("delete secure: %v", err)
			}
			check(t, noSec)
			if !bytes.Equal(noSec, withCarrier) {
				t.Fatalf("deleting secure did not restore previous bytes")
			}

			emptyCarriers, err := Apply(noSec, Delete(KeyPath("edge", "carriers", "mobile")))
			if err != nil {
				t.Fatalf("delete last carrier: %v", err)
			}
			check(t, emptyCarriers)
			assertExactSplice(t, tc.src, emptyCarriers, 14, 13, "  carriers: {}"+eol)

			// 5. Add and remove a node in quoted switch: ["10.0.0.5:5060"].
			addedSw, err := Apply(tc.src, ListAppend(KeyPath("edge", "switch"), String("10.0.0.6:5060")))
			if err != nil {
				t.Fatalf("ListAppend switch: %v", err)
			}
			check(t, addedSw)
			assertExactSplice(t, tc.src, addedSw, 11, 11,
				`  switch: ["10.0.0.5:5060", "10.0.0.6:5060"]`+eol)

			remSw, err := Apply(addedSw, ListRemove(KeyPath("edge", "switch"), String("10.0.0.6:5060")))
			if err != nil {
				t.Fatalf("ListRemove switch: %v", err)
			}
			check(t, remSw)
			if !bytes.Equal(remSw, tc.src) {
				t.Fatalf("removing added switch did not restore original bytes:\ngot:\n%s", remSw)
			}

			remAllSw, err := Apply(tc.src, ListRemove(KeyPath("edge", "switch"), String("10.0.0.5:5060")))
			if err != nil {
				t.Fatalf("ListRemove last switch: %v", err)
			}
			check(t, remAllSw)
			assertExactSplice(t, tc.src, remAllSw, 11, 11, "  switch: []"+eol)

			// 6. Set switch_carrier_port (absent in init.yaml -> created under edge).
			withPort, err := Apply(tc.src, Set(KeyPath("edge", "switch_carrier_port"), IntValue(5080)))
			if err != nil {
				t.Fatalf("set switch_carrier_port: %v", err)
			}
			check(t, withPort)
			assertExactSplice(t, tc.src, withPort, 14, 13, "  switch_carrier_port: 5080"+eol)

			// 7. Set shield key without and with shield: section.
			withShield, err := Apply(tc.src, Set(KeyPath("shield", "ban"), StringValue("15m")))
			if err != nil {
				t.Fatalf("set shield without section: %v", err)
			}
			check(t, withShield)
			assertExactSplice(t, tc.src, withShield, 14, 13, eol+"shield:"+eol+"  ban: 15m"+eol)

			withShield2, err := Apply(withShield, Set(KeyPath("shield", "ban"), StringValue("30m")))
			if err != nil {
				t.Fatalf("set shield with section: %v", err)
			}
			check(t, withShield2)
			assertExactSplice(t, tc.src, withShield2, 14, 13, eol+"shield:"+eol+"  ban: 30m"+eol)

			// 8. Create carrier_sources.
			withCS, err := Apply(tc.src, Set(
				KeyPath("edge", "carrier_sources"),
				ListValue(String("198.51.100.20")),
			))
			if err != nil {
				t.Fatalf("create carrier_sources: %v", err)
			}
			check(t, withCS)
			assertExactSplice(t, tc.src, withCS, 14, 13, "  carrier_sources: [198.51.100.20]"+eol)
		})
	}
}

func TestGoldenExampleYAMLCRLF(t *testing.T) {
	exampleLF := loadExampleYAML(t)
	exampleCRLF := toCRLF(exampleLF)

	ops := []struct {
		name string
		ops  []Op
	}{
		{"add_short_carrier", []Op{Set(KeyPath("edge", "carriers", "telco"), StringValue("198.51.100.50:5060"))}},
		{"add_mapping_carrier", []Op{Set(KeyPath("edge", "carriers", "trunk"), MappingValue(Field{Key: "host", Value: String("sip.trunk.example")}, Field{Key: "transport", Value: String("tls")}))}},
		{"fixed_to_mapping_and_back", []Op{
			Set(KeyPath("edge", "carriers", "fixed"), MappingValue(Field{Key: "host", Value: String("198.51.100.11:16060")})),
			Set(KeyPath("edge", "carriers", "fixed"), StringValue("198.51.100.11:16060")),
		}},
		{"delete_carrier_a", []Op{Delete(KeyPath("edge", "carriers", "carrier-a"))}},
		{"delete_last_carrier", []Op{Delete(KeyPath("edge", "carriers", "secure"))}},
		{"switch_append_remove", []Op{
			ListAppend(KeyPath("edge", "switch"), String("10.77.0.11:5060")),
			ListRemove(KeyPath("edge", "switch"), String("10.77.0.10:5060")),
		}},
		{"set_switch_carrier_port", []Op{Set(KeyPath("edge", "switch_carrier_port"), IntValue(5090))}},
		{"set_shield", []Op{Set(KeyPath("shield", "ban"), StringValue("10m"))}},
		{"create_carrier_sources", []Op{Set(KeyPath("edge", "carrier_sources"), ListValue(String("198.51.100.20")))}},
	}

	for _, tc := range ops {
		t.Run(tc.name, func(t *testing.T) {
			outLF, err := Apply(exampleLF, tc.ops...)
			if err != nil {
				t.Fatalf("LF Apply: %v", err)
			}
			outCRLF, err := Apply(exampleCRLF, tc.ops...)
			if err != nil {
				t.Fatalf("CRLF Apply: %v", err)
			}
			assertOnlyCRLF(t, outCRLF)
			// Normalizing CRLF output back to LF must match LF output byte-for-byte.
			if !bytes.Equal(bytes.ReplaceAll(outCRLF, []byte("\r\n"), []byte("\n")), outLF) {
				t.Fatalf("CRLF output diverged from LF output")
			}
		})
	}
}

func TestNoTrailingNewlinePreserved(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
		op   Op
		want string
	}{
		{
			name: "set_scalar_at_eof_lf",
			src:  "a: 1\nb: 2",
			op:   Set(KeyPath("b"), IntValue(9)),
			want: "a: 1\nb: 9",
		},
		{
			name: "create_top_level_no_nl_lf",
			src:  "a: 1\nb: 2",
			op:   Set(KeyPath("shield", "ban"), StringValue("5m")),
			want: "a: 1\nb: 2\n\nshield:\n  ban: 5m",
		},
		{
			name: "create_nested_at_eof_no_nl_crlf",
			src:  "edge:\r\n  srtp: off",
			op:   Set(KeyPath("edge", "switch_carrier_port"), IntValue(5080)),
			want: "edge:\r\n  srtp: off\r\n  switch_carrier_port: 5080",
		},
		{
			name: "delete_last_line_no_nl_lf",
			src:  "a: 1\nb: 2",
			op:   Delete(KeyPath("b")),
			want: "a: 1",
		},
		{
			name: "delete_last_line_after_blank_no_nl_lf",
			src:  "a: 1\n\nb: \"0\"",
			op:   Delete(KeyPath("b")),
			want: "a: 1",
		},
		{
			name: "delete_only_child_no_nl_crlf",
			src:  "edge:\r\n  srtp: off",
			op:   Delete(KeyPath("edge", "srtp")),
			want: "edge: {}",
		},
		{
			name: "append_block_list_at_eof_no_nl",
			src:  "list:\n  - a",
			op:   ListAppend(KeyPath("list"), String("b")),
			want: "list:\n  - a\n  - b",
		},
		{
			name: "remove_last_block_list_item_no_nl",
			src:  "list:\n  - a",
			op:   ListRemove(KeyPath("list"), String("a")),
			want: "list: []",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Apply([]byte(tc.src), tc.op)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if string(out) != tc.want {
				t.Fatalf("got %q, want %q", string(out), tc.want)
			}
		})
	}
}

func TestNonASCIIBeforeAndOnEditedLine(t *testing.T) {
	src := []byte("" +
		"# ──── FreeSBC 配置 — 日本語 — café 🚀 ────\n" +
		"edge:\n" +
		"  # comment with non-ASCII: — 中文 — é\n" +
		"  carriers:\n" +
		"    träger:   198.51.100.10:5060   # 运营商 — 日本語 — café\n" +
		"    next:     198.51.100.11:5060   # keep me — ────\n" +
		"  switch: [\"café\", \"日本語\"]  # 节点 — 🚀\n")

	// Edit scalar on a line with non-ASCII in key, earlier comments, and same-line trailing comment.
	out, err := Apply(src,
		Set(KeyPath("edge", "carriers", "träger"), StringValue("198.51.100.99:5060")),
		ListAppend(KeyPath("edge", "switch"), String("10.0.0.5:5060")),
	)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := "" +
		"# ──── FreeSBC 配置 — 日本語 — café 🚀 ────\n" +
		"edge:\n" +
		"  # comment with non-ASCII: — 中文 — é\n" +
		"  carriers:\n" +
		"    träger:   198.51.100.99:5060   # 运营商 — 日本語 — café\n" +
		"    next:     198.51.100.11:5060   # keep me — ────\n" +
		"  switch: [\"café\", \"日本語\", \"10.0.0.5:5060\"]  # 节点 — 🚀\n"
	if string(out) != want {
		t.Fatalf("mismatch:\ngot:\n%s\nwant:\n%s", out, want)
	}

	// Verify Locate and Get on non-ASCII lines too.
	loc, err := Locate(out, Path{Key("edge"), Key("switch"), Index(2)})
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if loc.Line != 7 {
		t.Fatalf("loc = %+v, want Line=7", loc)
	}
	got, err := Get(out, KeyPath("edge", "carriers", "träger"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != "198.51.100.99:5060" {
		t.Fatalf("Get = %q, want 198.51.100.99:5060", got)
	}

	// Verify decoded tree matches.
	wantTree := decodeAny(t, src).(map[string]any)
	wantTree["edge"].(map[string]any)["carriers"].(map[string]any)["träger"] = "198.51.100.99:5060"
	wantTree["edge"].(map[string]any)["switch"] = []any{"café", "日本語", "10.0.0.5:5060"}
	if gotTree := decodeAny(t, out); !reflect.DeepEqual(gotTree, wantTree) {
		t.Fatalf("decoded tree mismatch")
	}
}
