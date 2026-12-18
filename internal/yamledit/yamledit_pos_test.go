package yamledit

import (
	"bytes"
	"os"
	"testing"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

func TestLineIndexNonASCIIAndCRLF(t *testing.T) {
	// Non-ASCII characters (em-dash '—', box-drawing '─', CJK) before and on
	// the edited line.
	lfSrc := []byte("# comment — 中文 ────\nkey: value # trail — 中文\nnext: 123\n")
	crlfSrc := bytes.ReplaceAll(lfSrc, []byte("\n"), []byte("\r\n"))

	for _, tc := range []struct {
		name string
		src  []byte
		crlf bool
	}{
		{"LF", lfSrc, false},
		{"CRLF", crlfSrc, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, li, err := parseSource(tc.src)
			if err != nil {
				t.Fatalf("parseSource: %v", err)
			}
			if li.crlf != tc.crlf {
				t.Fatalf("crlf = %v, want %v", li.crlf, tc.crlf)
			}
			if !li.hasTrailingNewline {
				t.Fatal("expected hasTrailingNewline = true")
			}

			root, ok := f.Docs[0].Body.(*ast.MappingNode)
			if !ok {
				t.Fatalf("root is %T", f.Docs[0].Body)
			}
			if len(root.Values) != 2 {
				t.Fatalf("len(Values) = %d, want 2", len(root.Values))
			}

			// First entry: key: value
			mv := root.Values[0]
			valTk := mv.Value.GetToken()
			t.Logf("mv0 keyPos=%v valPos=%v valNext=%v valOrg=%q", mv.Key.GetToken().Position, valTk.Position, valTk.Next.Position, valTk.Origin)
			start, ok := li.tokenOffset(valTk)
			if !ok {
				t.Fatalf("tokenOffset failed for %+v", valTk.Position)
			}
			end, ok := li.scalarEndOffset(valTk, start)
			if !ok {
				t.Fatal("scalarEndOffset failed")
			}
			got := string(tc.src[start:end])
			if got != "value" {
				t.Fatalf("got %q (start=%d end=%d), want %q", got, start, end, "value")
			}

			// Second entry: next: 123
			mv2 := root.Values[1]
			valTk2 := mv2.Value.GetToken()
			s2, ok := li.tokenOffset(valTk2)
			if !ok {
				t.Fatalf("tokenOffset failed for %+v", valTk2.Position)
			}
			e2, ok := li.scalarEndOffset(valTk2, s2)
			if !ok {
				t.Fatal("scalarEndOffset failed")
			}
			if got2 := string(tc.src[s2:e2]); got2 != "123" {
				t.Fatalf("got2 %q, want %q", got2, "123")
			}
		})
	}
}

func TestLineIndexNoTrailingNewline(t *testing.T) {
	src := []byte("a: 1\nb: 2")
	li := newLineIndex(src)
	if li.hasTrailingNewline {
		t.Fatal("expected hasTrailingNewline = false")
	}
	if li.lineCount() != 2 {
		t.Fatalf("lineCount = %d, want 2", li.lineCount())
	}
	if got := string(li.lineContent(2)); got != "b: 2" {
		t.Fatalf("line 2 = %q, want %q", got, "b: 2")
	}
	if li.lineTermEnd(2) != len(src) {
		t.Fatalf("lineTermEnd(2) = %d, want %d", li.lineTermEnd(2), len(src))
	}
}

func TestEntryExtentExampleYAML(t *testing.T) {
	src, err := os.ReadFile("../../freesbc.example.yaml")
	if err != nil {
		t.Fatalf("read freesbc.example.yaml: %v", err)
	}
	f, err := parser.ParseBytes(src, parser.ParseComments)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	li := newLineIndex(src)
	root := f.Docs[0].Body.(*ast.MappingNode)

	findEntry := func(m *ast.MappingNode, key string) *ast.MappingValueNode {
		for _, mv := range m.Values {
			if mv.Key.GetToken().Value == key {
				return mv
			}
		}
		t.Fatalf("key %q not found", key)
		return nil
	}

	edgeMV := findEntry(root, "edge")
	edgeMap := edgeMV.Value.(*ast.MappingNode)
	carriersMV := findEntry(edgeMap, "carriers")
	carriersMap := carriersMV.Value.(*ast.MappingNode)

	// carrier-a must include its 2 continuation comment lines and nothing else.
	carrierA := findEntry(carriersMap, "carrier-a")
	s, e, ok := li.entryExtent(carrierA)
	if !ok {
		t.Fatal("entryExtent(carrier-a) failed")
	}
	gotA := string(src[s:e])
	wantA := "    carrier-a: sip.carrier-a.com      # DNS name: SRV, then A/AAAA. An answer naming a private,\n" +
		"                                      #   loopback, link-local or FreeSBC/switch address is refused;\n" +
		"                                      #   write a carrier on a private network as a literal IP\n"
	if gotA != wantA {
		t.Fatalf("carrier-a extent mismatch:\ngot:\n%s\nwant:\n%s", gotA, wantA)
	}

	// secure must include its children and its indented commented-out child keys,
	// and stop before `  # carrier_sources:`.
	secure := findEntry(carriersMap, "secure")
	s, e, ok = li.entryExtent(secure)
	if !ok {
		t.Fatal("entryExtent(secure) failed")
	}
	gotSec := string(src[s:e])
	if !bytes.Contains([]byte(gotSec), []byte("# client_key:")) {
		t.Fatalf("secure extent should include # client_key:, got:\n%s", gotSec)
	}
	if bytes.Contains([]byte(gotSec), []byte("carrier_sources")) {
		t.Fatalf("secure extent must not include carrier_sources, got:\n%s", gotSec)
	}

	// edge.srtp must NOT include its same-column comments (col 3 == srtp's col 3).
	srtp := findEntry(edgeMap, "srtp")
	s, e, ok = li.entryExtent(srtp)
	if !ok {
		t.Fatal("entryExtent(srtp) failed")
	}
	gotSRTP := string(src[s:e])
	if bytes.Count([]byte(gotSRTP), []byte("\n")) != 1 {
		t.Fatalf("srtp extent should be 1 line, got:\n%s", gotSRTP)
	}

	// edge.switch_carrier_port must include its 2 continuation comment lines.
	scp := findEntry(edgeMap, "switch_carrier_port")
	s, e, ok = li.entryExtent(scp)
	if !ok {
		t.Fatal("entryExtent(switch_carrier_port) failed")
	}
	if bytes.Count(src[s:e], []byte("\n")) != 3 {
		t.Fatalf("switch_carrier_port extent should be 3 lines, got:\n%s", string(src[s:e]))
	}
}

func TestGoccyTokenBehaviorCheck(t *testing.T) {
	// Verify goccy/go-yaml v1.19.2 AST shapes for edge cases we handle.
	cases := []struct {
		name string
		src  string
	}{
		{"implicit_null", "a:\nb: 1\n"},
		{"implicit_null_comment", "a: # hello\nb: 1\n"},
		{"literal_block", "a: |\n  line1\n  line2\nb: 1\n"},
		{"folded_block", "a: >\n  line1\n  line2\nb: 1\n"},
		{"flow_seq", "switch: [10.0.0.1:5060, \"10.0.0.2:5060\"] # tail\n"},
		{"empty_flow", "a: []\nb: {}\n"},
		{"anchor_alias_merge", "base: &b\n  x: 1\nsub:\n  <<: *b\n  y: *b\n"},
		{"multi_doc", "a: 1\n---\nb: 2\n"},
		{"single_doc_header", "---\na: 1\n...\n"},
		{"implicit_null_sibling", "edge:\n  listen:\ncarrier_sources:\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parser.ParseBytes([]byte(tc.src), parser.ParseComments)
			if err != nil {
				t.Fatalf("ParseBytes: %v", err)
			}
			t.Logf("docs=%d", len(f.Docs))
			for i, d := range f.Docs {
				t.Logf("  doc[%d] body=%T", i, d.Body)
				if m, ok := d.Body.(*ast.MappingNode); ok {
					for _, mv := range m.Values {
						kTk := mv.Key.GetToken()
						vTk := mv.Value.GetToken()
						var nextPos any
						if vTk != nil && vTk.Next != nil {
							nextPos = vTk.Next.Position
						}
						t.Logf("    key=%T(%q type=%v pos=%v) val=%T(type=%v org=%q pos=%v next=%v)",
							mv.Key, kTk.Value, kTk.Type, kTk.Position,
							mv.Value, vTk.Type, vTk.Origin, vTk.Position, nextPos)
						if seq, ok := mv.Value.(*ast.SequenceNode); ok {
							t.Logf("      seq flow=%v start=%v end=%v entries=%d values=%d",
								seq.IsFlowStyle, seq.Start.Position, seq.End.Position, len(seq.Entries), len(seq.Values))
							for j, ent := range seq.Entries {
								var startInfo any = "<nil>"
								if ent.Start != nil {
									startInfo = ent.Start.Position
								}
								t.Logf("        entry[%d] start=%v val=(type=%v pos=%v)",
									j, startInfo,
									ent.Value.GetToken().Type, ent.Value.GetToken().Position)
							}
						}
					}
				}
			}
		})
	}
}
