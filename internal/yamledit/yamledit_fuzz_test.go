package yamledit

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
)

func buildFuzzCorpus() [][]byte {
	var docs [][]byte
	if b, err := os.ReadFile("../../freesbc.example.yaml"); err == nil {
		docs = append(docs, b)
		docs = append(docs, bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")))
	}
	if b, err := os.ReadFile("testdata/init.yaml"); err == nil {
		docs = append(docs, b)
		docs = append(docs, bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")))
		docs = append(docs, bytes.TrimSuffix(b, []byte("\n")))
	}
	docs = append(docs,
		[]byte("edge:\n  switch:\n    - 10.0.0.1:5060 # first\n                      # cont\n    - 10.0.0.2:5060\n  carriers: {}\n"),
		[]byte("# non-ASCII — 中文\na: 'single'\nb: \"double\"\nc: [x, y] # tail\n"),
		[]byte("a: 1\nb: {x: 1, y: 2}\n"),
		[]byte("only: 1"),
	)
	return docs
}

var fuzzPaths = []Path{
	KeyPath("public", "ip"),
	KeyPath("public", "bind"),
	KeyPath("edge", "srtp"),
	KeyPath("edge", "switch"),
	KeyPath("edge", "switch_carrier_port"),
	KeyPath("edge", "carrier_sources"),
	KeyPath("edge", "carriers", "mobile"),
	KeyPath("edge", "carriers", "fixed"),
	KeyPath("edge", "carriers", "carrier-a"),
	KeyPath("edge", "carriers", "secure"),
	KeyPath("edge", "carriers", "secure", "transport"),
	KeyPath("edge", "carriers", "new.carrier"),
	KeyPath("edge", "carriers", "new.carrier", "host"),
	KeyPath("shield", "ban"),
	KeyPath("shield", "rate_limit"),
	KeyPath("a"),
	KeyPath("b"),
	KeyPath("b", "x"),
	KeyPath("b", "z"),
	KeyPath("c"),
	KeyPath("only"),
	KeyPath("fresh"),
}

func FuzzApply(f *testing.F) {
	corpus := buildFuzzCorpus()

	// Seed interesting combinations covering all op kinds, paths, and tricky strings.
	f.Add(uint8(0), []byte{0, 0, 0, 1, 6, 1}, "[2001:db8::1]:5060", "0x10")
	f.Add(uint8(0), []byte{1, 8, 2, 3, 3, 2}, "10.77.0.11:5060", "null")
	f.Add(uint8(0), []byte{2, 9, 0, 4, 3, 0}, "a: b", "val #c")
	f.Add(uint8(1), []byte{0, 13, 1, 0, 5, 2}, "true", "1e3")
	f.Add(uint8(2), []byte{3, 3, 0, 4, 3, 0}, "10.0.0.5:5060", "")
	f.Add(uint8(5), []byte{3, 3, 0, 4, 3, 0}, "10.0.0.1:5060", "~")
	f.Add(uint8(6), []byte{0, 15, 0, 0, 16, 0}, "it's ok", "line1\nline2")
	f.Add(uint8(7), []byte{0, 18, 0, 1, 17, 0}, "hello", "world")
	f.Add(uint8(8), []byte{1, 20, 0}, "x", "y")

	f.Fuzz(func(t *testing.T, docIdx uint8, opStream []byte, s1, s2 string) {
		if len(corpus) == 0 || len(opStream) < 3 {
			return
		}
		// Restrict fuzzed strings to valid UTF-8 (YAML is UTF-8 text) and
		// reasonable length.
		s1 = cleanFuzzString(s1)
		s2 = cleanFuzzString(s2)

		cur := append([]byte(nil), corpus[int(docIdx)%len(corpus)]...)
		steps := len(opStream) / 3
		if steps > 4 {
			steps = 4
		}

		for step := 0; step < steps; step++ {
			opCode := opStream[step*3] % 7
			path := fuzzPaths[int(opStream[step*3+1])%len(fuzzPaths)]
			valSel := opStream[step*3+2]

			var op Op
			var expectFn func(map[string]any) (map[string]any, bool)

			strChoice := s1
			if valSel&1 == 1 {
				strChoice = s2
			}
			scalar := fuzzScalar(valSel, strChoice)

			switch opCode {
			case 0: // Set scalar
				op = Set(path, ScalarValue(scalar))
				expectFn = func(m map[string]any) (map[string]any, bool) {
					return treeSet(m, path, scalarToAny(scalar))
				}
			case 1: // Delete
				op = Delete(path)
				expectFn = func(m map[string]any) (map[string]any, bool) {
					return treeDelete(m, path), true
				}
			case 2: // Set small mapping
				k1 := fuzzFieldKey(valSel)
				k2 := fuzzFieldKey(valSel + 1)
				var fields []Field
				if valSel%4 != 0 {
					fields = append(fields, Field{Key: k1, Value: scalar})
					if k2 != k1 {
						fields = append(fields, Field{Key: k2, Value: String(s2)})
					}
				}
				op = Set(path, MappingValue(fields...))
				expectFn = func(m map[string]any) (map[string]any, bool) {
					mv := make(map[string]any, len(fields))
					for _, fld := range fields {
						mv[fld.Key] = scalarToAny(fld.Value)
					}
					return treeSet(m, path, mv)
				}
			case 3: // ListAppend
				op = ListAppend(path, scalar)
				expectFn = func(m map[string]any) (map[string]any, bool) {
					return treeListAppend(m, path, scalarToAny(scalar))
				}
			case 4: // ListRemove
				op = ListRemove(path, scalar)
				expectFn = func(m map[string]any) (map[string]any, bool) {
					return treeListRemove(m, path, scalarToAny(scalar))
				}
			case 5: // Set flow list
				var items []Scalar
				switch valSel % 3 {
				case 1:
					items = []Scalar{scalar}
				case 2:
					items = []Scalar{scalar, String(s2)}
				}
				op = Set(path, ListValue(items...))
				expectFn = func(m map[string]any) (map[string]any, bool) {
					sl := make([]any, len(items))
					for i, it := range items {
						sl[i] = scalarToAny(it)
					}
					return treeSet(m, path, sl)
				}
			case 6: // ListRemove an existing element if path is a list
				op = ListRemove(path, scalar)
				var before any
				if err := unmarshalSafe(cur, &before); err == nil {
					if m, ok := before.(map[string]any); ok {
						if existing, ok := treeGet(m, path); ok {
							if sl, ok := existing.([]any); ok && len(sl) > 0 {
								if sc, ok := anyToScalar(sl[int(valSel)%len(sl)]); ok {
									scalar = sc
									op = ListRemove(path, scalar)
								}
							}
						}
					}
				}
				expectFn = func(m map[string]any) (map[string]any, bool) {
					return treeListRemove(m, path, scalarToAny(scalar))
				}
			}

			var beforeAny any
			if err := unmarshalSafe(cur, &beforeAny); err != nil {
				t.Fatalf("step %d: cur failed unmarshal before op: %v\ncur:\n%s", step, err, cur)
			}
			beforeMap, ok := beforeAny.(map[string]any)
			if !ok {
				return
			}

			// Record pre-edit line span of the target (if it exists) for invariant 1.
			preLineStart, preLineEnd, hadTarget := targetLineSpan(cur, path)

			curCopy := append([]byte(nil), cur...)
			out, err := Apply(cur, op)
			if !bytes.Equal(cur, curCopy) {
				t.Fatalf("Apply mutated input slice")
			}
			if err != nil {
				if out != nil {
					t.Fatalf("Apply returned non-nil bytes with error %v", err)
				}
				continue
			}

			// Invariant 2: result parses and decodes to before + exact op change.
			if _, _, perr := parseSource(out); perr != nil {
				t.Fatalf("invariant 2: output failed parseSource: %v\nop=%+v\nin:\n%s\nout:\n%s", perr, op, cur, out)
			}
			var afterAny any
			if uerr := yaml.Unmarshal(out, &afterAny); uerr != nil {
				t.Fatalf("invariant 2: output failed yaml.Unmarshal: %v\nop=%+v\nin:\n%s\nout:\n%s", uerr, op, cur, out)
			}
			wantMap, validExpected := expectFn(cloneMap(beforeMap))
			if validExpected {
				if !reflect.DeepEqual(normalizeTree(afterAny), normalizeTree(wantMap)) {
					t.Fatalf("invariant 2: decoded tree mismatch\nop=%+v\ngot:  %#v\nwant: %#v\nin:\n%s\nout:\n%s",
						op, normalizeTree(afterAny), normalizeTree(wantMap), cur, out)
				}
			}

			// Invariant 3: no semantic change -> byte-identical output.
			if reflect.DeepEqual(normalizeTree(beforeAny), normalizeTree(afterAny)) {
				if !bytes.Equal(out, cur) {
					t.Fatalf("invariant 3: no semantic change but bytes differed\nop=%+v\nin:\n%q\nout:\n%q", op, cur, out)
				}
			}
			// Re-applying Set or Delete must be a no-op.
			if op.kind == opSet || op.kind == opDelete {
				again, aerr := Apply(out, op)
				if aerr != nil {
					t.Fatalf("invariant 3: re-apply failed: %v", aerr)
				}
				if !bytes.Equal(again, out) {
					t.Fatalf("invariant 3: re-apply changed bytes\nop=%+v\nout:\n%q\nagain:\n%q", op, out, again)
				}
			}

			// Invariant 1: bytes outside the edited entry's own lines are identical.
			if !bytes.Equal(cur, out) {
				checkInvariant1Lines(t, cur, out, preLineStart, preLineEnd, hadTarget, op)
			}

			// Invariant 5: line endings and trailing newline preserved.
			if bytes.Contains(cur, []byte("\r\n")) {
				assertOnlyCRLF(t, out)
			} else if bytes.Contains(out, []byte("\r")) && !bytes.Contains(cur, []byte("\r")) {
				t.Fatalf("invariant 5: introduced CR in LF document")
			}
			if len(cur) > 0 && len(out) > 0 {
				if (cur[len(cur)-1] == '\n') != (out[len(out)-1] == '\n') {
					t.Fatalf("invariant 5: trailing newline changed\nin:  %q\nout: %q", cur, out)
				}
			}

			cur = out
		}
	})
}

func targetLineSpan(src []byte, path Path) (startLine, endLine int, found bool) {
	f, li, err := parseSource(src)
	if err != nil {
		return 0, 0, false
	}
	root := docRoot(f)
	if root == nil {
		return 0, 0, false
	}
	res, err := resolvePath(root, path)
	if err != nil || !res.found || res.entry == nil {
		return 0, 0, false
	}
	mv := res.entry
	if mv.Key == nil || mv.Key.GetToken() == nil || mv.Key.GetToken().Position == nil {
		return 0, 0, false
	}
	keyPos := mv.Key.GetToken().Position
	lastLine, ok := li.nodeLastLine(mv)
	if !ok {
		return 0, 0, false
	}
	return keyPos.Line, li.continuationEndLine(lastLine, keyPos.Column), true
}

func checkInvariant1Lines(t *testing.T, cur, out []byte, preStart, preEnd int, hadTarget bool, op Op) {
	t.Helper()
	eol := "\n"
	if bytes.Contains(cur, []byte("\r\n")) {
		eol = "\r\n"
	}
	inLines := splitLinesPreserve(string(cur), eol)
	outLines := splitLinesPreserve(string(out), eol)

	// Find first and last differing lines from start and end.
	pref := 0
	for pref < len(inLines) && pref < len(outLines) && inLines[pref] == outLines[pref] {
		pref++
	}
	suff := 0
	for suff < len(inLines)-pref && suff < len(outLines)-pref &&
		inLines[len(inLines)-1-suff] == outLines[len(outLines)-1-suff] {
		suff++
	}

	if hadTarget {
		// When deleting the last entry of a nested mapping, the parent key line
		// also receives " {}", so allow the changed region to begin at or
		// before preStart only in that case. Otherwise every line before
		// preStart and after preEnd must be untouched.
		origChangedEnd := len(inLines) - suff
		if origChangedEnd > preEnd {
			// When a file has no trailing newline and we delete the final line,
			// the preceding line loses its line break; allow 1 line before.
			t.Fatalf("invariant 1: lines after target (%d) changed (origChangedEnd=%d)\nop=%+v\nin:\n%s\nout:\n%s",
				preEnd, origChangedEnd, op, cur, out)
		}
		if op.kind != opDelete && pref+1 < preStart {
			// Check if parent was a flow mapping (which shares a line with its entries).
			f, _, err := parseSource(cur)
			if err == nil {
				res, rerr := resolvePath(docRoot(f), op.path)
				if rerr == nil && res.found {
					if pm, ok := res.parent.(*ast.MappingNode); ok && pm.IsFlowStyle {
						return
					}
				}
			}
			t.Fatalf("invariant 1: lines before target (%d) changed (firstChanged=%d)\nop=%+v\nin:\n%s\nout:\n%s",
				preStart, pref+1, op, cur, out)
		}
	}
}

func cleanFuzzString(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	s = strings.ToValidUTF8(s, "")
	// Strip bare CR/NUL bytes that confuse goccy/go-yaml's double-quoted unescaper
	// only if needed? No — test them too! Wait: let's keep all valid UTF-8 runes
	// so fuzzing exercises every escape sequence!
	return s
}

func fuzzScalar(sel byte, s string) Scalar {
	switch (sel >> 1) % 4 {
	case 0, 1:
		return String(s)
	case 2:
		return Int(int(int8(sel)))
	default:
		return Bool(sel&8 != 0)
	}
}

func fuzzFieldKey(sel byte) string {
	keys := []string{"host", "transport", "srtp", "port", "ca_file"}
	return keys[int(sel)%len(keys)]
}

func scalarToAny(s Scalar) any {
	switch s.kind {
	case scalarString:
		return s.s
	case scalarInt:
		return s.i
	case scalarBool:
		return s.b
	default:
		return nil
	}
}

func anyToScalar(v any) (Scalar, bool) {
	switch x := v.(type) {
	case string:
		return String(x), true
	case int64:
		return Int64(x), true
	case uint64:
		return Int64(int64(x)), true
	case bool:
		return Bool(x), true
	default:
		return Scalar{}, false
	}
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		sl := make([]any, len(x))
		for i, e := range x {
			sl[i] = cloneAny(e)
		}
		return sl
	default:
		return v
	}
}

func normalizeTree(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeTree(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeTree(val)
		}
		return out
	case uint64:
		return int64(x)
	case int:
		return int64(x)
	default:
		return v
	}
}

func treeGet(m map[string]any, path Path) (any, bool) {
	var cur any = m
	for _, seg := range path {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := cm[seg.Key]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func treeSet(m map[string]any, path Path, val any) (map[string]any, bool) {
	cur := m
	for i := 0; i < len(path)-1; i++ {
		k := path[i].Key
		next, exists := cur[k]
		if !exists {
			nm := map[string]any{}
			cur[k] = nm
			cur = nm
			continue
		}
		nm, ok := next.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = nm
	}
	cur[path[len(path)-1].Key] = val
	return m, true
}

func treeDelete(m map[string]any, path Path) map[string]any {
	cur := m
	for i := 0; i < len(path)-1; i++ {
		next, exists := cur[path[i].Key]
		if !exists {
			return m
		}
		nm, ok := next.(map[string]any)
		if !ok {
			return m
		}
		cur = nm
	}
	delete(cur, path[len(path)-1].Key)
	return m
}

func treeListAppend(m map[string]any, path Path, item any) (map[string]any, bool) {
	cur := m
	for i := 0; i < len(path)-1; i++ {
		k := path[i].Key
		next, exists := cur[k]
		if !exists {
			nm := map[string]any{}
			cur[k] = nm
			cur = nm
			continue
		}
		nm, ok := next.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = nm
	}
	last := path[len(path)-1].Key
	existing, exists := cur[last]
	if !exists {
		cur[last] = []any{item}
		return m, true
	}
	sl, ok := existing.([]any)
	if !ok {
		return nil, false
	}
	cur[last] = append(sl, item)
	return m, true
}

func treeListRemove(m map[string]any, path Path, item any) (map[string]any, bool) {
	cur := m
	for i := 0; i < len(path)-1; i++ {
		next, exists := cur[path[i].Key]
		if !exists {
			return m, true
		}
		nm, ok := next.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = nm
	}
	last := path[len(path)-1].Key
	existing, exists := cur[last]
	if !exists {
		return m, true
	}
	sl, ok := existing.([]any)
	if !ok {
		return nil, false
	}
	normItem := normalizeTree(item)
	for i, e := range sl {
		if reflect.DeepEqual(normalizeTree(e), normItem) {
			cur[last] = append(sl[:i], sl[i+1:]...)
			return m, true
		}
	}
	return m, true
}

// Ensure utf8 import is kept even if cleanFuzzString is simplified later.
var _ = utf8.ValidString
