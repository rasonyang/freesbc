package yamledit

import (
	"errors"
	"math"
	"reflect"
	"time"
	"unicode/utf8"
)

// validateOpUTF8 refuses any operation carrying invalid UTF-8 strings, since
// YAML text is UTF-8 and double-quoting would silently replace bad bytes with
// U+FFFD.
func validateOpUTF8(op Op) error {
	for _, seg := range op.path {
		if !seg.IsIndex && !utf8.ValidString(seg.Key) {
			return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in path key")
		}
	}
	switch op.kind {
	case opSet:
		switch op.val.kind {
		case valueScalar:
			if op.val.scalar.kind == scalarString && !utf8.ValidString(op.val.scalar.s) {
				return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in string value")
			}
		case valueList:
			for _, it := range op.val.items {
				if it.kind == scalarString && !utf8.ValidString(it.s) {
					return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in list item")
				}
			}
		case valueMapping:
			for _, f := range op.val.fields {
				if !utf8.ValidString(f.Key) {
					return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in mapping key")
				}
				if f.Value.kind == scalarString && !utf8.ValidString(f.Value.s) {
					return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in mapping field value")
				}
			}
		}
	case opListAppend, opListRemove:
		if op.scalar.kind == scalarString && !utf8.ValidString(op.scalar.s) {
			return refuse(ErrUnsupportedShape, op.path, 0, 0, "invalid UTF-8 in list item")
		}
	}
	return nil
}

// verifyPostCondition enforces invariant 2 directly inside Apply: the output
// must parse cleanly and decode into the exact same tree as src with only op
// applied. Any discrepancy (including a silent no-op that dropped an edit or a
// corrupted splice) is refused with a typed *RefusalError rather than returned.
func verifyPostCondition(src, out []byte, li *lineIndex, op Op) error {
	if _, _, perr := parseSource(out); perr != nil {
		if errors.Is(perr, ErrTabIndentation) {
			return perr
		}
		if line, col, hasTab := li.findTabInCommentIndent(); hasTab {
			return refuse(ErrTabIndentation, op.path, line, col, "tab before comment is rejected after indent change")
		}
		return refuse(ErrUnsupportedShape, op.path, 0, 0, "edited document failed to parse")
	}

	var beforeAny any
	if err := unmarshalSafe(src, &beforeAny); err != nil {
		return refuse(ErrUnsupportedShape, op.path, 0, 0, "input document could not be decoded for verification")
	}
	var afterAny any
	if err := unmarshalSafe(out, &afterAny); err != nil {
		return refuse(ErrUnsupportedShape, op.path, 0, 0, "edited document failed to decode")
	}

	expectedAny, ok := applyOpToTree(deepCopyAny(beforeAny), op)
	if !ok {
		return refuse(ErrUnsupportedShape, op.path, 0, 0, "operation could not be verified against decoded tree")
	}
	if !yamlValuesEqual(afterAny, expectedAny) {
		return refuse(ErrUnsupportedShape, op.path, 0, 0, "edited document did not match requested change")
	}
	return nil
}

func applyOpToTree(root any, op Op) (any, bool) {
	switch op.kind {
	case opSet:
		return setInTree(root, op.path, valueToAny(op.val))
	case opDelete:
		return deleteInTree(root, op.path)
	case opListAppend:
		return listAppendInTree(root, op.path, scalarToAnyVal(op.scalar))
	case opListRemove:
		return listRemoveInTree(root, op.path, scalarToAnyVal(op.scalar))
	default:
		return nil, false
	}
}

func setInTree(root any, path Path, val any) (any, bool) {
	if root == nil {
		if path[0].IsIndex {
			return nil, false
		}
		root = map[string]any{}
	}
	if len(path) == 1 {
		seg := path[0]
		if seg.IsIndex {
			sl, ok := root.([]any)
			if !ok || seg.Index < 0 || seg.Index >= len(sl) {
				return nil, false
			}
			sl[seg.Index] = val
			return sl, true
		}
		m, ok := root.(map[string]any)
		if !ok {
			return nil, false
		}
		m[seg.Key] = val
		return m, true
	}

	var cur any = root
	for i := 0; i < len(path)-1; i++ {
		seg := path[i]
		if seg.IsIndex {
			sl, ok := cur.([]any)
			if !ok || seg.Index < 0 || seg.Index >= len(sl) {
				return nil, false
			}
			cur = sl[seg.Index]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg.Key]
		if !exists || next == nil {
			if path[i+1].IsIndex {
				return nil, false
			}
			nm := map[string]any{}
			m[seg.Key] = nm
			cur = nm
			continue
		}
		cur = next
	}
	last := path[len(path)-1]
	if last.IsIndex {
		sl, ok := cur.([]any)
		if !ok || last.Index < 0 || last.Index >= len(sl) {
			return nil, false
		}
		sl[last.Index] = val
		return root, true
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return nil, false
	}
	m[last.Key] = val
	return root, true
}

func deleteInTree(root any, path Path) (any, bool) {
	if root == nil {
		return nil, true
	}
	if len(path) == 1 {
		seg := path[0]
		if seg.IsIndex {
			sl, ok := root.([]any)
			if !ok || seg.Index < 0 || seg.Index >= len(sl) {
				return root, true
			}
			return append(sl[:seg.Index], sl[seg.Index+1:]...), true
		}
		m, ok := root.(map[string]any)
		if !ok {
			return nil, false
		}
		delete(m, seg.Key)
		return m, true
	}

	var cur any = root
	for i := 0; i < len(path)-1; i++ {
		seg := path[i]
		if seg.IsIndex {
			sl, ok := cur.([]any)
			if !ok || seg.Index < 0 || seg.Index >= len(sl) {
				return root, true
			}
			cur = sl[seg.Index]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg.Key]
		if !exists || next == nil {
			return root, true
		}
		cur = next
	}
	last := path[len(path)-1]
	if last.IsIndex {
		sl, ok := cur.([]any)
		if !ok || last.Index < 0 || last.Index >= len(sl) {
			return root, true
		}
		newSl := append(sl[:last.Index], sl[last.Index+1:]...)
		return setInTree(root, path[:len(path)-1], newSl)
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return nil, false
	}
	delete(m, last.Key)
	return root, true
}

func listAppendInTree(root any, path Path, item any) (any, bool) {
	if root == nil {
		return setInTree(root, path, []any{item})
	}
	cur, exists, ok := getInTree(root, path)
	if !ok {
		return nil, false
	}
	if !exists || cur == nil {
		return setInTree(root, path, []any{item})
	}
	sl, ok := cur.([]any)
	if !ok {
		return nil, false
	}
	return setInTree(root, path, append(sl, item))
}

func listRemoveInTree(root any, path Path, item any) (any, bool) {
	if root == nil {
		return nil, true
	}
	cur, exists, ok := getInTree(root, path)
	if !ok {
		return nil, false
	}
	if !exists || cur == nil {
		return root, true
	}
	sl, ok := cur.([]any)
	if !ok {
		return nil, false
	}
	for i, e := range sl {
		if yamlValuesEqual(e, item) {
			newSl := append(sl[:i], sl[i+1:]...)
			return setInTree(root, path, newSl)
		}
	}
	return root, true
}

func getInTree(root any, path Path) (val any, exists bool, ok bool) {
	cur := root
	for i, seg := range path {
		if seg.IsIndex {
			sl, isSl := cur.([]any)
			if !isSl {
				return nil, false, false
			}
			if seg.Index < 0 || seg.Index >= len(sl) {
				return nil, false, true
			}
			cur = sl[seg.Index]
			continue
		}
		m, isMap := cur.(map[string]any)
		if !isMap {
			if cur == nil {
				return nil, false, true
			}
			return nil, false, false
		}
		v, found := m[seg.Key]
		if !found {
			// Check whether remaining segments try to index into a non-existent map.
			for j := i + 1; j < len(path); j++ {
				if path[j].IsIndex {
					return nil, false, false
				}
			}
			return nil, false, true
		}
		cur = v
	}
	return cur, true, true
}

func scalarToAnyVal(s Scalar) any {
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

func valueToAny(v Value) any {
	switch v.kind {
	case valueScalar:
		return scalarToAnyVal(v.scalar)
	case valueList:
		sl := make([]any, len(v.items))
		for i, it := range v.items {
			sl[i] = scalarToAnyVal(it)
		}
		return sl
	case valueMapping:
		m := make(map[string]any, len(v.fields))
		for _, f := range v.fields {
			m[f.Key] = scalarToAnyVal(f.Value)
		}
		return m
	default:
		return nil
	}
}

func deepCopyAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCopyAny(val)
		}
		return out
	case map[any]any:
		out := make(map[any]any, len(x))
		for k, val := range x {
			out[k] = deepCopyAny(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCopyAny(val)
		}
		return out
	default:
		return v
	}
}

func yamlValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	// Normalize integer representations (goccy/go-yaml decodes non-negative
	// integers as uint64 and negative integers as int64).
	if ai, aIsSigned, aIsInt := asIntPair(a); aIsInt {
		if bi, bIsSigned, bIsInt := asIntPair(b); bIsInt {
			if aIsSigned && bIsSigned {
				return ai.s == bi.s
			}
			if !aIsSigned && !bIsSigned {
				return ai.u == bi.u
			}
			if aIsSigned {
				return ai.s >= 0 && uint64(ai.s) == bi.u
			}
			return bi.s >= 0 && a.(uint64) == uint64(bi.s)
		}
		return false
	}

	switch av := a.(type) {
	case float64:
		bv, ok := b.(float64)
		if !ok {
			return false
		}
		return av == bv || (math.IsNaN(av) && math.IsNaN(bv))
	case time.Time:
		bv, ok := b.(time.Time)
		return ok && av.Equal(bv)
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !yamlValuesEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, val := range av {
			bval, exists := bv[k]
			if !exists || !yamlValuesEqual(val, bval) {
				return false
			}
		}
		return true
	case map[any]any:
		bv, ok := b.(map[any]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, val := range av {
			bval, exists := bv[k]
			if !exists || !yamlValuesEqual(val, bval) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

type intPair struct {
	s int64
	u uint64
}

func asIntPair(v any) (p intPair, signed bool, ok bool) {
	switch x := v.(type) {
	case int:
		return intPair{s: int64(x)}, true, true
	case int64:
		return intPair{s: x}, true, true
	case uint64:
		return intPair{u: x}, false, true
	default:
		return intPair{}, false, false
	}
}
