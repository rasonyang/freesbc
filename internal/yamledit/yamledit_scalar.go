package yamledit

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

type scalarKind uint8

const (
	scalarString scalarKind = iota + 1
	scalarInt
	scalarBool
)

// Scalar is a typed YAML scalar value: a string, an integer, or a boolean.
type Scalar struct {
	kind scalarKind
	s    string
	i    int64
	b    bool
}

// String returns a string Scalar.
func String(v string) Scalar { return Scalar{kind: scalarString, s: v} }

// Int returns an integer Scalar.
func Int(v int) Scalar { return Scalar{kind: scalarInt, i: int64(v)} }

// Int64 returns an int64 Scalar.
func Int64(v int64) Scalar { return Scalar{kind: scalarInt, i: v} }

// Bool returns a boolean Scalar.
func Bool(v bool) Scalar { return Scalar{kind: scalarBool, b: v} }

// Field is one ordered key-value entry in a block mapping Value.
type Field struct {
	Key   string
	Value Scalar
}

type valueKind uint8

const (
	valueScalar valueKind = iota + 1
	valueMapping
	valueList
)

// Value is a YAML value written by Set: a scalar, an ordered block mapping of
// scalars, or a flow list of scalars.
type Value struct {
	kind       valueKind
	scalar     Scalar
	fields     []Field
	items      []Scalar
	listQuote  quoteStyle
	blockList  bool
	listIndent int
}

// ScalarValue wraps a Scalar as a Value.
func ScalarValue(s Scalar) Value { return Value{kind: valueScalar, scalar: s} }

// StringValue returns a string scalar Value.
func StringValue(v string) Value { return ScalarValue(String(v)) }

// IntValue returns an integer scalar Value.
func IntValue(v int) Value { return ScalarValue(Int(v)) }

// MappingValue returns a block mapping Value with fields in the given order.
// An empty field list renders as {}.
func MappingValue(fields ...Field) Value {
	cp := make([]Field, len(fields))
	copy(cp, fields)
	return Value{kind: valueMapping, fields: cp}
}

// ListValue returns a flow list Value of scalars. An empty item list renders
// as [].
func ListValue(items ...Scalar) Value {
	cp := make([]Scalar, len(items))
	copy(cp, items)
	return Value{kind: valueList, items: cp}
}

// ListValueLike creates a list value in the style of the sequence at path.
// It is intended for creating a sibling key; an absent or non-sequence
// template defaults to a plain flow list.
func ListValueLike(src []byte, path Path, items ...Scalar) (Value, error) {
	val := ListValue(items...)
	f, _, err := parseSource(src)
	if err != nil {
		return val, err
	}
	res, err := resolvePath(docRoot(f), path)
	if err != nil {
		return val, err
	}
	seq, ok := res.node.(*ast.SequenceNode)
	if !ok || !res.found {
		return val, nil
	}
	val.blockList = !seq.IsFlowStyle
	if len(seq.Values) > 0 {
		val.listQuote = tokenQuoteStyle(seq.Values[0].GetToken())
	}
	if val.blockList && res.entry != nil {
		val.listIndent = seq.GetToken().Position.Column - res.entry.Key.GetToken().Position.Column
	}
	return val, nil
}

type quoteStyle uint8

const (
	quotePlain quoteStyle = iota
	quoteSingle
	quoteDouble
)

func tokenQuoteStyle(tk *token.Token) quoteStyle {
	if tk == nil {
		return quotePlain
	}
	switch tk.Type {
	case token.DoubleQuoteType:
		return quoteDouble
	case token.SingleQuoteType:
		return quoteSingle
	default:
		return quotePlain
	}
}

type scalarContext uint8

const (
	ctxBlock scalarContext = iota
	ctxFlowSeq
	ctxFlowMap
)

// formatScalar renders s as YAML text. For a string, preferred is the quoting
// style to keep from an existing token when it can safely hold the new value.
func formatScalar(s Scalar, preferred quoteStyle, ctx scalarContext) string {
	switch s.kind {
	case scalarInt:
		return strconv.FormatInt(s.i, 10)
	case scalarBool:
		return strconv.FormatBool(s.b)
	case scalarString:
		switch preferred {
		case quoteDouble:
			return formatDoubleQuoted(s.s)
		case quoteSingle:
			if q, ok := formatSingleQuoted(s.s); ok {
				return q
			}
			return formatDoubleQuoted(s.s)
		default:
			if canWritePlain(s.s, ctx) {
				return s.s
			}
			return formatDoubleQuoted(s.s)
		}
	default:
		return `""`
	}
}

// formatMappingKey renders a mapping key, quoted if the plain form would not
// round-trip as the same string.
func formatMappingKey(k string) string {
	if canWritePlainKey(k) {
		return k
	}
	return formatDoubleQuoted(k)
}

func canWritePlainKey(k string) bool {
	if !canWritePlain(k, ctxBlock) {
		return false
	}
	// A key cannot contain ':' followed by whitespace or end with ':', nor any
	// flow indicator that could confuse a key scanner.
	if strings.ContainsAny(k, ":[]{}") {
		return false
	}
	sample := []byte(k + ": 1\n")
	var m map[string]any
	if err := unmarshalSafe(sample, &m); err != nil {
		return false
	}
	if len(m) != 1 {
		return false
	}
	_, ok := m[k]
	return ok
}

// canWritePlain reports whether s can be written as an unquoted plain YAML
// scalar and decoded back by goccy/go-yaml to the exact same string.
func canWritePlain(s string, ctx scalarContext) bool {
	if s == "" {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	// Leading or trailing whitespace would be stripped by YAML.
	if isYAMLWhitespace(s[0]) || isYAMLWhitespace(s[len(s)-1]) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	if ctx != ctxBlock {
		if strings.ContainsAny(s, ",[]{}") {
			return false
		}
		if s[0] == ':' || s[0] == '?' || s[0] == '-' {
			return false
		}
	}
	// Quote strings that look like numbers (including scientific notation like
	// "1e3" which YAML 1.2 Core Schema treats as a float even when goccy/go-yaml
	// parses it as a string).
	if c := s[0]; (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.' {
		if _, err := strconv.ParseFloat(s, 64); err == nil {
			return false
		}
	}
	if !plainDecodesAsString([]byte(s+"\n"), s) {
		return false
	}
	if !plainMappingDecodesAsString([]byte("k: "+s+" # c\n"), s) {
		return false
	}
	if ctx != ctxBlock {
		if !plainFlowItemDecodesAsString([]byte("["+s+"]\n"), s) {
			return false
		}
	}
	if ctx == ctxFlowMap {
		if !plainFlowMapDecodesAsString([]byte("{k: "+s+"}\n"), s) {
			return false
		}
		if !plainFlowMapListDecodesAsString([]byte("{k: ["+s+"]}\n"), s) {
			return false
		}
	}
	return true
}

func isYAMLWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func plainDecodesAsString(doc []byte, want string) bool {
	f, err := parseSafe(doc)
	if err != nil || len(f.Docs) != 1 {
		return false
	}
	sn, ok := f.Docs[0].Body.(*ast.StringNode)
	if !ok || sn.Token == nil || sn.Token.Type != token.StringType {
		return false
	}
	var got any
	if err := unmarshalSafe(doc, &got); err != nil {
		return false
	}
	gs, ok := got.(string)
	return ok && gs == want
}

func plainMappingDecodesAsString(doc []byte, want string) bool {
	f, err := parseSafe(doc)
	if err != nil || len(f.Docs) != 1 {
		return false
	}
	m, ok := f.Docs[0].Body.(*ast.MappingNode)
	if !ok || len(m.Values) != 1 {
		return false
	}
	sn, ok := m.Values[0].Value.(*ast.StringNode)
	if !ok || sn.Token == nil || sn.Token.Type != token.StringType {
		return false
	}
	var got map[string]any
	if err := unmarshalSafe(doc, &got); err != nil {
		return false
	}
	v, ok := got["k"]
	if !ok {
		return false
	}
	gs, ok := v.(string)
	return ok && gs == want
}

func plainFlowItemDecodesAsString(doc []byte, want string) bool {
	f, err := parseSafe(doc)
	if err != nil || len(f.Docs) != 1 {
		return false
	}
	seq, ok := f.Docs[0].Body.(*ast.SequenceNode)
	if !ok || len(seq.Values) != 1 {
		return false
	}
	sn, ok := seq.Values[0].(*ast.StringNode)
	if !ok || sn.Token == nil || sn.Token.Type != token.StringType {
		return false
	}
	var got []any
	if err := unmarshalSafe(doc, &got); err != nil {
		return false
	}
	if len(got) != 1 {
		return false
	}
	gs, ok := got[0].(string)
	return ok && gs == want
}

func plainFlowMapDecodesAsString(doc []byte, want string) bool {
	if _, err := parseSafe(doc); err != nil {
		return false
	}
	var got map[string]any
	if err := unmarshalSafe(doc, &got); err != nil || len(got) != 1 {
		return false
	}
	gs, ok := got["k"].(string)
	return ok && gs == want
}

func plainFlowMapListDecodesAsString(doc []byte, want string) bool {
	if _, err := parseSafe(doc); err != nil {
		return false
	}
	var got map[string][]any
	if err := unmarshalSafe(doc, &got); err != nil || len(got) != 1 || len(got["k"]) != 1 {
		return false
	}
	gs, ok := got["k"][0].(string)
	return ok && gs == want
}

func formatSingleQuoted(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return "", false
		}
	}
	q := "'" + strings.ReplaceAll(s, "'", "''") + "'"
	var got any
	if err := unmarshalSafe([]byte(q+"\n"), &got); err != nil {
		return "", false
	}
	gs, ok := got.(string)
	if !ok || gs != s {
		return "", false
	}
	return q, true
}

func formatDoubleQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case 0:
			b.WriteString(`\0`)
		default:
			if r < 0x20 || r == 0x7f || r == 0x85 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else if r == 0x2028 || r == 0x2029 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func parseSafe(data []byte) (f *ast.File, err error) {
	defer func() {
		if r := recover(); r != nil {
			f = nil
			err = ErrInvalidYAML
		}
	}()
	return parser.ParseBytes(data, parser.ParseComments)
}

func unmarshalSafe(data []byte, dst any) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = ErrInvalidYAML
		}
	}()
	return yaml.Unmarshal(data, dst)
}

// decodedScalarEquals reports whether a decoded YAML value (from yaml.Unmarshal
// into any) matches s with the same YAML type and value.
func decodedScalarEquals(got any, s Scalar) bool {
	switch s.kind {
	case scalarString:
		gs, ok := got.(string)
		return ok && gs == s.s
	case scalarBool:
		gb, ok := got.(bool)
		return ok && gb == s.b
	case scalarInt:
		switch n := got.(type) {
		case int64:
			return n == s.i
		case uint64:
			return s.i >= 0 && uint64(s.i) == n
		case int:
			return int64(n) == s.i
		}
		return false
	default:
		return false
	}
}

func decodedNodeEquals(rawText string, val Value) bool {
	var got any
	if rawText == "" {
		got = nil
	} else if err := unmarshalSafe([]byte(rawText+"\n"), &got); err != nil {
		return false
	}
	switch val.kind {
	case valueScalar:
		return decodedScalarEquals(got, val.scalar)
	case valueList:
		sl, ok := got.([]any)
		if !ok || len(sl) != len(val.items) {
			return false
		}
		for i, item := range val.items {
			if !decodedScalarEquals(sl[i], item) {
				return false
			}
		}
		return true
	case valueMapping:
		m, ok := got.(map[string]any)
		if !ok || len(m) != len(val.fields) {
			return false
		}
		for _, f := range val.fields {
			v, exists := m[f.Key]
			if !exists || !decodedScalarEquals(v, f.Value) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
