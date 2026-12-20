package config

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// KeyKind is the shape of the value a schema key takes in the file.
type KeyKind int

const (
	KeySection KeyKind = iota // a mapping of other schema keys
	KeyString
	KeyInt
	KeyBool
	KeyList
	KeyMap // a mapping whose keys the operator chooses (edge.carriers)
)

// Scalar reports whether the key takes a single value.
func (k KeyKind) Scalar() bool { return k == KeyString || k == KeyInt || k == KeyBool }

// SchemaKey is one dotted key of freesbc.yaml. The set is read from the yaml
// tags of Config, so it cannot drift from what Parse accepts.
type SchemaKey struct {
	Path     []string
	Kind     KeyKind
	Children []SchemaKey // KeySection only, in schema order

	field []int // index of the struct field at each step of Path
	typ   reflect.Type
}

func (k SchemaKey) String() string { return strings.Join(k.Path, ".") }

// Schema lists the top-level keys of freesbc.yaml.
func Schema() []SchemaKey { return schema }

var schema = schemaFields(reflect.TypeFor[Config](), nil, nil)

// bytesUnmarshaler is the interface through which a type reads its own YAML
// (Duration, PortRange): one scalar to the operator, whatever its Go shape.
type bytesUnmarshaler interface{ UnmarshalYAML([]byte) error }

func schemaFields(t reflect.Type, path []string, field []int) []SchemaKey {
	var out []SchemaKey
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		ft := sf.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		k := SchemaKey{
			Path:  append(path[:len(path):len(path)], fieldLabel(sf)),
			field: append(field[:len(field):len(field)], i),
			typ:   ft,
		}
		switch {
		case reflect.PointerTo(ft).Implements(reflect.TypeFor[bytesUnmarshaler]()):
			k.Kind = KeyString
		case ft.Kind() == reflect.Struct:
			k.Kind = KeySection
			k.Children = schemaFields(ft, k.Path, k.field)
		case ft.Kind() == reflect.Slice:
			k.Kind = KeyList
		case ft.Kind() == reflect.Map:
			k.Kind = KeyMap
		case ft.Kind() == reflect.Bool:
			k.Kind = KeyBool
		case ft.Kind() == reflect.String:
			k.Kind = KeyString
		case reflect.Zero(ft).CanInt(), reflect.Zero(ft).CanUint():
			k.Kind = KeyInt
		default:
			panic(fmt.Sprintf("config: %s has the unsupported type %s", k, ft))
		}
		out = append(out, k)
	}
	return out
}

// FindSchemaKey returns the schema key written as a dotted path.
func FindSchemaKey(dotted string) (SchemaKey, bool) {
	var found SchemaKey
	keys := schema
	for _, name := range strings.Split(dotted, ".") {
		ok := false
		for _, k := range keys {
			if k.Path[len(k.Path)-1] == name {
				found, keys, ok = k, k.Children, true
				break
			}
		}
		if !ok {
			return SchemaKey{}, false
		}
	}
	return found, true
}

// ParseInt reads s as a decimal integer that fits the field of a KeyInt key.
func (k SchemaKey) ParseInt(s string) (int64, error) {
	if reflect.Zero(k.typ).CanUint() {
		n, err := strconv.ParseUint(s, 10, k.typ.Bits())
		return int64(n), err
	}
	return strconv.ParseInt(s, 10, k.typ.Bits())
}

// DecodeValue decodes the text of the key's value as the file has it. A null
// is nil. A value of the wrong type for the key is returned in the type it
// has, so a file that does not validate can still be read.
func (k SchemaKey) DecodeValue(text string) (any, error) {
	v, err := decodeYAML([]byte(text))
	if err != nil {
		return nil, err
	}
	if f, ok := v.(float64); ok && nonFinite(f) != "" {
		return strings.TrimSpace(text), nil
	}
	v = jsonSafe(v)
	switch v.(type) {
	case nil, string, []any, map[string]any:
	default:
		// A number or a boolean where a string goes (node_name: 010): the
		// decoded value would not be what the operator wrote.
		if k.Kind == KeyString {
			return strings.TrimSpace(text), nil
		}
	}
	var n int64
	if k.Kind == KeyInt && v != nil && yaml.Unmarshal([]byte(text), &n) == nil {
		return n, nil
	}
	return v, nil
}

// DecodeAny decodes YAML without a schema, with anchors, aliases and merge
// keys resolved, into values encoding/json accepts. Its error does not quote
// src.
func DecodeAny(src []byte) (any, error) {
	v, err := decodeYAML(src)
	return jsonSafe(v), err
}

// nonFinite is the YAML text of a float JSON has no number for, else "".
func nonFinite(f float64) string {
	switch {
	case math.IsNaN(f):
		return ".nan"
	case math.IsInf(f, 1):
		return ".inf"
	case math.IsInf(f, -1):
		return "-.inf"
	}
	return ""
}

// jsonSafe replaces each non-finite float in v by its YAML text.
func jsonSafe(v any) any {
	switch v := v.(type) {
	case float64:
		if text := nonFinite(v); text != "" {
			return text
		}
	case []any:
		for i := range v {
			v[i] = jsonSafe(v[i])
		}
	case map[string]any:
		for name := range v {
			v[name] = jsonSafe(v[name])
		}
	}
	return v
}

func decodeYAML(src []byte) (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			v, err = nil, errors.New(decoderPanicMsg)
		}
	}()
	if err := yaml.Unmarshal(src, &v); err != nil {
		return nil, errors.New("the YAML cannot be decoded")
	}
	return v, nil
}

// DefaultValue returns the value c has for a key its file does not name, in
// a form the file accepts, and false when there is none: an empty string, a
// zero number, a list, a map, or a key of an optional section c does not
// have. A section gives a mapping of its keys that have one. A value taken
// from a ${VAR} (public.bind defaults to public.ip) is returned as written.
func (c *Config) DefaultValue(k SchemaKey) (any, bool) {
	if k.Kind == KeySection {
		m := map[string]any{}
		for _, child := range k.Children {
			if v, ok := c.DefaultValue(child); ok {
				m[child.Path[len(child.Path)-1]] = v
			}
		}
		return m, len(m) > 0
	}
	v := reflect.ValueOf(c).Elem()
	for _, i := range k.field {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return nil, false
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, false
		}
		v = v.Elem()
	}
	if k.Kind == KeyBool {
		return v.Bool(), true
	}
	if v.IsZero() || !k.Kind.Scalar() {
		return nil, false
	}
	switch t := v.Interface().(type) {
	case PortRange:
		return fmt.Sprintf("%d-%d", t.Min, t.Max), true
	case Duration:
		return time.Duration(t).String(), true
	}
	if k.String() == "public.bind" { // the one default taken from another key
		if tmpl, ok := c.envRedact.templates["public.ip"]; ok {
			return tmpl, true
		}
	}
	return v.Interface(), true
}
