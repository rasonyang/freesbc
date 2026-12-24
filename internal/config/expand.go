package config

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// envRef matches ${VAR_NAME}, the only supported reference syntax. Anything
// else that looks like a "${" reference (e.g. bash-style ${VAR:-default}) is
// rejected rather than silently passed through as a literal.
var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv walks a freshly unmarshalled Config and expands ${VAR} references
// in every exported string field, including slices, maps, and nested
// structs/pointers.
//
// Only fields whose Go type is string are expanded. Typed scalars (Duration,
// PortRange) and ints/bools are decoded by the strict YAML step, before
// expansion runs, so `rtp: ${R}` is a parse error ("invalid port range"),
// not an expanded value.
//
// Every substitution is recorded on c (envRedaction), because a validation
// message must never echo an expanded environment value.
//
// It must run after the strict YAML unmarshal (so syntax/unknown-key errors
// report the user's real file, with no secrets in them) and before
// withDefaults/validate (so validation sees the final, expanded values).
//
// Expanded values are never re-scanned for further ${...} references: a secret
// that happens to contain "${" is left verbatim.
func expandEnv(c *Config, lookup func(string) (string, bool)) error {
	e := newEnvExpander(lookup)
	e.walk(reflect.ValueOf(c), "config", "")
	c.envRedact = e.redact
	return e.err()
}

// ExpandValue expands the ${VAR} references of s, the value of key, as Parse
// does, also when the rest of the file does not validate.
func ExpandValue(key, s string, lookup func(string) (string, bool)) (string, error) {
	e := newEnvExpander(lookup)
	e.expandString(reflect.ValueOf(&s).Elem(), key, key)
	return s, e.err()
}

func newEnvExpander(lookup func(string) (string, bool)) *envExpander {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return &envExpander{
		seenMissing:    map[string]bool{},
		seenMissingKey: map[envUndefinedItem]bool{},
		lookup:         lookup,
	}
}

func (e *envExpander) err() error {
	if len(e.malformed) > 0 {
		return &envMalformedError{items: e.malformed}
	}
	if len(e.missing) > 0 {
		return &envUndefinedError{names: e.missing, items: e.missingItems}
	}
	return nil
}

type envExpander struct {
	lookup         func(string) (string, bool)
	missing        []string
	missingItems   []envUndefinedItem
	malformed      []envMalformedItem
	seenMissing    map[string]bool
	seenMissingKey map[envUndefinedItem]bool
	redact         envRedaction
}

// envRedaction remembers what expansion put into the Config, so text built
// from the expanded values (validation errors) can be mapped back to what the
// operator wrote. The zero value redacts nothing.
type envRedaction struct {
	// fields maps each expanded field's final value to its template, e.g.
	// "10.1.2.3:5060" -> "${FS_ADDR}:5060".
	fields map[string]string
	// values maps each substituted environment value to its variable name.
	values map[string]string
	// templates maps the dotted key of each expanded field to its template.
	templates map[string]string
}

// args returns a copy of fmt args with every string and error redacted by
// apply. Validation formats never contain a value; only their arguments can
// carry an expanded one, so redacting those leaves the rest of each message
// intact. Other types (numbers, durations) are never expanded, and converting
// them would break verbs such as %d.
func (r envRedaction) args(args []any) []any {
	if len(r.fields) == 0 {
		return args
	}
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case string:
			out[i] = r.apply(v)
		case error:
			out[i] = r.apply(v.Error())
		default:
			out[i] = a
		}
	}
	return out
}

// detail returns err for display, unless value came from ${VAR} expansion.
// Some errors quote only part of the value they reject (a regexp compile
// error shows the offending fragment), which apply cannot recognise, so for
// an expanded value the detail is withheld altogether.
func (r envRedaction) detail(value string, err error) error {
	if _, ok := r.fields[value]; ok {
		return fmt.Errorf("invalid value from %s (details withheld: it would echo the expanded environment value)", r.fields[value])
	}
	return err
}

// refs returns what the operator wrote for those of values that came from
// ${VAR} expansion, or "" when all are literal. A message that cuts down,
// normalises or compares values must then print no address: apply recognises a
// value only as expanded, and another entry's address can be the same one in
// another spelling.
func (r envRedaction) refs(values ...string) string {
	var out []string
	for _, v := range values {
		// "" is every unset key, whatever a ${VAR} that is empty expanded to.
		if t, ok := r.fields[v]; ok && v != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return strings.Join(out, ", ")
}

// apply rewrites msg so it no longer contains any expanded value: each
// expanded field value is replaced by its template, then any remaining
// occurrence of a substituted environment value by ${NAME}. Longer strings
// go first so a value that contains another is replaced whole. Both the raw
// and the %q-escaped spellings are replaced.
func (r envRedaction) apply(msg string) string {
	if len(r.fields) == 0 {
		return msg
	}
	msg = replaceLongestFirst(msg, r.fields, func(tmpl string) string { return tmpl })
	return replaceLongestFirst(msg, r.values, func(name string) string { return "${" + name + "}" })
}

// RedactEnv is envRedaction.apply for text built outside this package from c's
// values, such as an error naming a file c points at.
func (c *Config) RedactEnv(msg string) string { return c.envRedact.apply(msg) }

// EnvRedactor returns a function that hides the ${VAR} values of the file
// data in text of a process that runs it, also when the file does not
// validate. It knows each value in the spellings the process may write it in
// (spellings), so it hides more than RedactEnv. ok is false when what the
// references stand for is not all known: the file does not decode, or a
// reference does not expand. Text that may hold such a value cannot be
// redacted then.
func EnvRedactor(data []byte, lookup func(string) (string, bool)) (redact func(string) string, ok bool) {
	var c Config
	err := noPanic("config parser", func() error {
		if err := unmarshalStrict(data, &c); err != nil {
			return err
		}
		return expandEnv(&c, lookup)
	})
	if err != nil {
		// Without a reference there is no value to hide.
		if !bytes.Contains(data, []byte("${")) {
			return func(s string) string { return s }, true
		}
		return nil, false
	}
	return c.envRedact.anySpelling(), true
}

// anySpelling is apply for text in which a value may be spelled another way,
// in any case. It replaces in one pass, so a replacement is not replaced
// again.
func (r envRedaction) anySpelling() func(string) string {
	forms := map[string]string{} // spelling -> what the file says
	add := func(value, what string) {
		for _, f := range spellings(value) {
			// Both: ToLower turns some letters into one that (?i) does
			// not match with them (U+0130).
			forms[f], forms[strings.ToLower(f)] = what, what
		}
	}
	for value, name := range r.values {
		add(value, "${"+name+"}")
	}
	for value, template := range r.fields {
		add(value, template)
	}
	if len(forms) == 0 {
		return func(s string) string { return s }
	}
	// The longest first: the first alternative that matches wins.
	alternatives := slices.Collect(maps.Keys(forms))
	slices.SortFunc(alternatives, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	for i, a := range alternatives {
		alternatives[i] = regexp.QuoteMeta(a)
	}
	re := regexp.MustCompile("(?i)" + strings.Join(alternatives, "|"))
	return func(s string) string {
		return re.ReplaceAllStringFunc(s, func(found string) string {
			if what, ok := forms[strings.ToLower(found)]; ok {
				return what
			}
			return "***" // a case fold ToLower does not undo
		})
	}
}

// spellings are the ways a process may write the config value v: without the
// space around it (ParseCarrierHost), a host without its port and its trailing
// dot (finishCarrierHost lower-cases it too), an address or a prefix in its
// canonical form, and each of them quoted.
func spellings(v string) []string {
	forms := []string{v}
	v = strings.TrimSpace(v)
	host := v
	if h, _, err := net.SplitHostPort(v); err == nil {
		host = h
	}
	forms = append(forms, v, host, strings.TrimSuffix(host, "."))
	if a, err := netip.ParseAddr(host); err == nil {
		forms = append(forms, a.String(), a.Unmap().String())
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		forms = append(forms, p.String(), p.Masked().String(), p.Addr().String())
	}
	var out []string
	for _, f := range forms {
		if f == "" {
			continue
		}
		out = append(out, f)
		if q := strconv.Quote(f); q[1:len(q)-1] != f {
			out = append(out, q[1:len(q)-1])
		}
	}
	return out
}

func replaceLongestFirst(msg string, m map[string]string, repl func(string) string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		r := repl(m[k])
		msg = strings.ReplaceAll(msg, k, r)
		if q := strconv.Quote(k); q[1:len(q)-1] != k {
			msg = strings.ReplaceAll(msg, q[1:len(q)-1], r)
		}
	}
	return msg
}

// walk recurses into v, expanding any string it finds. path is a readable
// label for error messages; key is the dotted config key for Problem.Key.
func (e *envExpander) walk(v reflect.Value, path, key string) {
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface:
		if v.IsNil() {
			return
		}
		e.walk(v.Elem(), path, key)

	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			sf := t.Field(i)
			if sf.PkgPath != "" {
				continue // unexported: not settable, and not user-facing data
			}
			label := fieldLabel(sf)
			nextKey := label
			if key != "" {
				nextKey = key + "." + label
			}
			e.walk(v.Field(i), path+"."+label, nextKey)
		}

	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			e.walk(v.Index(i), fmt.Sprintf("%s[%d]", path, i), fmt.Sprintf("%s[%d]", key, i))
		}

	case reflect.Map:
		e.walkMap(v, path, key)

	case reflect.String:
		e.expandString(v, path, key)
	}
}

func (e *envExpander) walkMap(v reflect.Value, path, key string) {
	if v.IsNil() {
		return
	}
	iter := v.MapRange()
	for iter.Next() {
		mk := iter.Key()
		mv := iter.Value()
		elemPath := fmt.Sprintf("%s[%v]", path, mk.Interface())
		elemKey := fmt.Sprintf("%v", mk.Interface())
		if key != "" {
			elemKey = fmt.Sprintf("%s.%v", key, mk.Interface())
		}
		if mv.Kind() == reflect.Ptr || mv.Kind() == reflect.Interface {
			// Pointer/interface map values reference shared memory, so
			// walking them in place mutates the real data.
			e.walk(mv, elemPath, elemKey)
			continue
		}
		// Other map values aren't addressable; expand a settable copy and
		// write it back.
		nv := reflect.New(mv.Type()).Elem()
		nv.Set(mv)
		e.walk(nv, elemPath, elemKey)
		v.SetMapIndex(mk, nv)
	}
}

func (e *envExpander) expandString(v reflect.Value, path, key string) {
	if !v.CanSet() {
		return
	}
	orig := v.String()
	if !strings.Contains(orig, "${") {
		return
	}
	if snippet, ok := malformedRef(orig); ok {
		e.malformed = append(e.malformed, envMalformedItem{
			key:  key,
			text: fmt.Sprintf("%q in %s", snippet, path),
		})
		return
	}
	expanded := envRef.ReplaceAllStringFunc(orig, func(m string) string {
		name := envRef.FindStringSubmatch(m)[1]
		val, ok := e.lookup(name)
		if !ok {
			if !e.seenMissing[name] {
				e.seenMissing[name] = true
				e.missing = append(e.missing, name)
			}
			item := envUndefinedItem{name: name, key: key}
			if !e.seenMissingKey[item] {
				e.seenMissingKey[item] = true
				e.missingItems = append(e.missingItems, item)
			}
			return m
		}
		e.record(val, name)
		return val
	})
	if expanded == orig {
		return
	}
	if e.redact.fields == nil {
		e.redact.fields = map[string]string{}
		e.redact.templates = map[string]string{}
	}
	e.redact.fields[expanded] = orig
	e.redact.templates[key] = orig
	v.SetString(expanded)
}

func (e *envExpander) record(val, name string) {
	if e.redact.values == nil {
		e.redact.values = map[string]string{}
	}
	e.redact.values[val] = name
}

// fieldLabel returns the yaml tag name of a struct field, or the Go field name
// when there is no tag.
func fieldLabel(sf reflect.StructField) string {
	tag := sf.Tag.Get("yaml")
	if i := strings.IndexByte(tag, ','); i >= 0 {
		tag = tag[:i]
	}
	if tag == "" || tag == "-" {
		return sf.Name
	}
	return tag
}

// IsEnvRef reports whether s is exactly one ${VAR} reference.
func IsEnvRef(s string) bool { return envRef.FindString(s) == s && s != "" }

// malformedRef returns the first "${..." text envRef does not recognize (e.g.
// bash-style ${VAR:-default}). A well-formed reference to an unset variable is
// "missing", not "malformed".
func malformedRef(s string) (string, bool) {
	stripped := envRef.ReplaceAllString(s, "")
	if !strings.Contains(stripped, "${") {
		return "", false
	}
	rest := stripped[strings.Index(stripped, "${"):]
	if end := strings.IndexByte(rest, '}'); end >= 0 {
		rest = rest[:end+1]
	} else if len(rest) > 40 {
		rest = rest[:40] + "..."
	}
	return rest, true
}
