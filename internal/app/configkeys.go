package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

// ConfigValue is what the file holds for one key. Value is nil when the key
// is not there or is null; Default is set only for a key that is not there.
type ConfigValue struct {
	Key     string `json:"key"`
	Set     bool   `json:"set"`
	Value   any    `json:"value,omitempty"`
	Line    int    `json:"line,omitempty"`
	Default any    `json:"default,omitempty"`

	Warnings []Warning `json:"-"` // go beside the result
}

// KeyValue is one KEY=VALUE of `config set`.
type KeyValue struct{ Key, Value string }

// ConfigGet reads one key of the config file. The file need not validate,
// but a default is known only when it does.
func ConfigGet(path, envFile, name string) (ConfigValue, error) {
	key, err := findKey(name)
	if err != nil {
		return ConfigValue{}, err
	}
	lookup, err := LoadEnvLookup(envFile)
	if err != nil {
		return ConfigValue{}, err
	}
	src, err := config.ReadFile(path)
	if err != nil {
		return ConfigValue{}, ConfigErrors(err, envFile)
	}
	cfg, cfgErr := config.ParseWithEnv(src, lookup)
	if cfgErr != nil {
		cfgErr = ConfigErrors(cfgErr, envFile)
	}

	f := configFile{src: src}
	out := ConfigValue{Key: name}
	loc, err := yamledit.Locate(src, yamledit.KeyPath(key.Path...))
	if err == nil {
		out.Line = loc.Line
	}
	out.Value, err = f.value(key)
	if errors.Is(err, yamledit.ErrNotFound) {
		if cfg == nil {
			first := AsErrors(cfgErr)[0]
			msg := "the default is unknown, because the file does not validate: " + first.Error()
			if first.Hint != "" {
				msg += " (" + first.Hint + ")"
			}
			out.Warnings = []Warning{{Code: WarnBaseInvalid, Message: msg}}
		} else if v, ok := cfg.DefaultValue(key); ok {
			out.Default = v
		}
		return out, nil
	}
	if err != nil {
		if cfgErr != nil && AsErrors(cfgErr)[0].Code == CodeYAMLSyntax {
			return ConfigValue{}, cfgErr
		}
		return ConfigValue{}, yamlError(err, cfgErr)
	}
	out.Set, out.Value = true, f.masked(key, out.Value)
	return out, nil
}

// configFile reads values as the file has them. The text of a value says how
// it was written, so it comes first; a shape package yamledit refuses, such
// as an alias, is read from the decoded document.
type configFile struct {
	src     []byte
	doc     any
	docErr  error
	decoded bool
}

func (f *configFile) document() (any, error) {
	if !f.decoded {
		f.doc, f.docErr = config.DecodeAny(f.src)
		f.decoded = true
	}
	return f.doc, f.docErr
}

// value returns the value of key, or yamledit.ErrNotFound. The schema decides
// the type of each scalar, so a section is read key by key.
func (f *configFile) value(key config.SchemaKey) (any, error) {
	var v any
	text, err := yamledit.Get(f.src, yamledit.KeyPath(key.Path...))
	if err == nil {
		v, err = key.DecodeValue(text)
	}
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) && !errors.Is(err, yamledit.ErrInvalidYAML) {
		doc, docErr := f.document()
		if docErr != nil {
			return nil, err
		}
		for _, name := range key.Path {
			m, _ := doc.(map[string]any)
			next, ok := m[name]
			if !ok {
				return nil, yamledit.ErrNotFound
			}
			doc = next
		}
		v, err = doc, nil
		if _, isString := v.(string); key.Kind == config.KeyString && v != nil && !isString {
			v = fmt.Sprint(v) // as Parse reads a number into a string
		}
	}
	if _, isMapping := v.(map[string]any); err != nil || key.Kind != config.KeySection || !isMapping {
		return v, err
	}
	section := map[string]any{}
	for _, child := range key.Children {
		v, err := f.value(child)
		if errors.Is(err, yamledit.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		section[child.Path[len(child.Path)-1]] = v
	}
	return section, nil
}

// masked returns v, the value of key, without the admin password hash: not
// at its own key, not where an alias or a merge key repeats it, and not in an
// admin section that is no mapping.
func (f *configFile) masked(key config.SchemaKey, v any) any {
	if v == nil {
		return nil
	}
	if key.Path[0] == passwordHashPath[0].Key {
		if key.String() == passwordHashKey {
			return secretMask
		}
		if _, isMapping := v.(map[string]any); key.Kind == config.KeySection && !isMapping {
			return secretMask
		}
	}
	var secret any
	if doc, err := f.document(); err == nil {
		root, _ := doc.(map[string]any)
		admin, _ := root[passwordHashPath[0].Key].(map[string]any)
		secret = admin[passwordHashPath[1].Key]
	}
	var mask func(name string, v any) any
	mask = func(name string, v any) any {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				v[k] = mask(k, e)
			}
		case []any:
			for i, e := range v {
				v[i] = mask("", e)
			}
		case string:
			if name == passwordHashPath[1].Key || v != "" && v == secret && !config.IsEnvRef(v) {
				return secretMask
			}
			return maskHashes(v)
		default:
			if name == passwordHashPath[1].Key && v != nil {
				return secretMask
			}
		}
		return v
	}
	return mask("", v)
}

// ConfigSet writes scalar keys in one edit of the file.
func ConfigSet(opts EditOptions, pairs []KeyValue) (EditResult, error) {
	var plan editPlan
	written := map[string]any{}
	for _, p := range pairs {
		key, err := editableKey(p.Key)
		if err != nil {
			return EditResult{}, err
		}
		if !key.Kind.Scalar() {
			return EditResult{}, usageError(p.Key, "takes no single value", "set the keys under it, or edit the file by hand for a list")
		}
		if _, dup := written[p.Key]; dup {
			return EditResult{}, usageError(p.Key, "is given more than once", "")
		}
		val, shown, err := typedValue(key, p.Value)
		if err != nil {
			return EditResult{}, err
		}
		written[p.Key] = shown
		plan.keys = append(plan.keys, p.Key)
		plan.ops = append(plan.ops, yamledit.Set(yamledit.KeyPath(key.Path...), yamledit.ScalarValue(val)))
	}
	plan.entryName, plan.entry = "set", written
	return editConfig(opts, func([]byte, *config.Config, envLookup) (editPlan, error) { return plan, nil })
}

func typedValue(key config.SchemaKey, text string) (val yamledit.Scalar, shown any, err error) {
	switch key.Kind {
	case config.KeyInt:
		n, err := key.ParseInt(text)
		if err != nil {
			return val, nil, usageError(key.String(), fmt.Sprintf("%q is not an integer this key can hold", text), "")
		}
		return yamledit.Int64(n), n, nil
	case config.KeyBool:
		if text != "true" && text != "false" {
			return val, nil, usageError(key.String(), fmt.Sprintf("%q is neither true nor false", text), "")
		}
		return yamledit.Bool(text == "true"), text == "true", nil
	}
	if key.String() == passwordHashKey {
		return yamledit.String(text), secretMask, nil
	}
	return yamledit.String(text), text, nil
}

// ConfigUnset removes keys or whole sections in one edit of the file. A key
// the file does not have is an error unless ifExists.
func ConfigUnset(opts EditOptions, names []string, ifExists bool) (EditResult, error) {
	var keys []config.SchemaKey
	for i, name := range names {
		key, err := editableKey(name)
		if err != nil {
			return EditResult{}, err
		}
		if key.Kind == config.KeyList {
			return EditResult{}, usageError(name, "is a list, which config unset does not remove", "edit the file by hand and run freesbc check")
		}
		if slices.Contains(names[:i], name) {
			return EditResult{}, usageError(name, "is given more than once", "")
		}
		keys = append(keys, key)
	}
	return editConfig(opts, func(src []byte, _ *config.Config, _ envLookup) (editPlan, error) {
		plan := editPlan{entryName: "unset", keys: names}
		removed := []string{}
		var missing Errors
		for _, key := range keys {
			path := yamledit.KeyPath(key.Path...)
			switch _, err := yamledit.Locate(src, path); {
			case errors.Is(err, yamledit.ErrNotFound):
				missing.List = append(missing.List, Error{
					Code: CodeNotFound, Key: key.String(), Message: "the file does not have this key", Hint: "pass --if-exists to accept that",
				})
			case err != nil:
				return editPlan{}, err
			default:
				removed = append(removed, key.String())
				plan.ops = append(plan.ops, yamledit.Delete(path))
			}
		}
		if len(missing.List) > 0 && !ifExists {
			return editPlan{}, &missing
		}
		plan.entry = removed
		return plan, nil
	})
}

func usageError(key, msg, hint string) *Error {
	return &Error{Code: CodeUsage, Key: key, Message: msg, Hint: hint}
}

// findKey returns the schema key called name. What is not a key may hold a
// secret typed in the wrong place (admin.password_hash=... after config get),
// so only the part before "=" is repeated, and the hint names schema keys only.
func findKey(name string) (config.SchemaKey, error) {
	key, ok := config.FindSchemaKey(name)
	if ok {
		return key, nil
	}
	name, _, _ = strings.Cut(name, "=")
	var hint string
	if _, ok := config.FindSchemaKey(name); ok {
		hint = "pass the key alone, without =VALUE"
	} else if strings.HasPrefix(name, "edge.carriers.") {
		hint = "freesbc carrier get NAME shows one carrier"
	} else if keys := closeKeys(name); len(keys) > 0 {
		hint = "did you mean " + strings.Join(keys, " or ") + "?"
	} else {
		hint = sectionHint(name)
	}
	return key, &Error{Code: CodeUsage, Message: fmt.Sprintf("%q is not a key of the config", name), Hint: hint}
}

// sectionHint lists the keys of the section named by the longest leading part
// of name that is one, or the top level. Where one of them is a section too, it
// says how to list that one: any name under a section that is no key does it.
func sectionHint(name string) string {
	hint, keys := "the top-level keys are ", config.Schema()
	for i := strings.LastIndex(name, "."); i >= 0; i = strings.LastIndex(name[:i], ".") {
		if key, ok := config.FindSchemaKey(name[:i]); ok && key.Kind == config.KeySection {
			hint, keys = "the keys of "+key.String()+" are ", key.Children
			break
		}
	}
	var names []string
	for _, k := range keys {
		names = append(names, k.String())
	}
	hint += strings.Join(names, ", ")
	if i := slices.IndexFunc(keys, func(k config.SchemaKey) bool { return k.Kind == config.KeySection }); i >= 0 {
		hint += fmt.Sprintf("; freesbc config get %s.x lists the keys of %[1]s, and so for every section", names[i])
	}
	return hint
}

// closeKeys returns the schema keys name most likely stands for. The first of
// these that finds any decides: the spelling is right but for separators and
// case, a plural is wrong too, or there is one typo. In the first two a whole
// key wins over the last parts of one. Keys that fit equally well are all
// returned, and none when nothing is close.
func closeKeys(name string) []string {
	typed := keyWords(name)
	joined, singular := strings.Join(typed, ""), singulars(typed)
	var found [5][]string
	var walk func([]config.SchemaKey)
	walk = func(keys []config.SchemaKey) {
		for _, k := range keys {
			for i := range k.Path {
				words := keyWords(strings.Join(k.Path[i:], "."))
				rank := -1
				switch {
				case strings.Join(words, "") == joined:
					rank = 0
				case slices.Equal(singulars(words), singular):
					rank = 2
				case oneTypo(singular, singulars(words)):
					rank = 4
				}
				if rank >= 0 {
					if i > 0 && rank < 4 {
						rank++
					}
					found[rank] = append(found[rank], k.String())
				}
			}
			walk(k.Children)
		}
	}
	walk(config.Schema())
	for _, keys := range found {
		if len(keys) > 0 {
			return keys
		}
	}
	return nil
}

// keyWords splits a key into lowercase words.
func keyWords(key string) []string {
	return strings.FieldsFunc(strings.ToLower(key), func(r rune) bool { return strings.ContainsRune("._-", r) })
}

// singulars returns words without their plural "s". Short words keep it: tls
// and tcps are not plurals. The result is compared word by word, because in
// a joined word (listenwss, listentcps) the "s" may belong to a short one.
func singulars(words []string) []string {
	out := slices.Clone(words)
	for i, w := range out {
		if len(w) > 4 {
			out[i] = strings.TrimSuffix(w, "s")
		}
	}
	return out
}

// oneTypo is true when a and b differ in one word, by one letter added, left
// out or replaced, or by two neighbors swapped. A word under five letters has
// to match, because there one letter makes another word (dtls, tls).
func oneTypo(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	typos := 0
	for i, x := range a {
		y := b[i]
		if x == y {
			continue
		}
		if min(len(x), len(y)) < 5 {
			return false
		}
		for x != "" && y != "" && x[0] == y[0] {
			x, y = x[1:], y[1:]
		}
		for x != "" && y != "" && x[len(x)-1] == y[len(y)-1] {
			x, y = x[:len(x)-1], y[:len(y)-1]
		}
		swapped := len(x) == 2 && len(y) == 2 && x[0] == y[1] && x[1] == y[0]
		if max(len(x), len(y)) > 1 && !swapped {
			return false
		}
		typos++
	}
	return typos == 1
}

// editableKey is findKey for a command that changes the key. It refuses the
// switch nodes and the carriers, which have their own commands.
func editableKey(name string) (config.SchemaKey, error) {
	for _, owned := range []struct{ key, hint string }{
		{"edge.switch", "use freesbc switch add, set, delete or update"},
		{"edge.switch_drain", "use freesbc switch drain or undrain"},
		{"edge.carriers", "use freesbc carrier add, set, update or delete"},
		{"edge.carrier_sources", "use freesbc carrier source add, set or delete"},
	} {
		if name == owned.key || strings.HasPrefix(name, owned.key+".") || strings.HasPrefix(name, owned.key+"[") {
			return config.SchemaKey{}, usageError(owned.key, "has its own command", owned.hint)
		}
	}
	if name == "edge" {
		return config.SchemaKey{}, usageError(name, "holds the switch nodes and the carriers, which have their own commands",
			"name a key under edge, or use freesbc switch and freesbc carrier")
	}
	return findKey(name)
}
