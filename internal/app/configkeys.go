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

	out := ConfigValue{Key: name}
	loc, err := yamledit.Locate(src, yamledit.KeyPath(key.Path...))
	if errors.Is(err, yamledit.ErrNotFound) {
		if cfg != nil {
			if v, ok := cfg.DefaultValue(key); ok {
				out.Default = v
			}
		}
		return out, nil
	}
	if err != nil {
		return ConfigValue{}, yamlError(err, cfgErr)
	}
	out.Set, out.Line = true, loc.Line
	if out.Value, err = fileValue(src, key); err != nil {
		return ConfigValue{}, yamlError(err, cfgErr)
	}
	return out, nil
}

// fileValue decodes the value src has for key. The schema decides the type
// of each scalar, so a section is read key by key.
func fileValue(src []byte, key config.SchemaKey) (any, error) {
	path := yamledit.KeyPath(key.Path...)
	text, err := yamledit.Get(src, path)
	if err != nil {
		return nil, err
	}
	if key.Kind != config.KeySection {
		v, err := key.DecodeValue(text)
		if err != nil {
			return nil, &Error{Code: CodeUnsupportedYAML, Key: key.String(), Message: "the value cannot be decoded on its own"}
		}
		if v != nil && key.String() == passwordHashKey {
			v = secretMask
		}
		return v, nil
	}
	if v, err := key.DecodeValue(text); err == nil && v == nil {
		return nil, nil
	}
	section := map[string]any{}
	for _, child := range key.Children {
		v, err := fileValue(src, child)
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

// ConfigSet writes one or more scalar keys in one edit of the file.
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
		plan.ops = append(plan.ops, yamledit.Set(yamledit.KeyPath(key.Path...), yamledit.ScalarValue(val)))
	}
	plan.entryName, plan.entry = "set", written
	return editConfig(opts, func([]byte, *config.Config) (editPlan, error) { return plan, nil })
}

// typedValue reads text as the key's type, for the file and for the result.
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
	return editConfig(opts, func(src []byte, _ *config.Config) (editPlan, error) {
		plan := editPlan{entryName: "unset"}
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
// so only the part before "=" is repeated, and never a bcrypt hash.
func findKey(name string) (config.SchemaKey, error) {
	key, ok := config.FindSchemaKey(name)
	if ok {
		return key, nil
	}
	name, _, _ = strings.Cut(name, "=")
	name = bcryptText.ReplaceAllLiteralString(name, secretMask)
	hint := "docs/config.md lists every key"
	if strings.HasPrefix(name, "edge.carriers.") {
		hint = "freesbc config get edge.carriers shows every carrier"
	}
	return key, &Error{Code: CodeUsage, Message: fmt.Sprintf("%q is not a key of the config", name), Hint: hint}
}

// editableKey is findKey for a command that changes the key. The lists and
// the carrier map of edge have commands that know their entries.
func editableKey(name string) (config.SchemaKey, error) {
	for _, owned := range []struct{ key, command string }{
		{"edge.switch", "freesbc switch"},
		{"edge.carriers", "freesbc carrier"},
		{"edge.carrier_sources", "freesbc carrier source"},
	} {
		if name == owned.key || strings.HasPrefix(name, owned.key+".") || strings.HasPrefix(name, owned.key+"[") {
			return config.SchemaKey{}, usageError(owned.key, "has its own command", "use "+owned.command)
		}
	}
	if name == "edge" {
		return config.SchemaKey{}, usageError(name, "holds the switch nodes and the carriers, which have their own commands",
			"use freesbc switch, freesbc carrier or freesbc carrier source, or name a key under edge")
	}
	return findKey(name)
}
