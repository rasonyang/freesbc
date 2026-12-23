package app

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

const (
	carriersKey = "edge.carriers"
	sourcesKey  = "edge.carrier_sources"
)

// WarnFieldsRemoved is the warning of a `carrier set` that changes a field it
// does not name.
const WarnFieldsRemoved = "fields_removed"

var sourcesPath = yamledit.KeyPath("edge", "carrier_sources")

func carrierPath(name string) yamledit.Path { return yamledit.KeyPath("edge", "carriers", name) }

// carrierFields are the fields of an edge.carriers entry, in the order a new
// mapping has them, with what each is when the entry does not set it.
var carrierFields = []struct {
	name, def string
}{
	{"host", ""},
	{"transport", config.CarrierUDP},
	{"ca_file", ""},
	{"client_cert", ""},
	{"client_key", ""},
	{"srtp", config.SRTPOff},
}

// CarrierEntry is one edge.carriers entry. Every value is as written, so a
// ${VAR} stays a reference; transport and srtp are the effective ones.
type CarrierEntry struct {
	Name       string `json:"name"`
	Host       string `json:"host,omitempty"`
	Transport  string `json:"transport,omitempty"`
	SRTP       string `json:"srtp,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
	Form       string `json:"form,omitempty"` // "string" or "mapping"
}

// CarrierEntries is the result of `carrier list`, sorted by name.
type CarrierEntries struct {
	Carriers []CarrierEntry `json:"carriers"`
}

// CarrierSources is edge.carrier_sources as written, in file order.
type CarrierSources struct {
	Sources []string `json:"sources"`
}

// CarrierFlags are the fields a carrier command names; nil is not named.
type CarrierFlags struct {
	Host, Transport, SRTP, CAFile, ClientCert, ClientKey *string
}

// CarrierChanges are the changes of one `carrier update`.
type CarrierChanges struct {
	CarrierFlags
	NoCAFile, NoClientCert bool
}

// named returns the values of the flags that were given, by field.
func (f CarrierFlags) named() map[string]string {
	out := map[string]string{}
	for i, v := range []*string{f.Host, f.Transport, f.CAFile, f.ClientCert, f.ClientKey, f.SRTP} {
		if v != nil {
			out[carrierFields[i].name] = *v
		}
	}
	return out
}

func flagName(field string) string { return "--" + strings.ReplaceAll(field, "_", "-") }

// checkNamed refuses an empty value: it would be the default, or remove a
// field, without saying so.
func checkNamed(named map[string]string) error {
	for _, f := range carrierFields {
		if v, ok := named[f.name]; ok && v == "" {
			return usageError(carriersKey, flagName(f.name)+" is empty", "")
		}
	}
	return nil
}

// rawCarrier is one entry as the file has it, which need not be valid.
type rawCarrier struct {
	fields     map[string]string // the text of the known fields it has
	unknown    []string          // the other keys of a mapping
	malformed  map[string]bool   // the known fields that hold a list or a mapping
	mapping    bool
	wellFormed bool // a string, or a mapping of known fields with one value each
}

func scalarText(v any) (string, bool) {
	switch v := v.(type) {
	case nil:
		return "", true
	case map[string]any, []any:
		return "", false
	default:
		return fmt.Sprint(v), true
	}
}

func rawEntry(v any) rawCarrier {
	e := rawCarrier{fields: map[string]string{}, malformed: map[string]bool{}, wellFormed: true}
	m, ok := v.(map[string]any)
	if !ok {
		text, scalar := scalarText(v)
		if v == nil || !scalar {
			e.wellFormed = false
			return e
		}
		e.fields["host"] = strings.TrimSpace(text)
		return e
	}
	e.mapping = true
	for _, f := range carrierFields {
		if v, has := m[f.name]; has {
			text, scalar := scalarText(v)
			e.fields[f.name] = text
			if !scalar {
				e.malformed[f.name], e.wellFormed = true, false
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if _, known := e.fields[name]; !known {
			e.unknown = append(e.unknown, name)
			e.wellFormed = false
		}
	}
	return e
}

func (e rawCarrier) view(name string) CarrierEntry {
	text := func(field, def string) string {
		if v := e.fields[field]; v != "" {
			return maskHashes(v)
		}
		return def
	}
	form := "string"
	if e.mapping {
		form = "mapping"
	}
	return CarrierEntry{
		Name:       name,
		Host:       text("host", ""),
		Transport:  text("transport", config.CarrierUDP),
		SRTP:       text("srtp", config.SRTPOff),
		CAFile:     text("ca_file", ""),
		ClientCert: text("client_cert", ""),
		ClientKey:  text("client_key", ""),
		Form:       form,
	}
}

// editDocument is the decoded file, for a command that reads lists and maps
// the operator fills in.
func editDocument(src []byte, lookup envLookup, envFile string) (map[string]any, error) {
	doc, err := config.DecodeAny(src)
	if err != nil {
		if _, perr := config.ParseWithEnv(src, lookup); perr != nil {
			return nil, withLines(ConfigErrors(perr, envFile), src)
		}
		return nil, err
	}
	root, _ := doc.(map[string]any)
	edge, _ := root["edge"].(map[string]any)
	return edge, nil
}

func readCarriers(src []byte, lookup envLookup, envFile string) (map[string]rawCarrier, error) {
	edge, err := editDocument(src, lookup, envFile)
	if err != nil {
		return nil, err
	}
	m, _ := edge["carriers"].(map[string]any)
	out := map[string]rawCarrier{}
	for name, v := range m {
		out[name] = rawEntry(v)
	}
	return out, nil
}

// readForView reads the config file for a command that changes nothing.
func readForView(path, envFile string) ([]byte, envLookup, error) {
	lookup, err := LoadEnvLookup(envFile)
	if err != nil {
		return nil, nil, err
	}
	src, err := config.ReadFile(path)
	if err != nil {
		return nil, nil, ConfigErrors(err, envFile)
	}
	return src, lookup, nil
}

// CarrierList reads the carriers. The file need not validate.
func CarrierList(path, envFile string) (CarrierEntries, error) {
	out := CarrierEntries{Carriers: []CarrierEntry{}}
	src, lookup, err := readForView(path, envFile)
	if err != nil {
		return out, err
	}
	carriers, err := readCarriers(src, lookup, envFile)
	if err != nil {
		return out, err
	}
	for _, name := range slices.Sorted(maps.Keys(carriers)) {
		out.Carriers = append(out.Carriers, carriers[name].view(name))
	}
	return out, nil
}

// CarrierGet reads one carrier. The file need not validate.
func CarrierGet(path, envFile, name string) (CarrierEntry, error) {
	src, lookup, err := readForView(path, envFile)
	if err != nil {
		return CarrierEntry{}, err
	}
	carriers, err := readCarriers(src, lookup, envFile)
	if err != nil {
		return CarrierEntry{}, err
	}
	e, ok := carriers[name]
	if !ok {
		return CarrierEntry{}, missingCarrier(name, "freesbc carrier list shows the carriers")
	}
	return e.view(name), nil
}

func missingCarrier(name, hint string) *Error {
	return &Error{Code: CodeNotFound, Key: carriersKey + "." + name, Message: "there is no carrier of this name", Hint: hint}
}

type carrierVerb int

const (
	carrierAdd carrierVerb = iota
	carrierSet
	carrierUpdate
)

// CarrierAdd creates a carrier. A name that is taken is an error.
func CarrierAdd(opts EditOptions, name string, flags CarrierFlags) (EditResult, error) {
	return editCarrier(opts, carrierAdd, name, CarrierChanges{CarrierFlags: flags})
}

// CarrierSet makes the entry exactly the fields named.
func CarrierSet(opts EditOptions, name string, flags CarrierFlags) (EditResult, error) {
	return editCarrier(opts, carrierSet, name, CarrierChanges{CarrierFlags: flags})
}

// CarrierUpdate changes only the fields named of an existing entry.
func CarrierUpdate(opts EditOptions, name string, changes CarrierChanges) (EditResult, error) {
	return editCarrier(opts, carrierUpdate, name, changes)
}

func editCarrier(opts EditOptions, verb carrierVerb, name string, ch CarrierChanges) (EditResult, error) {
	named := ch.named()
	switch {
	case verb != carrierUpdate:
		if ch.Host == nil {
			return EditResult{}, usageError(carriersKey, "--host HOST[:PORT] is required", "")
		}
	case len(named) == 0 && !ch.NoCAFile && !ch.NoClientCert:
		return EditResult{}, usageError(carriersKey, "names no change", "give at least one field flag")
	case ch.NoCAFile && ch.CAFile != nil:
		return EditResult{}, usageError(carriersKey, "--ca-file and --no-ca-file exclude each other", "")
	case ch.NoClientCert && (ch.ClientCert != nil || ch.ClientKey != nil):
		return EditResult{}, usageError(carriersKey, "--client-cert and --client-key exclude --no-client-cert", "")
	}
	if err := checkNamed(named); err != nil {
		return EditResult{}, err
	}
	return editConfig(opts, func(src []byte, _ *config.Config, lookup envLookup) (editPlan, error) {
		cur, exists, err := findCarrier(src, lookup, opts.EnvFile, name)
		if err != nil {
			return editPlan{}, err
		}
		key := carriersKey + "." + name
		switch {
		case verb == carrierAdd && exists:
			return editPlan{}, &Error{
				Code: CodeAlreadyExists, Key: key, Line: labelLine(src, key), Message: "a carrier of this name exists",
				Hint: "freesbc carrier set or update changes it",
			}
		case verb == carrierUpdate && !exists:
			return editPlan{}, missingCarrier(name, "freesbc carrier add creates it")
		}

		want := named
		if verb == carrierUpdate {
			want = maps.Clone(cur.fields)
			maps.Copy(want, named)
			if ch.NoCAFile {
				delete(want, "ca_file")
			}
			if ch.NoClientCert {
				delete(want, "client_cert")
				delete(want, "client_key")
			}
		}
		if exists && cur.wellFormed && sameCarrier(cur.fields, want, lookup) {
			return editPlan{entryName: "carrier", entry: cur.view(name)}, nil
		}
		// A value that stays keeps its spelling in the file. A list or a
		// mapping is no value, so what is named over one is written.
		for field, v := range want {
			_, replaces := named[field]
			replaces = replaces && cur.malformed[field]
			if had, ok := cur.fields[field]; ok && !replaces && sameField(field, had, v, lookup) {
				want[field] = had
			}
		}

		ops, next := carrierOps(verb, name, cur, exists, want, lookup)
		plan := editPlan{ops: ops, entryName: "carrier", entry: next.view(name)}
		if verb == carrierSet && exists {
			var removed []string
			for _, f := range carrierFields[1:] {
				if _, ok := named[f.name]; !ok && (cur.malformed[f.name] || !sameField(f.name, cur.fields[f.name], "", lookup)) {
					removed = append(removed, f.name)
				}
			}
			if removed != nil {
				plan.warnings = []Warning{{
					Code: WarnFieldsRemoved, Key: key,
					Message: "set does not name " + strings.Join(removed, ", ") + ": the values the entry had are removed, and the defaults apply",
				}}
			}
		}
		return plan, nil
	})
}

// findCarrier returns the entry called name. The reader and the editor must
// agree on whether it is there: a key that YAML reads as something other than
// its text, such as 007, is left to a person.
func findCarrier(src []byte, lookup envLookup, envFile, name string) (rawCarrier, bool, error) {
	carriers, err := readCarriers(src, lookup, envFile)
	if err != nil {
		return rawCarrier{}, false, err
	}
	cur, exists := carriers[name]
	_, err = yamledit.Locate(src, carrierPath(name))
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) && !errors.Is(err, yamledit.ErrEmptyPath) {
		return rawCarrier{}, false, err
	}
	if exists != (err == nil) {
		return rawCarrier{}, false, &Error{
			Code: CodeUnsupportedYAML, Key: carriersKey + "." + name,
			Message: "the file writes this name, or the carriers, in a way that cannot be edited safely",
			Hint:    "edit the file by hand and run freesbc check",
		}
	}
	return cur, exists, nil
}

// effective is what a field with the written text v stands for, and whether
// that is known: it is not while a ${VAR} of v has no value.
func effective(field, v string, lookup envLookup) (string, bool) {
	expanded, err := config.ExpandValue(carriersKey, v, lookup)
	if err != nil {
		return v, false
	}
	for _, f := range carrierFields {
		if f.name == field && expanded == "" {
			return f.def, true
		}
	}
	if field == "host" {
		return config.CanonicalCarrierHost(expanded), true
	}
	return expanded, true
}

// sameField compares two written texts of a field by what they stand for; an
// absent field is "".
func sameField(field, a, b string, lookup envLookup) bool {
	if a == b {
		return true
	}
	x, ok := effective(field, a, lookup)
	y, ok2 := effective(field, b, lookup)
	return ok && ok2 && x == y
}

func sameCarrier(a, b map[string]string, lookup envLookup) bool {
	return !slices.ContainsFunc(carrierFields, func(f struct{ name, def string }) bool {
		return !sameField(f.name, a[f.name], b[f.name], lookup)
	})
}

// extraFields reports whether an entry holds more than the string form says: a
// field besides host that is not at its default, or is a ${VAR}, which stays.
func extraFields(fields map[string]string, lookup envLookup) bool {
	return slices.ContainsFunc(carrierFields[1:], func(f struct{ name, def string }) bool {
		v := fields[f.name]
		return strings.Contains(v, "${") || !sameField(f.name, v, "", lookup)
	})
}

// carrierOps turns cur into want and returns the entry that leaves. The form
// follows the result; an update changes it only when the first field besides
// host appears or the last one goes. A mapping that stays is edited field by
// field, so every other line and comment of it stays.
func carrierOps(verb carrierVerb, name string, cur rawCarrier, exists bool, want map[string]string, lookup envLookup) ([]yamledit.Op, rawCarrier) {
	path := carrierPath(name)
	short := !extraFields(want, lookup)
	// A key nobody knows, or a field that holds a list or a mapping, is for a
	// person: an update never drops one it does not name.
	forPerson := len(cur.unknown) > 0
	for field := range cur.malformed {
		v, stays := want[field]
		forPerson = forPerson || stays && v == ""
	}
	if verb == carrierUpdate && cur.mapping && (!extraFields(cur.fields, lookup) || forPerson) {
		short = false
	}
	if short {
		return []yamledit.Op{yamledit.Set(path, yamledit.StringValue(want["host"]))},
			rawCarrier{fields: map[string]string{"host": want["host"]}}
	}
	next := rawCarrier{fields: map[string]string{}, mapping: true}
	if !exists || !cur.mapping {
		var fields []yamledit.Field
		for _, f := range carrierFields {
			v := want[f.name]
			if f.name == "host" || strings.Contains(v, "${") || !sameField(f.name, v, "", lookup) {
				fields = append(fields, yamledit.Field{Key: f.name, Value: yamledit.String(v)})
				next.fields[f.name] = v
			}
		}
		return []yamledit.Op{yamledit.Set(path, yamledit.MappingValue(fields...))}, next
	}

	var sets, deletes []yamledit.Op
	for _, f := range carrierFields {
		v, wanted := want[f.name]
		had, has := cur.fields[f.name]
		at := append(slices.Clone(path), yamledit.Key(f.name))
		switch {
		case !wanted:
			if has {
				deletes = append(deletes, yamledit.Delete(at))
			}
			continue
		case has && v == had:
		case has || strings.Contains(v, "${") || !sameField(f.name, v, "", lookup):
			sets = append(sets, yamledit.Set(at, yamledit.StringValue(v)))
		default:
			continue // a default the entry does not write stays unwritten
		}
		next.fields[f.name] = v
	}
	if verb == carrierSet {
		for _, field := range cur.unknown {
			deletes = append(deletes, yamledit.Delete(append(slices.Clone(path), yamledit.Key(field))))
		}
	}
	// Sets come first, so the mapping is never empty in between.
	return append(sets, deletes...), next
}

// CarrierDelete removes a carrier. A missing one is an error unless ifExists.
// The result's entry is the one removed.
func CarrierDelete(opts EditOptions, name string, ifExists bool) (EditResult, error) {
	return editConfig(opts, func(src []byte, _ *config.Config, lookup envLookup) (editPlan, error) {
		cur, exists, err := findCarrier(src, lookup, opts.EnvFile, name)
		if err != nil {
			return editPlan{}, err
		}
		if !exists {
			if !ifExists {
				return editPlan{}, missingCarrier(name, "pass --if-exists to accept that")
			}
			return editPlan{entryName: "carrier", entry: CarrierEntry{Name: name}}, nil
		}
		return editPlan{ops: []yamledit.Op{yamledit.Delete(carrierPath(name))}, entryName: "carrier", entry: cur.view(name)}, nil
	})
}

// source is an edge.carrier_sources entry, of the file or of a command line.
type source struct {
	text string       // as written
	pfx  netip.Prefix // zero when the text stands for no prefix
	err  error        // a ${VAR} without a value, so the prefix is unknown
}

func readSource(text, key string, lookup envLookup) source {
	s := source{text: text}
	var expanded string
	if expanded, s.err = config.ExpandValue(key, text, lookup); s.err == nil {
		s.pfx, _ = config.ParseSourcePrefix(expanded)
	}
	return s
}

// is reports whether two entries are the same one.
func (s source) is(o source) bool {
	return s.text == o.text || s.pfx.IsValid() && s.pfx == o.pfx
}

func sourceKeyAt(i int) string { return fmt.Sprintf("%s[%d]", sourcesKey, i) }

type sourceList struct {
	entries []source
	shown   []string // the entries as written
	isList  bool     // false when the file has no list
}

func readSources(src []byte, lookup envLookup, envFile string) (sourceList, error) {
	out := sourceList{shown: []string{}}
	edge, err := editDocument(src, lookup, envFile)
	if err != nil {
		return out, err
	}
	v := edge["carrier_sources"]
	var items []any
	if items, out.isList = v.([]any); !out.isList && v != nil {
		items = []any{v}
	}
	for i, item := range items {
		text, _ := scalarText(item)
		out.entries = append(out.entries, readSource(text, sourceKeyAt(i), lookup))
		out.shown = append(out.shown, maskHashes(text))
	}
	return out, nil
}

// CarrierSourceList reads edge.carrier_sources. The file need not validate.
func CarrierSourceList(path, envFile string) (CarrierSources, error) {
	out := CarrierSources{Sources: []string{}}
	src, lookup, err := readForView(path, envFile)
	if err != nil {
		return out, err
	}
	list, err := readSources(src, lookup, envFile)
	if err != nil {
		return out, err
	}
	out.Sources = list.shown
	return out, nil
}

type sourceVerb int

const (
	sourceAdd sourceVerb = iota
	sourceSet
	sourceDelete
)

// CarrierSourceAdd appends prefixes. One that is listed is an error.
func CarrierSourceAdd(opts EditOptions, args []string) (EditResult, error) {
	return editSources(opts, sourceAdd, args, false)
}

// CarrierSourceSet makes the list exactly args. Their order means nothing: an
// entry that stays keeps its place and spelling.
func CarrierSourceSet(opts EditOptions, args []string) (EditResult, error) {
	return editSources(opts, sourceSet, args, false)
}

// CarrierSourceDelete removes prefixes. One that is not listed is an error
// unless ifExists.
func CarrierSourceDelete(opts EditOptions, args []string, ifExists bool) (EditResult, error) {
	return editSources(opts, sourceDelete, args, ifExists)
}

// parseSources parses the prefixes one command names. Each may be named once.
func parseSources(args []string, lookup envLookup) ([]source, error) {
	var out []source
	for _, arg := range args {
		s := readSource(arg, sourcesKey, lookup)
		if !strings.Contains(arg, "${") && !s.pfx.IsValid() {
			return nil, usageError(sourcesKey, fmt.Sprintf("%q is neither an IP, a CIDR nor a ${VAR}", arg), "")
		}
		if slices.ContainsFunc(out, s.is) {
			return nil, usageError(sourcesKey, "a prefix is named more than once", "")
		}
		out = append(out, s)
	}
	return out, nil
}

func editSources(opts EditOptions, verb sourceVerb, args []string, ifExists bool) (EditResult, error) {
	// What is wrong with the command line alone is told before anything is
	// read. Whether a ${VAR} is a prefix named twice takes the variables,
	// which only the edit reads: an env file can be a pipe.
	unset := func(string) (string, bool) { return "", false }
	if _, err := parseSources(args, unset); err != nil {
		return EditResult{}, err
	}
	return editConfig(opts, func(src []byte, _ *config.Config, lookup envLookup) (editPlan, error) {
		named, err := parseSources(args, lookup)
		if err != nil {
			return editPlan{}, err
		}
		list, err := readSources(src, lookup, opts.EnvFile)
		if err != nil {
			return editPlan{}, err
		}
		add, drop, err := sourceChanges(verb, list, named, ifExists, src, opts.EnvFile)
		if err != nil {
			return editPlan{}, err
		}

		entry := []string{}
		for i, text := range list.shown {
			if !slices.Contains(drop, i) {
				entry = append(entry, text)
			}
		}
		for _, s := range add {
			entry = append(entry, s.text)
		}

		var ops []yamledit.Op
		switch {
		case len(drop) > 0 && len(entry) == 0:
			ops = append(ops, yamledit.Delete(sourcesPath))
		case verb == sourceSet && !list.isList:
			// No list to keep: none is there, or one value stands for it.
			var items []yamledit.Scalar
			for _, s := range add {
				items = append(items, yamledit.String(s.text))
			}
			if len(items) > 0 {
				ops = append(ops, yamledit.Set(sourcesPath, yamledit.ListValue(items...)))
			}
		default:
			// Adding comes first: a list that is empty in between loses its
			// style. Removing goes backwards and by place: a place names an
			// entry whatever its spelling.
			for _, s := range add {
				ops = append(ops, yamledit.ListAppend(sourcesPath, yamledit.String(s.text)))
			}
			for _, i := range slices.Backward(drop) {
				ops = append(ops, yamledit.Delete(append(slices.Clone(sourcesPath), yamledit.Index(i))))
			}
		}
		return editPlan{ops: ops, entryName: "sources", entry: entry}, nil
	})
}

// sourceChanges returns the prefixes to append and the places, in order, of
// the entries to remove.
func sourceChanges(verb sourceVerb, list sourceList, named []source, ifExists bool, src []byte, envFile string) (add []source, drop []int, err error) {
	unknown := func(err error) error { return withLines(ConfigErrors(err, envFile), src) }
	var failed Errors
	switch verb {
	case sourceAdd:
		for n, s := range named {
			i := slices.IndexFunc(list.entries, s.is)
			if i < 0 {
				continue
			}
			had := list.entries[i].text
			msg := s.text + " is already in the list"
			// A literal beside a ${VAR} it equals would show the variable's
			// value, so only the reference of such a pair is printed.
			switch {
			case had == s.text:
			case !strings.Contains(had, "${"):
				if !strings.Contains(s.text, "${") {
					msg += ", written as " + strconv.Quote(had)
				}
			case !strings.Contains(s.text, "${"):
				msg = fmt.Sprintf("prefix %d of the command is already in the list, written as %q", n+1, had)
			default:
				msg += ", written as " + strconv.Quote(had)
			}
			failed.List = append(failed.List, Error{
				Code: CodeAlreadyExists, Key: sourceKeyAt(i), Line: labelLine(src, sourceKeyAt(i)), Message: msg,
				Hint: "leave it out, or give the whole list to freesbc carrier source set",
			})
		}
		add = named
	case sourceSet:
		for i, e := range list.entries {
			first := slices.IndexFunc(list.entries, e.is)
			if !list.isList || !slices.ContainsFunc(named, e.is) || first != i {
				drop = append(drop, i)
			}
		}
		for _, s := range named {
			if !list.isList || !slices.ContainsFunc(list.entries, s.is) {
				add = append(add, s)
			}
		}
	case sourceDelete:
		for _, s := range named {
			if slices.ContainsFunc(list.entries, s.is) {
				continue
			}
			// While a variable has no value the prefix may be listed.
			if s.err != nil {
				return nil, nil, unknown(s.err)
			}
			if i := slices.IndexFunc(list.entries, func(e source) bool { return e.err != nil }); i >= 0 {
				return nil, nil, unknown(list.entries[i].err)
			}
			if !ifExists {
				failed.List = append(failed.List, Error{
					Code: CodeNotFound, Key: sourcesKey, Message: s.text + " is not in the list", Hint: "pass --if-exists to accept that",
				})
			}
		}
		for i, e := range list.entries {
			if slices.ContainsFunc(named, e.is) {
				drop = append(drop, i)
			}
		}
	}
	if len(failed.List) > 0 {
		return nil, nil, &failed
	}
	return add, drop, nil
}
