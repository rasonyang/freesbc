package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
)

// Problem codes returned by Problems.
const (
	CodeReadFailed    = "read_failed"
	CodeYAMLSyntax    = "yaml_syntax"
	CodeUnknownKey    = "unknown_key"
	CodeEnvUndefined  = "env_undefined"
	CodeEnvMalformed  = "env_malformed"
	CodeInvalidConfig = "invalid_config"
)

// Problem is one structured error produced by Load, Parse or LoadEnvFile.
type Problem struct {
	Code    string
	Key     string
	Line    int
	Column  int
	Message string
}

type readError struct {
	prefix string // e.g. "read config" or "read env file"
	err    error
}

func (e *readError) Error() string { return fmt.Sprintf("%s: %v", e.prefix, e.err) }
func (e *readError) Unwrap() error { return e.err }

type parseError struct {
	text string
	raw  string // message without "parse config:" prefix when err is not a yaml.Error
	err  error
}

func (e *parseError) Error() string { return e.text }
func (e *parseError) Unwrap() error { return e.err }

// carrierError is a YAML decode error inside an edge.carriers entry. Its line
// is a line of the config file (not relative to the entry), and CarrierMap
// attaches the entry name so check, check --json and reload reports all name
// the entry and line.
type carrierError struct {
	carrier string
	field   string
	line    int
	msg     string
	node    ast.Node // entry value node; used by CarrierMap to look up carrier
}

func (e *carrierError) key() string {
	if e.carrier == "" || !carrierName.MatchString(e.carrier) {
		return "edge.carriers"
	}
	if e.field != "" {
		return "edge.carriers." + e.carrier + "." + e.field
	}
	return "edge.carriers." + e.carrier
}

func (e *carrierError) message() string {
	if e.field != "" && (e.carrier == "" || !carrierName.MatchString(e.carrier)) {
		return e.field + ": " + e.msg
	}
	return e.msg
}

func (e *carrierError) problem() Problem {
	return Problem{
		Code:    CodeInvalidConfig,
		Key:     e.key(),
		Line:    e.line,
		Message: e.message(),
	}
}

func (e *carrierError) Error() string {
	s := e.key() + ": " + e.message()
	if e.line > 0 {
		return fmt.Sprintf("line %d: %s", e.line, s)
	}
	return s
}

type envMalformedItem struct {
	key  string
	text string
}

type envMalformedError struct {
	items []envMalformedItem
}

func (e *envMalformedError) Error() string {
	parts := make([]string, len(e.items))
	for i, it := range e.items {
		parts[i] = it.text
	}
	return fmt.Sprintf("malformed ${...} reference in config: %s", strings.Join(parts, "; "))
}

type envUndefinedItem struct {
	name string
	key  string
}

type envUndefinedError struct {
	names []string
	items []envUndefinedItem
}

func (e *envUndefinedError) Error() string {
	return fmt.Sprintf("undefined environment variable(s) referenced in config: %v", e.names)
}

type validationError struct {
	lines []string
}

func (e *validationError) Error() string {
	return strings.Join(e.lines, "\n")
}

// envFileError is a syntax error in a --env-file input.
type envFileError struct {
	msg string
}

func (e *envFileError) Error() string { return e.msg }

// bcryptText matches a bcrypt hash wherever it stands. It stops at a
// backslash, so masking quoted text breaks no escape.
var bcryptText = regexp.MustCompile(`\$2[a-z]?\$[^\s"',}\]\\]*`)

// MaskHashes replaces every bcrypt hash in s with ***. A message can repeat
// a value, and a password hash can be given to any key by mistake.
func MaskHashes(s string) string { return bcryptText.ReplaceAllLiteralString(s, "***") }

// configLabelRe matches a dotted config key label such as "public.ip",
// "edge.switch[0]" or "edge.carriers.acme.transport".
var configLabelRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9._-]+|\[\d+\])*$`)

// splitLabel splits "key: message" when key is a config key label.
func splitLabel(s string) (key, msg string, ok bool) {
	k, rest, found := strings.Cut(s, ": ")
	if !found || !configLabelRe.MatchString(k) {
		return "", s, false
	}
	return k, rest, true
}

// reloadFailure is what a running process keeps, logs and reports for a
// failed reload: the problems of err with every password hash masked, and a
// text built from them, so free of the file excerpt err itself carries. The
// text keeps what wraps the validation lines (ValidateReload says there what
// the file does not fit).
func reloadFailure(err error) (text string, problems []Problem) {
	problems = Problems(err)
	parts := make([]string, len(problems))
	for i := range problems {
		p := &problems[i]
		p.Key, p.Message = MaskHashes(p.Key), MaskHashes(p.Message)
		s := p.Message
		if p.Key != "" {
			s = p.Key + ": " + s
		}
		if p.Line > 0 {
			s = fmt.Sprintf("line %d: %s", p.Line, s)
		}
		parts[i] = s
	}
	text = strings.Join(parts, "; ")
	var ve *validationError
	if errors.As(err, &ve) {
		if context, ok := strings.CutSuffix(err.Error(), ve.Error()); ok && context != "" {
			text = MaskHashes(strings.TrimSpace(context)) + " " + text
		}
	}
	return text, problems
}

// Problems extracts structured problems from any error returned by Load,
// LoadWithEnv, Parse, ParseWithEnv, LoadEnvFile or ParseEnvFile.
// It returns nil for a nil error.
func Problems(err error) []Problem {
	if err == nil {
		return nil
	}

	var re *readError
	if errors.As(err, &re) {
		return []Problem{{
			Code:    CodeReadFailed,
			Message: re.Error(),
		}}
	}

	var efe *envFileError
	if errors.As(err, &efe) {
		return []Problem{{
			Code:    CodeEnvMalformed,
			Message: efe.Error(),
		}}
	}

	var yerr yaml.Error
	if errors.As(err, &yerr) {
		code := CodeYAMLSyntax
		var ufe *yaml.UnknownFieldError
		if errors.As(err, &ufe) {
			code = CodeUnknownKey
		}
		var line, col int
		if tk := yerr.GetToken(); tk != nil && tk.Position != nil {
			line = tk.Position.Line
			col = tk.Position.Column
		}
		return []Problem{{
			Code:    code,
			Line:    line,
			Column:  col,
			Message: yerr.GetMessage(),
		}}
	}

	var ce *carrierError
	if errors.As(err, &ce) {
		return []Problem{ce.problem()}
	}

	var pe *parseError
	if errors.As(err, &pe) {
		msg := pe.raw
		if msg == "" && pe.err != nil {
			msg = pe.err.Error()
		}
		key, rest, ok := splitLabel(msg)
		if !ok {
			rest = msg
		}
		return []Problem{{
			Code:    CodeInvalidConfig,
			Key:     key,
			Message: rest,
		}}
	}

	var eme *envMalformedError
	if errors.As(err, &eme) {
		out := make([]Problem, 0, len(eme.items))
		for _, it := range eme.items {
			out = append(out, Problem{
				Code:    CodeEnvMalformed,
				Key:     it.key,
				Message: "malformed ${...} reference (only ${VAR_NAME} is supported)",
			})
		}
		return out
	}

	var eue *envUndefinedError
	if errors.As(err, &eue) {
		out := make([]Problem, 0, len(eue.items))
		for _, it := range eue.items {
			out = append(out, Problem{
				Code:    CodeEnvUndefined,
				Key:     it.key,
				Message: fmt.Sprintf("undefined environment variable %s", it.name),
			})
		}
		return out
	}

	var ve *validationError
	if errors.As(err, &ve) {
		out := make([]Problem, 0, len(ve.lines))
		for _, line := range ve.lines {
			key, rest, _ := splitLabel(line)
			out = append(out, Problem{
				Code:    CodeInvalidConfig,
				Key:     key,
				Message: rest,
			})
		}
		return out
	}

	return []Problem{{
		Code:    CodeInvalidConfig,
		Message: err.Error(),
	}}
}
