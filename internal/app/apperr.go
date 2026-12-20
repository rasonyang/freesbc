package app

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

// Error codes defined by the CLI contract (docs/cli.md). Every code belongs to
// one exit class in cmd/freesbc.
const (
	// Exit 1: failed
	CodeReadFailed      = config.CodeReadFailed
	CodeYAMLSyntax      = config.CodeYAMLSyntax
	CodeUnknownKey      = config.CodeUnknownKey
	CodeEnvUndefined    = config.CodeEnvUndefined
	CodeEnvMalformed    = config.CodeEnvMalformed
	CodeInvalidConfig   = config.CodeInvalidConfig
	CodeUnsupportedYAML = "unsupported_yaml"
	CodeWriteFailed     = "write_failed"
	CodeFileExists      = "file_exists"
	CodeCheckFailed     = "check_failed"
	CodeFailed          = "failed"

	// Exit 2: usage
	CodeUsage = "usage"

	// Exit 3: conflict
	CodeAlreadyExists = "already_exists"
	CodeNotFound      = "not_found"
	CodeFileChanged   = "file_changed"
	CodeLockTimeout   = "lock_timeout"

	// Exit 4: blocked
	CodeRisk              = "risk"
	CodeApplyNeedsRestart = "apply_needs_restart"

	// Exit 5: unreachable
	CodeNotRunning       = "not_running"
	CodeNoResponse       = "no_response"
	CodePermissionDenied = "permission_denied"
	CodeInstanceMismatch = "instance_mismatch"

	// Exit 6: not_applied
	CodeReloadFailed = "reload_failed"
	CodeNotInSync    = "not_in_sync"
	CodeWaitTimeout  = "wait_timeout"
)

// envFileHint is attached to env_undefined errors so callers know how to pass
// an environment file without exporting variables into the shell.
const envFileHint = "pass --env-file FILE to load variables from an environment file"

// Error is the structured error every CLI use case in package app returns.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Key     string `json:"key,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Confirm string `json:"confirm,omitempty"`
	Hint    string `json:"hint,omitempty"`

	text  string
	cause error
}

func (e *Error) Error() string {
	if e.text != "" {
		return e.text
	}
	if e.Key != "" {
		return e.Key + ": " + e.Message
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.cause }

// Warning is a non-fatal diagnostic emitted alongside a CLI result or error.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Key     string `json:"key,omitempty"`
}

// Errors groups one or more structured Error entries from one use-case call
// while preserving the original text representation for text-mode callers.
type Errors struct {
	List  []Error
	Text  string
	cause error
}

func (e *Errors) Error() string {
	if e.Text != "" {
		return e.Text
	}
	parts := make([]string, len(e.List))
	for i := range e.List {
		parts[i] = e.List[i].Error()
	}
	return strings.Join(parts, "\n")
}

func (e *Errors) Unwrap() error { return e.cause }

// AsErrors extracts the structured Error list from err. It returns nil for a
// nil error, and wraps an unstructured error under CodeFailed. A message can
// repeat a value, and a password hash can be given to any key by mistake, so
// hashes are masked here, where every structured error passes.
func AsErrors(err error) []Error {
	if err == nil {
		return nil
	}
	var out []Error
	var es *Errors
	var e *Error
	switch {
	case errors.As(err, &es) && len(es.List) > 0:
		out = slices.Clone(es.List)
	case errors.As(err, &e):
		out = []Error{*e}
	default:
		out = []Error{{Code: CodeFailed, Message: err.Error()}}
	}
	for i := range out {
		out[i].Message = maskHashes(out[i].Message)
		out[i].Hint = maskHashes(out[i].Hint)
	}
	return out
}

// ConfigErrors translates an error returned by internal/config into *Errors,
// preserving the original Error() text and unwrap chain. When envFile is
// non-empty, env_undefined hints state that the variable is set in neither
// that file nor the environment instead of suggesting --env-file.
func ConfigErrors(err error, envFile string) error {
	if err == nil {
		return nil
	}
	probs := config.Problems(err)
	list := make([]Error, 0, len(probs))
	for _, p := range probs {
		ae := Error{
			Code:    p.Code,
			Message: p.Message,
			Key:     p.Key,
			Line:    p.Line,
			Column:  p.Column,
		}
		if p.Code == CodeEnvUndefined {
			if envFile != "" {
				ae.Hint = fmt.Sprintf("variable is set in neither %s nor the environment", envFile)
			} else {
				ae.Hint = envFileHint
			}
		}
		list = append(list, ae)
	}
	return &Errors{
		List:  list,
		Text:  err.Error(),
		cause: err,
	}
}

// withLines fills the line of every entry that names a key and has none yet
// from src, the file on disk. A key src does not have gets no line, even when
// its section is there.
func withLines(err error, src []byte) error {
	var es *Errors
	if errors.As(err, &es) {
		for i := range es.List {
			if e := &es.List[i]; e.Line == 0 {
				e.Line = labelLine(src, e.Key)
			}
		}
	}
	return err
}

// labelLine is the line of key in src, or 0 when src does not have the key.
func labelLine(src []byte, key string) int {
	if loc, err := yamledit.LocateLabel(src, key); err == nil && loc.Found {
		return loc.Line
	}
	return 0
}

// LoadEnvLookup returns the ${VAR} lookup function for config loading. When
// envFile is empty, it returns os.LookupEnv. Otherwise it parses envFile and
// layers its entries over os.LookupEnv without calling os.Setenv.
func LoadEnvLookup(envFile string) (func(string) (string, bool), error) {
	if envFile == "" {
		return os.LookupEnv, nil
	}
	vars, err := config.LoadEnvFile(envFile)
	if err != nil {
		return nil, ConfigErrors(err, envFile)
	}
	return config.LookupWithEnv(vars, os.LookupEnv), nil
}
