package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/freesbc/freesbc/internal/app"
)

// Exit codes (docs/cli.md).
const (
	ExitOK          = 0
	ExitFailed      = 1
	ExitUsage       = 2
	ExitConflict    = 3
	ExitBlocked     = 4
	ExitUnreachable = 5
	ExitNotApplied  = 6
)

// codeExitTable maps the error codes of the CLI contract to exit codes.
// Unlisted codes map to ExitFailed.
var codeExitTable = map[string]int{
	app.CodeReadFailed:      ExitFailed,
	app.CodeYAMLSyntax:      ExitFailed,
	app.CodeUnknownKey:      ExitFailed,
	app.CodeEnvUndefined:    ExitFailed,
	app.CodeEnvMalformed:    ExitFailed,
	app.CodeInvalidConfig:   ExitFailed,
	app.CodeUnsupportedYAML: ExitFailed,
	app.CodeWriteFailed:     ExitFailed,
	app.CodeFileExists:      ExitFailed,
	app.CodeCheckFailed:     ExitFailed,
	app.CodeFailed:          ExitFailed,

	app.CodeUsage: ExitUsage,

	app.CodeAlreadyExists: ExitConflict,
	app.CodeNotFound:      ExitConflict,
	app.CodeFileChanged:   ExitConflict,
	app.CodeLockTimeout:   ExitConflict,

	app.CodeRisk:              ExitBlocked,
	app.CodeApplyNeedsRestart: ExitBlocked,

	app.CodeNotRunning:       ExitUnreachable,
	app.CodeNoResponse:       ExitUnreachable,
	app.CodePermissionDenied: ExitUnreachable,
	app.CodeInstanceMismatch: ExitUnreachable,

	app.CodeReloadFailed: ExitNotApplied,
	app.CodeNotInSync:    ExitNotApplied,
	app.CodeWaitTimeout:  ExitNotApplied,
}

func exitCodeFor(code string) int {
	if exit, ok := codeExitTable[code]; ok {
		return exit
	}
	return ExitFailed
}

type envelope struct {
	OK       bool          `json:"ok"`
	Command  string        `json:"command"`
	Exit     int           `json:"exit"`
	Result   any           `json:"result,omitempty"`
	Warnings []app.Warning `json:"warnings,omitempty"`
	Errors   []app.Error   `json:"errors,omitempty"`
}

type cliWriter struct {
	command string
	json    bool
	stdout  io.Writer
	stderr  io.Writer
}

// writeJSON returns the exit code of env. A result that cannot be encoded is a
// failure, not an empty stdout.
func (w *cliWriter) writeJSON(env envelope) int {
	line, err := jsonLine(env)
	if err != nil {
		env = envelope{Command: w.command, Exit: ExitFailed, Errors: []app.Error{encodeError(err)}}
		line, _ = jsonLine(env)
	}
	_, _ = w.stdout.Write(line)
	return env.Exit
}

func jsonLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return buf.Bytes(), err
}

func encodeError(err error) app.Error {
	return app.Error{Code: app.CodeFailed, Message: fmt.Sprintf("the result cannot be written as JSON: %v", err)}
}

func (w *cliWriter) ok(result any, warnings []app.Warning, writeText func(stdout io.Writer)) int {
	if w.json {
		return w.writeJSON(envelope{
			OK:       true,
			Command:  w.command,
			Exit:     ExitOK,
			Result:   result,
			Warnings: warnings,
		})
	}
	if writeText != nil {
		writeText(w.stdout)
	}
	return ExitOK
}

// fail returns the exit code of the first error.
func (w *cliWriter) fail(errs []app.Error, result any, warnings []app.Warning, writeText func(stdout, stderr io.Writer)) int {
	if len(errs) == 0 {
		errs = []app.Error{{Code: app.CodeFailed, Message: "command failed"}}
	}
	norm := make([]app.Error, len(errs))
	for i, e := range errs {
		if e.Code == "" {
			e.Code = app.CodeFailed
		}
		norm[i] = e
	}
	exit := exitCodeFor(norm[0].Code)
	if w.json {
		return w.writeJSON(envelope{
			OK:       false,
			Command:  w.command,
			Exit:     exit,
			Result:   result,
			Warnings: warnings,
			Errors:   norm,
		})
	}
	if writeText != nil {
		writeText(w.stdout, w.stderr)
	} else {
		for _, e := range norm {
			fmt.Fprintln(w.stderr, e.Error())
		}
	}
	return exit
}

// usage emits a usage error. textMsg goes verbatim to stderr in text mode; it
// is empty when flag.FlagSet already wrote the error there.
func (w *cliWriter) usage(msg, textMsg string) int {
	return w.fail([]app.Error{{Code: app.CodeUsage, Message: msg}}, nil, nil, func(_, stderr io.Writer) {
		if textMsg != "" {
			fmt.Fprint(stderr, textMsg)
		}
	})
}
