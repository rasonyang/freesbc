package yamledit

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors returned by yamledit operations. Refusals (invariant 6) are
// wrapped in *RefusalError so callers can inspect line, column and path while
// matching with errors.Is.
var (
	ErrInvalidYAML       = errors.New("yamledit: invalid YAML")
	ErrNotFound          = errors.New("yamledit: path not found")
	ErrEmptyPath         = errors.New("yamledit: empty path")
	ErrNotSequence       = errors.New("yamledit: target is not a sequence")
	ErrMultiDocument     = errors.New("yamledit: multiple YAML documents are not supported")
	ErrAnchor            = errors.New("yamledit: anchor on path is not supported")
	ErrAlias             = errors.New("yamledit: alias on path is not supported")
	ErrMergeKey          = errors.New("yamledit: merge key on path is not supported")
	ErrTag               = errors.New("yamledit: YAML tag on path is not supported")
	ErrPathThroughScalar = errors.New("yamledit: path runs through a scalar")
	ErrBlockScalar       = errors.New("yamledit: block scalar target is not supported")
	ErrTabIndentation    = errors.New("yamledit: tab in indentation is not supported")
	ErrDocumentEnd       = errors.New("yamledit: document end marker is not supported")
	ErrUnsupportedShape  = errors.New("yamledit: unsupported YAML shape")
)

// RefusalError describes a YAML construct that yamledit refuses to edit or
// traverse rather than guessing.
type RefusalError struct {
	Err    error
	Path   Path
	Line   int
	Column int
	Detail string
}

func (e *RefusalError) Error() string {
	var b strings.Builder
	b.WriteString(e.Err.Error())
	if len(e.Path) > 0 {
		fmt.Fprintf(&b, " (%s)", e.Path.String())
	}
	if e.Line > 0 {
		if e.Column > 0 {
			fmt.Fprintf(&b, " at line %d, column %d", e.Line, e.Column)
		} else {
			fmt.Fprintf(&b, " at line %d", e.Line)
		}
	}
	if e.Detail != "" {
		fmt.Fprintf(&b, ": %s", e.Detail)
	}
	return b.String()
}

func (e *RefusalError) Unwrap() error {
	return e.Err
}

func refuse(sentinel error, path Path, line, col int, detail string) error {
	var pCopy Path
	if len(path) > 0 {
		pCopy = make(Path, len(path))
		copy(pCopy, path)
	}
	return &RefusalError{
		Err:    sentinel,
		Path:   pCopy,
		Line:   line,
		Column: col,
		Detail: detail,
	}
}
