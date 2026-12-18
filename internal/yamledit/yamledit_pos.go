// Package yamledit performs byte-preserving edits on YAML configuration files.
// It parses YAML only to locate tokens and splices the original source bytes so
// every byte outside an edited entry remains identical.
package yamledit

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// parseSource parses src with comments enabled after checking for tabs in
// indentation and multi-document streams. goccy/go-yaml v1.19.2 counts CRLF
// comment lines as two lines in token.Position.Line, so we normalize CRLF to
// LF solely for the parser while keeping all edits on the original src bytes.
// Every 1-based (Line, Column) in the LF view matches the original src
// identically through lineIndex.
func parseSource(src []byte) (file *ast.File, li *lineIndex, err error) {
	if bytes.HasPrefix(src, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, nil, refuse(ErrUnsupportedShape, nil, 1, 1, "UTF-8 BOM is not supported")
	}
	if line, col, found := findLoneCR(src); found {
		return nil, nil, refuse(ErrUnsupportedShape, nil, line, col, "lone carriage return is not supported")
	}
	li = newLineIndex(src)
	norm := src
	if bytes.Index(src, []byte("\r\n")) >= 0 {
		norm = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	}
	f, perr := parseBytesSafe(norm)
	if perr != nil {
		// Check whether a tab in indentation of a content line caused the parse
		// failure so we return the typed ErrTabIndentation rather than an
		// opaque syntax error.
		if line, col, found := li.findTabIndentation(nil); found {
			return nil, nil, refuse(ErrTabIndentation, nil, line, col, "")
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidYAML, perr)
	}
	if len(f.Docs) > 1 {
		line, col := 0, 0
		if f.Docs[1].Start != nil && f.Docs[1].Start.Position != nil {
			line = f.Docs[1].Start.Position.Line
			col = f.Docs[1].Start.Position.Column
		} else if f.Docs[1].Body != nil && f.Docs[1].Body.GetToken() != nil && f.Docs[1].Body.GetToken().Position != nil {
			line = f.Docs[1].Body.GetToken().Position.Line
			col = f.Docs[1].Body.GetToken().Position.Column
		}
		return nil, nil, refuse(ErrMultiDocument, nil, line, col, "")
	}
	// Check tab indentation on content lines outside block scalars and
	// multi-line quoted scalars.
	skipLines := li.collectScalarBodyLines(f)
	if line, col, found := li.findTabIndentation(skipLines); found {
		return nil, nil, refuse(ErrTabIndentation, nil, line, col, "")
	}
	return f, li, nil
}

func parseBytesSafe(norm []byte) (f *ast.File, err error) {
	defer func() {
		if r := recover(); r != nil {
			f = nil
			err = fmt.Errorf("parser panic")
		}
	}()
	return parser.ParseBytes(norm, parser.ParseComments)
}

// lineIndex maps 1-based (line, rune-column) positions from goccy/go-yaml to
// byte offsets in src, without ever using token.Position.Offset.
type lineIndex struct {
	src                []byte
	starts             []int // byte offset of the start of each 1-based line
	ends               []int // byte offset of the end of each line's content (before \r\n or \n)
	termEnds           []int // byte offset immediately after the line terminator (or len(src))
	crlf               bool
	hasTrailingNewline bool
}

func newLineIndex(src []byte) *lineIndex {
	li := &lineIndex{
		src:                src,
		hasTrailingNewline: len(src) > 0 && src[len(src)-1] == '\n',
	}
	if len(src) == 0 {
		return li
	}
	detectedEOL := false
	start := 0
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			end := i
			if end > start && src[end-1] == '\r' {
				end--
				if !detectedEOL {
					li.crlf = true
					detectedEOL = true
				}
			} else if !detectedEOL {
				detectedEOL = true
			}
			li.starts = append(li.starts, start)
			li.ends = append(li.ends, end)
			li.termEnds = append(li.termEnds, i+1)
			start = i + 1
		}
	}
	if start < len(src) {
		end := len(src)
		if end > start && src[end-1] == '\r' {
			end--
		}
		li.starts = append(li.starts, start)
		li.ends = append(li.ends, end)
		li.termEnds = append(li.termEnds, len(src))
	}
	return li
}

func (li *lineIndex) lineCount() int {
	return len(li.starts)
}

func (li *lineIndex) lineBreak() string {
	if li.crlf {
		return "\r\n"
	}
	return "\n"
}

// lineContent returns the bytes of 1-based line without its line ending.
func (li *lineIndex) lineContent(line int) []byte {
	if line < 1 || line > len(li.starts) {
		return nil
	}
	return li.src[li.starts[line-1]:li.ends[line-1]]
}

// lineStart returns the byte offset of the first byte of 1-based line.
func (li *lineIndex) lineStart(line int) int {
	if line < 1 {
		return 0
	}
	if line > len(li.starts) {
		return len(li.src)
	}
	return li.starts[line-1]
}

// lineEnd returns the byte offset immediately after the last non-EOL byte of
// 1-based line.
func (li *lineIndex) lineEnd(line int) int {
	if line < 1 {
		return 0
	}
	if line > len(li.ends) {
		return len(li.src)
	}
	return li.ends[line-1]
}

// lineTermEnd returns the byte offset immediately after the line terminator of
// 1-based line (or len(src) if the last line has no terminator).
func (li *lineIndex) lineTermEnd(line int) int {
	if line < 1 {
		return 0
	}
	if line > len(li.termEnds) {
		return len(li.src)
	}
	return li.termEnds[line-1]
}

// byteOffset converts a 1-based (line, runeColumn) position to a byte offset in
// li.src. It returns false if line or col is out of bounds.
func (li *lineIndex) byteOffset(line, col int) (int, bool) {
	if line < 1 || line > len(li.starts) || col < 1 {
		return 0, false
	}
	b := li.lineContent(line)
	off := 0
	curCol := 1
	for curCol < col {
		if off >= len(b) {
			return 0, false
		}
		_, size := utf8.DecodeRune(b[off:])
		off += size
		curCol++
	}
	return li.starts[line-1] + off, true
}

// tokenOffset returns the start byte offset of tk in li.src.
func (li *lineIndex) tokenOffset(tk *token.Token) (int, bool) {
	if tk == nil || tk.Position == nil {
		return 0, false
	}
	return li.byteOffset(tk.Position.Line, tk.Position.Column)
}

// findTabIndentation scans the leading whitespace of non-blank, non-comment
// content lines (excluding any lines in skipLines, such as block scalar
// bodies) and returns the 1-based (line, col) of the first tab found.
func (li *lineIndex) findTabIndentation(skipLines map[int]bool) (line, col int, found bool) {
	for l := 1; l <= len(li.starts); l++ {
		if skipLines[l] {
			continue
		}
		b := li.lineContent(l)
		firstTab := -1
		i := 0
		for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
			if b[i] == '\t' && firstTab < 0 {
				firstTab = i
			}
			i++
		}
		// Blank lines and comment-only lines are not content indentation.
		if i >= len(b) || b[i] == '#' {
			continue
		}
		if firstTab >= 0 {
			return l, firstTab + 1, true
		}
	}
	return 0, 0, false
}

// collectScalarBodyLines returns the set of 1-based lines that are interior
// body lines of block scalars (| / >) or multi-line quoted scalars, where
// leading tabs are content rather than YAML indentation.
func (li *lineIndex) collectScalarBodyLines(f *ast.File) map[int]bool {
	var skip map[int]bool
	mark := func(fromLine, toLine int) {
		if fromLine > toLine {
			return
		}
		if skip == nil {
			skip = make(map[int]bool)
		}
		for l := fromLine; l <= toLine; l++ {
			skip[l] = true
		}
	}
	var walk func(ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		switch x := n.(type) {
		case *ast.LiteralNode:
			if x.Start != nil && x.Start.Position != nil {
				if last, ok := li.literalLastLine(x); ok {
					mark(x.Start.Position.Line+1, last)
				}
			}
		case *ast.StringNode:
			tk := x.GetToken()
			if tk != nil && tk.Position != nil && (tk.Type == token.DoubleQuoteType || tk.Type == token.SingleQuoteType) {
				if last, ok := li.scalarEndLine(tk); ok && last > tk.Position.Line {
					mark(tk.Position.Line+1, last)
				}
			}
		case *ast.MappingNode:
			for _, mv := range x.Values {
				walk(mv.Key)
				walk(mv.Value)
			}
		case *ast.MappingValueNode:
			walk(x.Key)
			walk(x.Value)
		case *ast.SequenceNode:
			for _, v := range x.Values {
				walk(v)
			}
		case *ast.AnchorNode:
			walk(x.Value)
		case *ast.TagNode:
			walk(x.Value)
		}
	}
	for _, d := range f.Docs {
		walk(d.Body)
	}
	return skip
}

// findTabInCommentIndent returns the 1-based (line, col) of the first tab
// appearing in the leading whitespace of a comment-only line.
func (li *lineIndex) findTabInCommentIndent() (line, col int, found bool) {
	for l := 1; l <= len(li.starts); l++ {
		b := li.lineContent(l)
		firstTab := -1
		i := 0
		for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
			if b[i] == '\t' && firstTab < 0 {
				firstTab = i
			}
			i++
		}
		if i < len(b) && b[i] == '#' && firstTab >= 0 {
			return l, firstTab + 1, true
		}
	}
	return 0, 0, false
}

// findLoneCR reports the 1-based (line, col) of the first CR byte that is not
// immediately followed by LF. goccy/go-yaml treats a lone CR as a line break,
// which would shift line numbers relative to LF/CRLF lines.
func findLoneCR(src []byte) (line, col int, found bool) {
	line = 1
	col = 1
	for i := 0; i < len(src); {
		if src[i] == '\r' {
			if i+1 < len(src) && src[i+1] == '\n' {
				line++
				col = 1
				i += 2
				continue
			}
			return line, col, true
		}
		if src[i] == '\n' {
			line++
			col = 1
			i++
			continue
		}
		_, size := utf8.DecodeRune(src[i:])
		col++
		i += size
	}
	return 0, 0, false
}

// hasTabBeforeCol reports whether 1-based line contains a tab byte strictly
// before 1-based rune column col. goccy/go-yaml's column count after a tab on
// the same line does not equal a 1-per-rune offset.
func (li *lineIndex) hasTabBeforeCol(line, col int) bool {
	if line < 1 || line > len(li.starts) || col <= 1 {
		return false
	}
	b := li.lineContent(line)
	curCol := 1
	for i := 0; i < len(b) && curCol < col; {
		if b[i] == '\t' {
			return true
		}
		_, size := utf8.DecodeRune(b[i:])
		i += size
		curCol++
	}
	return false
}

// hasNonSpacePrefixOnLine reports whether the bytes on 1-based line before
// 1-based col contain any byte other than ASCII space (for example a parent
// sequence's "- " indicator on the same line as a mapping key or nested "-").
func (li *lineIndex) hasNonSpacePrefixOnLine(line, col int) bool {
	off, ok := li.byteOffset(line, col)
	if !ok {
		return false
	}
	for _, b := range li.src[li.lineStart(line):off] {
		if b != ' ' {
			return true
		}
	}
	return false
}

// isCommentOnlyLine reports whether 1-based line contains only leading spaces
// followed by '#'. When true, hashCol is the 1-based column of '#'.
func (li *lineIndex) isCommentOnlyLine(line int) (hashCol int, ok bool) {
	b := li.lineContent(line)
	i := 0
	for i < len(b) && b[i] == ' ' {
		i++
	}
	if i < len(b) && b[i] == '#' {
		return i + 1, true
	}
	return 0, false
}

// continuationEndLine returns the last 1-based line belonging to an entry whose
// last YAML content is on lastContentLine and whose key starts at 1-based
// keyCol. Any comment-only lines immediately following lastContentLine that
// start at a column strictly greater than keyCol are included.
func (li *lineIndex) continuationEndLine(lastContentLine, keyCol int) int {
	end := lastContentLine
	for l := lastContentLine + 1; l <= len(li.starts); l++ {
		col, ok := li.isCommentOnlyLine(l)
		if !ok || col <= keyCol {
			break
		}
		end = l
	}
	return end
}

// entryExtent returns the byte range [start, end) of a block mapping entry,
// spanning from the start of the entry's key line through the line terminator
// of its last line (including continuation comments).
func (li *lineIndex) entryExtent(mv *ast.MappingValueNode) (start, end int, ok bool) {
	if mv == nil || mv.Key == nil || mv.Key.GetToken() == nil || mv.Key.GetToken().Position == nil {
		return 0, 0, false
	}
	keyPos := mv.Key.GetToken().Position
	lastLine, ok := li.nodeLastLine(mv)
	if !ok {
		return 0, 0, false
	}
	endLine := li.continuationEndLine(lastLine, keyPos.Column)
	return li.lineStart(keyPos.Line), li.lineTermEnd(endLine), true
}

// nodeLastLine returns the last 1-based line containing YAML content of node.
func (li *lineIndex) nodeLastLine(node ast.Node) (int, bool) {
	if node == nil {
		return 0, false
	}
	switch n := node.(type) {
	case *ast.MappingValueNode:
		if n.Value != nil {
			if l, ok := li.nodeLastLine(n.Value); ok {
				return l, true
			}
		}
		if n.Start != nil && n.Start.Position != nil {
			return n.Start.Position.Line, true
		}
		if n.Key != nil && n.Key.GetToken() != nil && n.Key.GetToken().Position != nil {
			return n.Key.GetToken().Position.Line, true
		}
		return 0, false

	case *ast.MappingNode:
		if n.IsFlowStyle && n.End != nil && n.End.Position != nil {
			return n.End.Position.Line, true
		}
		if len(n.Values) > 0 {
			return li.nodeLastLine(n.Values[len(n.Values)-1])
		}
		if n.Start != nil && n.Start.Position != nil {
			return n.Start.Position.Line, true
		}
		return 0, false

	case *ast.SequenceNode:
		if n.IsFlowStyle && n.End != nil && n.End.Position != nil {
			return n.End.Position.Line, true
		}
		if len(n.Values) > 0 {
			return li.nodeLastLine(n.Values[len(n.Values)-1])
		}
		if n.Start != nil && n.Start.Position != nil {
			return n.Start.Position.Line, true
		}
		return 0, false

	case *ast.AnchorNode:
		if n.Value != nil {
			return li.nodeLastLine(n.Value)
		}
	case *ast.TagNode:
		if n.Value != nil {
			return li.nodeLastLine(n.Value)
		}
	case *ast.LiteralNode:
		return li.literalLastLine(n)
	}

	tk := node.GetToken()
	if tk == nil || tk.Position == nil {
		return 0, false
	}
	return li.scalarEndLine(tk)
}

// literalLastLine returns the last 1-based content line of a block scalar
// (| or >). goccy/go-yaml sets Column=0 on LiteralNode.Value, so we use the
// next token's line (or EOF) and walk backwards past blank/comment lines
// outside the block scalar, or start from the header line if empty.
func (li *lineIndex) literalLastLine(n *ast.LiteralNode) (int, bool) {
	if n == nil || n.Start == nil || n.Start.Position == nil {
		return 0, false
	}
	startLine := n.Start.Position.Line
	limitLine := li.lineCount()
	if n.Value != nil && n.Value.GetToken() != nil && n.Value.GetToken().Next != nil {
		nextPos := n.Value.GetToken().Next.Position
		if nextPos != nil && nextPos.Line > startLine {
			limitLine = nextPos.Line - 1
		}
	} else if n.Start.Next != nil && n.Start.Next.Next != nil && n.Start.Next.Next.Position != nil {
		nextPos := n.Start.Next.Next.Position
		if nextPos.Line > startLine {
			limitLine = nextPos.Line - 1
		}
	}
	for l := limitLine; l >= startLine; l-- {
		if len(bytes.TrimSpace(li.lineContent(l))) > 0 {
			return l, true
		}
	}
	return startLine, true
}

// scalarEndLine returns the last 1-based line covered by scalar token tk.
func (li *lineIndex) scalarEndLine(tk *token.Token) (int, bool) {
	if tk == nil || tk.Position == nil {
		return 0, false
	}
	// Strip leading whitespace/newlines in Origin that goccy/go-yaml includes
	// before the token's own start column, then count newlines inside the token
	// text itself.
	start, ok := li.tokenOffset(tk)
	if !ok {
		return tk.Position.Line, true
	}
	end, ok := li.scalarEndOffset(tk, start)
	if !ok {
		return tk.Position.Line, true
	}
	if end <= start {
		return tk.Position.Line, true
	}
	// Count newlines in src[start:end].
	return tk.Position.Line + bytes.Count(li.src[start:end], []byte{'\n'}), true
}

// scalarEndOffset returns the byte offset immediately after the scalar token tk
// starting at startOff, excluding trailing whitespace and any same-line comment.
func (li *lineIndex) scalarEndOffset(tk *token.Token, startOff int) (int, bool) {
	if tk == nil || tk.Position == nil {
		return 0, false
	}
	// Quoted scalars: scan the actual source bytes from startOff to the closing
	// quote so multi-line or escaped quotes are exact regardless of tk.Origin.
	switch tk.Type {
	case token.DoubleQuoteType:
		if startOff < len(li.src) && li.src[startOff] == '"' {
			escaped := false
			for i := startOff + 1; i < len(li.src); i++ {
				if escaped {
					escaped = false
					continue
				}
				if li.src[i] == '\\' {
					escaped = true
					continue
				}
				if li.src[i] == '"' {
					return i + 1, true
				}
			}
		}
	case token.SingleQuoteType:
		if startOff < len(li.src) && li.src[startOff] == '\'' {
			for i := startOff + 1; i < len(li.src); i++ {
				if li.src[i] == '\'' {
					if i+1 < len(li.src) && li.src[i+1] == '\'' {
						i++
						continue
					}
					return i + 1, true
				}
			}
		}
	}

	// For plain scalars and other single-token scalars, bound by the next token
	// (if any) or EOF, then trim trailing whitespace and comments on the token's
	// own span.
	limit := len(li.src)
	if tk.Next != nil && tk.Next.Position != nil {
		if nextOff, ok := li.tokenOffset(tk.Next); ok && nextOff >= startOff {
			limit = nextOff
		}
	}
	// If tk is an implicit null (e.g. `foo:\n` or `foo: # comment`), goccy/go-yaml
	// creates a synthetic NullToken whose Origin may be empty or point at the
	// colon/newline. Handle empty Origin cleanly.
	if tk.Type == token.ImplicitNullType {
		return startOff, true
	}

	// Trim trailing whitespace (spaces, tabs, CR, LF) backwards from limit.
	end := limit
	for end > startOff {
		c := li.src[end-1]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			end--
			continue
		}
		break
	}
	return end, true
}
