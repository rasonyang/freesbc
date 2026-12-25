package yamledit

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/token"
)

type opKind uint8

const (
	opSet opKind = iota + 1
	opDelete
	opListAppend
	opListRemove
)

// Op is a single YAML edit operation executed by Apply.
type Op struct {
	kind   opKind
	path   Path
	val    Value
	scalar Scalar
	like   Path // ListAppendLike only
}

// Set sets or creates the value at path. If path already exists, its value is
// replaced (preserving trailing comments and compatible quoting styles). If
// path does not exist, missing parent mappings are created.
func Set(path Path, val Value) Op {
	p := make(Path, len(path))
	copy(p, path)
	return Op{kind: opSet, path: p, val: val}
}

// Delete deletes the mapping key or sequence item at path, along with its
// continuation comments. Deleting the last entry leaves {} or []. Deleting an
// absent path is a no-op.
func Delete(path Path) Op {
	p := make(Path, len(path))
	copy(p, path)
	return Op{kind: opDelete, path: p}
}

// ListAppend appends item to the sequence at path (flow or block). If path
// does not exist, it is created as a single-element flow list [item].
func ListAppend(path Path, item Scalar) Op {
	p := make(Path, len(path))
	copy(p, path)
	return Op{kind: opListAppend, path: p, scalar: item}
}

// ListAppendLike is ListAppend, but a list it creates is written in the style
// of the sequence at like, a sibling key, and right after it: flow or block,
// with the indentation of its items and the quotes of its last one. Where like
// is no such sequence, the list is created as ListAppend does.
func ListAppendLike(path Path, item Scalar, like Path) Op {
	op := ListAppend(path, item)
	op.like = append(Path(nil), like...)
	return op
}

// ListRemove removes the first item equal to item from the sequence at path
// (flow or block). Removing the last item leaves []. If path is absent or item
// is not present, ListRemove is a no-op.
func ListRemove(path Path, item Scalar) Op {
	p := make(Path, len(path))
	copy(p, path)
	return Op{kind: opListRemove, path: p, scalar: item}
}

// Apply executes ops sequentially against src, returning either the result of
// all operations or an error leaving src untouched. If no operation changes
// the document, src is returned unchanged.
func Apply(src []byte, ops ...Op) ([]byte, error) {
	if len(ops) == 0 {
		return src, nil
	}
	cur := src
	for _, op := range ops {
		next, err := applyOne(cur, op)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

func applyOne(src []byte, op Op) ([]byte, error) {
	if len(op.path) == 0 {
		return nil, ErrEmptyPath
	}
	if err := validateOpUTF8(op); err != nil {
		return nil, err
	}
	f, li, err := parseSource(src)
	if err != nil {
		return nil, err
	}
	root := docRoot(f)
	var docEnd *token.Token
	if f != nil && len(f.Docs) > 0 {
		docEnd = f.Docs[0].End
	}

	var out []byte
	switch op.kind {
	case opSet:
		out, err = applySet(src, li, root, docEnd, op.path, op.val)
	case opDelete:
		out, err = applyDelete(src, li, root, op.path)
	case opListAppend:
		var done bool
		if op.like != nil {
			out, done, err = createListLike(src, li, root, op)
		}
		if !done && err == nil {
			out, err = applyListAppend(src, li, root, docEnd, op.path, op.scalar)
		}
	case opListRemove:
		out, err = applyListRemove(src, li, root, op.path, op.scalar)
	default:
		return nil, fmt.Errorf("yamledit: unknown operation %d", op.kind)
	}
	if err != nil {
		return nil, err
	}
	if err := verifyPostCondition(src, out, li, op); err != nil {
		return nil, err
	}
	return out, nil
}

func applySet(src []byte, li *lineIndex, root ast.Node, docEnd *token.Token, path Path, val Value) ([]byte, error) {
	if val.kind == 0 {
		return nil, fmt.Errorf("yamledit: empty value for %s", path)
	}
	step := detectIndentStep(root)

	if root == nil {
		if docEnd != nil {
			line, col := tokenPos(docEnd)
			return nil, refuse(ErrDocumentEnd, path, line, col, "")
		}
		keys, err := pathKeysOnly(path, 0)
		if err != nil {
			return nil, err
		}
		block := renderNewNestedEntry(keys, val, 0, step, li.lineBreak())
		return appendTopLevel(src, li, block), nil
	}

	res, err := resolvePath(root, path)
	if err != nil {
		return nil, err
	}

	if res.found {
		return replaceExisting(src, li, res, path, val, step)
	}

	// Out of range is ErrNotFound, not ErrNotSequence.
	if _, isSeq := res.deepestNode.(*ast.SequenceNode); isSeq && res.depth < len(path) && path[res.depth].IsIndex {
		return nil, ErrNotFound
	}

	// Create the missing parent mappings and the leaf key under
	// res.deepestNode.
	keys, err := pathKeysOnly(path, res.depth)
	if err != nil {
		return nil, err
	}

	// Implicit null parent (e.g. `edge:\n  listen:\n` with Set(edge.listen.udp, 5060)):
	// keep the parent key line and insert the new children beneath it.
	if isImplicitNull(res.deepestNode) {
		if res.deepestEntry == nil || res.inFlow {
			line, col := nodeLocation(res.deepestEntry, res.deepestNode)
			return nil, refuse(ErrUnsupportedShape, path[:res.depth], line, col, "cannot create mapping under implicit null in this context")
		}
		keyPos := res.deepestEntry.Key.GetToken().Position
		childIndent := (keyPos.Column - 1) + step
		_, insertOff, ok := li.entryExtent(res.deepestEntry)
		if !ok {
			return nil, ErrInvalidYAML
		}
		block := renderNewNestedEntry(keys, val, childIndent, step, li.lineBreak())
		return insertBlockAt(src, li, insertOff, block), nil
	}

	parentMap, ok := res.deepestNode.(*ast.MappingNode)
	if !ok {
		line, col := nodeLocation(res.deepestEntry, res.deepestNode)
		return nil, refuse(ErrPathThroughScalar, path[:res.depth], line, col, "")
	}
	if err := checkMappingMergeKey(parentMap, path[:res.depth]); err != nil {
		return nil, err
	}

	// New top-level section goes at the end of the file after one blank line.
	if res.depth == 0 {
		if parentMap.IsFlowStyle {
			return insertIntoFlowMap(src, li, parentMap, res.deepestEntry, keys, val, step, res.inFlow)
		}
		if docEnd != nil {
			line, col := tokenPos(docEnd)
			return nil, refuse(ErrDocumentEnd, path, line, col, "")
		}
		block := renderNewNestedEntry(keys, val, 0, step, li.lineBreak())
		return appendTopLevel(src, li, block), nil
	}

	if parentMap.IsFlowStyle {
		return insertIntoFlowMap(src, li, parentMap, res.deepestEntry, keys, val, step, res.inFlow)
	}

	// Block mapping with at least one existing entry: insert after the last
	// entry (including its continuation comments), indented like its siblings.
	lastSibling := parentMap.Values[len(parentMap.Values)-1]
	sibIndent := lastSibling.Key.GetToken().Position.Column - 1
	_, insertOff, ok := li.entryExtent(lastSibling)
	if !ok {
		return nil, ErrInvalidYAML
	}
	block := renderNewNestedEntry(keys, val, sibIndent, step, li.lineBreak())
	return insertBlockAt(src, li, insertOff, block), nil
}

func replaceExisting(src []byte, li *lineIndex, res pathResult, path Path, val Value, step int) ([]byte, error) {
	if _, ok := res.node.(*ast.LiteralNode); ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrBlockScalar, path, line, col, "")
	}
	if err := checkSubtreeNoAnchorAliasMerge(res.node, path); err != nil {
		return nil, err
	}
	if tk := res.node.GetToken(); tk != nil && tk.Position != nil && !isImplicitNull(res.node) {
		if li.hasTabBeforeCol(tk.Position.Line, tk.Position.Column) {
			return nil, refuse(ErrUnsupportedShape, path, tk.Position.Line, tk.Position.Column, "tab before token on line is not supported")
		}
	}
	// An equal value returns the input unchanged, whatever its formatting.
	if decodedNodeEquals(li.nodeText(res.node), val) {
		return src, nil
	}

	if res.entry == nil {
		seq, ok := res.parent.(*ast.SequenceNode)
		if !ok {
			return nil, ErrInvalidYAML
		}
		return replaceSequenceItem(src, li, seq, path, path[len(path)-1].Index, val, res.inFlow)
	}

	mv := res.entry
	parentMap, ok := res.parent.(*ast.MappingNode)
	if !ok {
		return nil, ErrInvalidYAML
	}

	if parentMap.IsFlowStyle {
		return replaceInFlowMap(src, li, parentMap, mv, val)
	}

	keyPos := mv.Key.GetToken().Position
	keyIndent := keyPos.Column - 1
	keyLine := keyPos.Line
	colonOff, ok := li.tokenOffset(mv.Start)
	if !ok {
		return nil, ErrInvalidYAML
	}
	afterColon := colonOff + 1
	eol := li.lineBreak()

	switch val.kind {
	case valueScalar:
		return replaceEntryWithInline(src, li, mv, keyLine, afterColon, keyPos.Column, func(existingStyle quoteStyle) string {
			return formatScalar(val.scalar, existingStyle, ctxBlock)
		})

	case valueList:
		rendered := formatFlowList(val.items, quotePlain, ctxFlowSeq)
		return replaceEntryWithInline(src, li, mv, keyLine, afterColon, keyPos.Column, func(quoteStyle) string {
			return rendered
		})

	case valueMapping:
		if len(val.fields) == 0 {
			return replaceEntryWithInline(src, li, mv, keyLine, afterColon, keyPos.Column, func(quoteStyle) string {
				return "{}"
			})
		}
		childIndent := keyIndent + step
		if existingMap, ok := mv.Value.(*ast.MappingNode); ok && !existingMap.IsFlowStyle && len(existingMap.Values) > 0 {
			childIndent = existingMap.Values[0].Key.GetToken().Position.Column - 1
		}
		childBlock := renderFieldsBlock(val.fields, childIndent, eol)

		if isBlockCollection(mv.Value) {
			lastLine, ok := li.nodeLastLine(mv.Value)
			if !ok {
				return nil, ErrInvalidYAML
			}
			endLine := li.continuationEndLine(lastLine, keyPos.Column)
			startOff := li.lineTermEnd(keyLine)
			endOff := li.lineTermEnd(endLine)
			repl := childBlock
			if endLine < li.lineCount() || li.hasTrailingNewline {
				repl += eol
			}
			return splice(src, startOff, endOff, repl), nil
		}

		// A scalar, implicit null, or flow collection.
		valEnd, valStartLine, valLastLine, err := inlineValueBounds(li, mv, afterColon)
		if err != nil {
			return nil, err
		}
		if valStartLine > keyLine {
			// Value sits on line(s) below keyLine (e.g. `a: # comment\n  {}\n`):
			// keep keyLine untouched and replace only the value's own lines.
			if bytes.IndexByte(src[valEnd:li.lineEnd(valLastLine)], '#') >= 0 {
				return nil, refuse(ErrUnsupportedShape, path, valLastLine, 0, "multi-line value has trailing comment")
			}
			repl := childBlock
			if valLastLine < li.lineCount() || li.hasTrailingNewline {
				repl += eol
			}
			return splice(src, li.lineStart(valStartLine), li.lineTermEnd(valLastLine), repl), nil
		}
		afterVal := src[valEnd:li.lineEnd(valLastLine)]
		var tailComment string
		if bytes.IndexByte(afterVal, '#') >= 0 {
			tailComment = string(afterVal)
		}
		endOff := li.lineTermEnd(valLastLine)
		var b strings.Builder
		b.WriteString(tailComment)
		b.WriteString(eol)
		b.WriteString(childBlock)
		if valLastLine < li.lineCount() || li.hasTrailingNewline {
			b.WriteString(eol)
		}
		return splice(src, afterColon, endOff, b.String()), nil
	}

	return nil, ErrInvalidYAML
}

// replaceEntryWithInline replaces mv's value with an inline representation
// (scalar, flow list, or {}) built by render, preserving any trailing comment
// on the key line and removing child lines if mv.Value was a block collection.
func replaceEntryWithInline(
	src []byte,
	li *lineIndex,
	mv *ast.MappingValueNode,
	keyLine, afterColon, keyCol int,
	render func(existingStyle quoteStyle) string,
) ([]byte, error) {
	eol := li.lineBreak()

	if isBlockCollection(mv.Value) {
		lastLine, ok := li.nodeLastLine(mv.Value)
		if !ok {
			return nil, ErrInvalidYAML
		}
		endLine := li.continuationEndLine(lastLine, keyCol)
		keyLineTail := src[afterColon:li.lineEnd(keyLine)]
		var b strings.Builder
		b.WriteByte(' ')
		b.WriteString(render(quotePlain))
		if bytes.IndexByte(keyLineTail, '#') >= 0 {
			if len(keyLineTail) > 0 && keyLineTail[0] != ' ' && keyLineTail[0] != '\t' {
				b.WriteByte(' ')
			}
			b.Write(keyLineTail)
		}
		if endLine < li.lineCount() || li.hasTrailingNewline {
			b.WriteString(eol)
		}
		return splice(src, afterColon, li.lineTermEnd(endLine), b.String()), nil
	}

	// Implicit null (e.g. `foo:\n` or `foo: # comment\n`).
	if nullNode, ok := mv.Value.(*ast.NullNode); ok && nullNode.GetToken() != nil && nullNode.GetToken().Type == token.ImplicitNullType {
		return splice(src, afterColon, afterColon, " "+render(quotePlain)), nil
	}

	if startOff, endOff, ok := flowCollectionSpan(li, mv.Value); ok {
		return splice(src, startOff, endOff, render(quotePlain)), nil
	}

	// Scalar: replace only the value token itself.
	valTk := mv.Value.GetToken()
	startOff, ok := li.tokenOffset(valTk)
	if !ok {
		return nil, ErrInvalidYAML
	}
	endOff, ok := li.scalarEndOffset(valTk, startOff)
	if !ok {
		return nil, ErrInvalidYAML
	}
	return splice(src, startOff, endOff, render(tokenQuoteStyle(valTk))), nil
}

func inlineValueBounds(li *lineIndex, mv *ast.MappingValueNode, afterColon int) (endOff, startLine, lastLine int, err error) {
	keyLine := mv.Key.GetToken().Position.Line
	if isImplicitNull(mv.Value) {
		return afterColon, keyLine, keyLine, nil
	}
	if _, flowEnd, ok := flowCollectionSpan(li, mv.Value); ok {
		sl := keyLine
		if tk := mv.Value.GetToken(); tk != nil && tk.Position != nil {
			sl = tk.Position.Line
		}
		l, _ := li.nodeLastLine(mv.Value)
		return flowEnd, sl, l, nil
	}
	valTk := mv.Value.GetToken()
	startOff, ok := li.tokenOffset(valTk)
	if !ok {
		return 0, 0, 0, ErrInvalidYAML
	}
	endOff, ok = li.scalarEndOffset(valTk, startOff)
	if !ok {
		return 0, 0, 0, ErrInvalidYAML
	}
	sl := keyLine
	if valTk != nil && valTk.Position != nil {
		sl = valTk.Position.Line
	}
	l, ok := li.nodeLastLine(mv.Value)
	if !ok {
		l = sl
	}
	return endOff, sl, l, nil
}

func applyDelete(src []byte, li *lineIndex, root ast.Node, path Path) ([]byte, error) {
	if root == nil {
		return src, nil
	}
	res, err := resolvePath(root, path)
	if err != nil {
		return nil, err
	}
	if !res.found {
		return src, nil
	}
	if _, ok := res.node.(*ast.LiteralNode); ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrBlockScalar, path, line, col, "")
	}
	if err := checkSubtreeNoAnchorAliasMerge(res.node, path); err != nil {
		return nil, err
	}

	if res.entry == nil {
		seq, ok := res.parent.(*ast.SequenceNode)
		if !ok {
			return nil, ErrInvalidYAML
		}
		var parentEntry *ast.MappingValueNode
		if len(path) >= 2 {
			pr, err := resolvePath(root, path[:len(path)-1])
			if err == nil && pr.found {
				parentEntry = pr.entry
			}
		}
		return removeSequenceItemAt(src, li, seq, parentEntry, path[len(path)-1].Index)
	}

	mv := res.entry
	parentMap, ok := res.parent.(*ast.MappingNode)
	if !ok {
		return nil, ErrInvalidYAML
	}

	if parentMap.IsFlowStyle {
		return deleteFromFlowMap(src, li, parentMap, mv)
	}

	keyPos := mv.Key.GetToken().Position
	if li.hasNonSpacePrefixOnLine(keyPos.Line, keyPos.Column) {
		return nil, refuse(ErrUnsupportedShape, path, keyPos.Line, keyPos.Column, "cannot delete key sharing a line with a sequence indicator")
	}
	entryStart, entryEnd, ok := li.entryExtent(mv)
	if !ok {
		return nil, ErrInvalidYAML
	}

	if len(parentMap.Values) == 1 {
		if parentMap == root {
			repl := "{}"
			if entryEnd < len(src) || li.hasTrailingNewline {
				repl += li.lineBreak()
			}
			return splice(src, entryStart, entryEnd, repl), nil
		}
		// Find the enclosing MappingValueNode whose value is parentMap.
		pr, err := resolvePath(root, path[:len(path)-1])
		if err != nil || !pr.found {
			return nil, ErrInvalidYAML
		}
		if pr.entry == nil {
			// Mapping is a standalone block sequence item (`-\n  name: a`).
			repl := strings.Repeat(" ", keyPos.Column-1) + "{}"
			if entryEnd < len(src) || li.hasTrailingNewline {
				repl += li.lineBreak()
			}
			return splice(src, entryStart, entryEnd, repl), nil
		}
		return replaceBlockWithEmpty(src, li, pr.entry, entryStart, entryEnd, "{}")
	}

	return deleteLineSpan(src, li, entryStart, entryEnd), nil
}

func applyListAppend(src []byte, li *lineIndex, root ast.Node, docEnd *token.Token, path Path, item Scalar) ([]byte, error) {
	if root == nil {
		return applySet(src, li, root, docEnd, path, ListValue(item))
	}
	res, err := resolvePath(root, path)
	if err != nil {
		return nil, err
	}
	if !res.found {
		return applySet(src, li, root, docEnd, path, ListValue(item))
	}
	if isImplicitNull(res.node) {
		return replaceExisting(src, li, res, path, ListValue(item), detectIndentStep(root))
	}
	if _, ok := res.node.(*ast.LiteralNode); ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrBlockScalar, path, line, col, "")
	}
	seq, ok := res.node.(*ast.SequenceNode)
	if !ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrNotSequence, path, line, col, "")
	}
	if err := checkSubtreeNoAnchorAliasMerge(seq, path); err != nil {
		return nil, err
	}

	prefStyle := quotePlain
	if len(seq.Values) > 0 {
		prefStyle = tokenQuoteStyle(seq.Values[len(seq.Values)-1].GetToken())
	}

	if seq.IsFlowStyle {
		openOff, closeOff, ok := flowCollectionSpan(li, seq)
		if !ok {
			return nil, ErrInvalidYAML
		}
		closeBracketOff := closeOff - 1
		flowCtx := ctxFlowSeq
		if res.inFlow {
			flowCtx = ctxFlowMap
		}
		itemText := formatScalar(item, prefStyle, flowCtx)

		if len(seq.Values) == 0 {
			if hasCommentInFlowSpan(seq.Start, seq.End) {
				return nil, refuse(ErrUnsupportedShape, path, seq.Start.Position.Line, seq.Start.Position.Column, "multi-line flow sequence contains comments")
			}
			return splice(src, openOff+1, closeBracketOff, itemText), nil
		}

		if seq.Start.Position.Line != seq.End.Position.Line {
			return rerenderFlowSequence(src, li, seq, -1, &itemText)
		}

		lastNode := seq.Values[len(seq.Values)-1]
		lastEnd, err := flowItemEndOffset(li, lastNode)
		if err != nil {
			return nil, err
		}
		between := src[lastEnd:closeBracketOff]
		if commaRel := bytes.IndexByte(between, ','); commaRel >= 0 {
			insOff := lastEnd + commaRel + 1
			return splice(src, insOff, insOff, " "+itemText), nil
		}
		return splice(src, lastEnd, lastEnd, ", "+itemText), nil
	}

	if len(seq.Values) == 0 || len(seq.Entries) == 0 {
		return nil, ErrInvalidYAML
	}
	lastEntry := seq.Entries[len(seq.Entries)-1]
	dashTk := lastEntry.Start
	if dashTk == nil || dashTk.Position == nil {
		return nil, ErrInvalidYAML
	}
	dashCol := dashTk.Position.Column
	lastLine, ok := li.nodeLastLine(lastEntry.Value)
	if !ok {
		lastLine = dashTk.Position.Line
	}
	endLine := li.continuationEndLine(lastLine, dashCol)
	insertOff := li.lineTermEnd(endLine)
	lineText := strings.Repeat(" ", dashCol-1) + "- " + formatScalar(item, prefStyle, ctxBlock)
	return insertBlockAt(src, li, insertOff, lineText), nil
}

// createListLike creates the list of a ListAppendLike beside op.like. done is
// false when the list is there already or op.like gives no style to follow.
func createListLike(src []byte, li *lineIndex, root ast.Node, op Op) (out []byte, done bool, err error) {
	n := len(op.path)
	if root == nil || len(op.like) != n || op.path[n-1].IsIndex {
		return nil, false, nil
	}
	for i := range n - 1 {
		if op.path[i] != op.like[i] {
			return nil, false, nil
		}
	}
	res, err := resolvePath(root, op.path)
	if err != nil {
		return nil, false, err
	}
	if res.found {
		return nil, false, nil
	}
	beside, err := resolvePath(root, op.like)
	if err != nil || !beside.found || beside.entry == nil || beside.inFlow {
		return nil, false, nil // applyListAppend reports what it cannot edit
	}
	seq, ok := beside.node.(*ast.SequenceNode)
	parent, isMap := beside.parent.(*ast.MappingNode)
	if !ok || !isMap || parent.IsFlowStyle || len(seq.Values) == 0 {
		return nil, false, nil
	}
	if err := checkMappingMergeKey(parent, op.path[:n-1]); err != nil {
		return nil, false, err
	}
	keyCol := beside.entry.Key.GetToken().Position.Column
	if li.hasNonSpacePrefixOnLine(beside.entry.Key.GetToken().Position.Line, keyCol) {
		return nil, false, nil
	}
	_, insertOff, ok := li.entryExtent(beside.entry)
	if !ok {
		return nil, false, ErrInvalidYAML
	}
	quotes := tokenQuoteStyle(seq.Values[len(seq.Values)-1].GetToken())
	block := strings.Repeat(" ", keyCol-1) + formatMappingKey(op.path[n-1].Key) + ":"
	if seq.IsFlowStyle {
		block += " " + formatFlowList([]Scalar{op.scalar}, quotes, ctxFlowSeq)
	} else {
		if len(seq.Entries) == 0 || seq.Entries[0].Start == nil || seq.Entries[0].Start.Position == nil {
			return nil, false, ErrInvalidYAML
		}
		block += li.lineBreak() + strings.Repeat(" ", seq.Entries[0].Start.Position.Column-1) + "- " + formatScalar(op.scalar, quotes, ctxBlock)
	}
	return insertBlockAt(src, li, insertOff, block), true, nil
}

func applyListRemove(src []byte, li *lineIndex, root ast.Node, path Path, item Scalar) ([]byte, error) {
	if root == nil {
		return src, nil
	}
	res, err := resolvePath(root, path)
	if err != nil {
		return nil, err
	}
	if !res.found || isImplicitNull(res.node) {
		return src, nil
	}
	if _, ok := res.node.(*ast.LiteralNode); ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrBlockScalar, path, line, col, "")
	}
	seq, ok := res.node.(*ast.SequenceNode)
	if !ok {
		line, col := nodeLocation(res.entry, res.node)
		return nil, refuse(ErrNotSequence, path, line, col, "")
	}
	if err := checkSubtreeNoAnchorAliasMerge(seq, path); err != nil {
		return nil, err
	}

	idx := -1
	for i, v := range seq.Values {
		if tk := v.GetToken(); tk != nil && tk.Position != nil && li.hasTabBeforeCol(tk.Position.Line, tk.Position.Column) {
			return nil, refuse(ErrUnsupportedShape, path, tk.Position.Line, tk.Position.Column, "tab before token on line is not supported")
		}
		var decoded any
		raw := li.nodeText(v)
		if raw != "" {
			if err := unmarshalSafe([]byte(raw+"\n"), &decoded); err == nil {
				if decodedScalarEquals(decoded, item) {
					idx = i
					break
				}
			}
		}
	}
	if idx < 0 {
		return src, nil
	}
	return removeSequenceItemAt(src, li, seq, res.entry, idx)
}

func removeSequenceItemAt(src []byte, li *lineIndex, seq *ast.SequenceNode, parentEntry *ast.MappingValueNode, idx int) ([]byte, error) {
	if idx < 0 || idx >= len(seq.Values) {
		return src, nil
	}
	if _, ok := seq.Values[idx].(*ast.LiteralNode); ok {
		line, col := nodeLocation(nil, seq.Values[idx])
		return nil, refuse(ErrBlockScalar, nil, line, col, "")
	}

	if seq.IsFlowStyle {
		openOff, closeOff, ok := flowCollectionSpan(li, seq)
		if !ok {
			return nil, ErrInvalidYAML
		}
		if len(seq.Values) == 1 {
			if hasCommentInFlowSpan(seq.Start, seq.End) {
				return nil, refuse(ErrUnsupportedShape, nil, seq.Start.Position.Line, seq.Start.Position.Column, "multi-line flow sequence contains comments")
			}
			return splice(src, openOff, closeOff, "[]"), nil
		}
		if seq.Start.Position.Line != seq.End.Position.Line {
			return rerenderFlowSequence(src, li, seq, idx, nil)
		}

		if idx == 0 {
			start0, ok := li.tokenOffset(seq.Values[0].GetToken())
			if !ok {
				return nil, ErrInvalidYAML
			}
			start1, ok := li.tokenOffset(seq.Values[1].GetToken())
			if !ok {
				return nil, ErrInvalidYAML
			}
			return splice(src, start0, start1, ""), nil
		}
		prevEnd, err := flowItemEndOffset(li, seq.Values[idx-1])
		if err != nil {
			return nil, err
		}
		curEnd, err := flowItemEndOffset(li, seq.Values[idx])
		if err != nil {
			return nil, err
		}
		return splice(src, prevEnd, curEnd, ""), nil
	}

	if idx >= len(seq.Entries) {
		return nil, ErrInvalidYAML
	}
	ent := seq.Entries[idx]
	dashTk := ent.Start
	if dashTk == nil || dashTk.Position == nil {
		return nil, ErrInvalidYAML
	}
	dashLine := dashTk.Position.Line
	dashCol := dashTk.Position.Column
	if li.hasNonSpacePrefixOnLine(dashLine, dashCol) {
		return nil, refuse(ErrUnsupportedShape, nil, dashLine, dashCol, "cannot delete sequence item sharing a line with an outer sequence indicator")
	}
	lastLine, ok := li.nodeLastLine(ent.Value)
	if !ok {
		lastLine = dashLine
	}
	endLine := li.continuationEndLine(lastLine, dashCol)
	itemStart := li.lineStart(dashLine)
	itemEnd := li.lineTermEnd(endLine)

	if len(seq.Values) == 1 {
		if parentEntry == nil {
			repl := strings.Repeat(" ", dashCol-1) + "[]"
			if itemEnd < len(src) || li.hasTrailingNewline {
				repl += li.lineBreak()
			}
			return splice(src, itemStart, itemEnd, repl), nil
		}
		return replaceBlockWithEmpty(src, li, parentEntry, itemStart, itemEnd, "[]")
	}

	return deleteLineSpan(src, li, itemStart, itemEnd), nil
}

func replaceSequenceItem(src []byte, li *lineIndex, seq *ast.SequenceNode, path Path, idx int, val Value, inFlow bool) ([]byte, error) {
	if idx < 0 || idx >= len(seq.Values) {
		return nil, ErrNotFound
	}
	target := seq.Values[idx]
	line, col := nodeLocation(nil, target)
	if val.kind != valueScalar {
		return nil, refuse(ErrUnsupportedShape, path, line, col, "replacing a sequence item with a non-scalar is not supported")
	}
	switch target.(type) {
	case *ast.MappingNode, *ast.SequenceNode:
		return nil, refuse(ErrUnsupportedShape, path, line, col, "replacing a collection sequence item is not supported")
	}
	if isImplicitNull(target) {
		return nil, refuse(ErrUnsupportedShape, path, line, col, "replacing an empty sequence item is not supported")
	}
	if seq.IsFlowStyle {
		startOff, ok := li.tokenOffset(target.GetToken())
		if !ok {
			return nil, ErrInvalidYAML
		}
		endOff, err := flowItemEndOffset(li, target)
		if err != nil {
			return nil, err
		}
		flowCtx := ctxFlowSeq
		if inFlow {
			flowCtx = ctxFlowMap
		}
		formatted := formatScalar(val.scalar, tokenQuoteStyle(target.GetToken()), flowCtx)
		return splice(src, startOff, endOff, formatted), nil
	}
	valTk := target.GetToken()
	startOff, ok := li.tokenOffset(valTk)
	if !ok {
		return nil, ErrInvalidYAML
	}
	endOff, ok := li.scalarEndOffset(valTk, startOff)
	if !ok {
		return nil, ErrInvalidYAML
	}
	formatted := formatScalar(val.scalar, tokenQuoteStyle(valTk), ctxBlock)
	return splice(src, startOff, endOff, formatted), nil
}

// replaceBlockWithEmpty deletes the last block entry [entryStart:entryEnd] and
// writes " {}" or " []" after parentEntry's colon, keeping parentEntry's
// trailing comment untouched.
func replaceBlockWithEmpty(src []byte, li *lineIndex, parentEntry *ast.MappingValueNode, entryStart, entryEnd int, emptyLit string) ([]byte, error) {
	colonOff, ok := li.tokenOffset(parentEntry.Start)
	if !ok {
		return nil, ErrInvalidYAML
	}
	afterColon := colonOff + 1
	keyLine := parentEntry.Key.GetToken().Position.Line
	keyLineEnd := li.lineEnd(keyLine)
	tail := src[afterColon:keyLineEnd]

	// A trailing comment keeps its spacing; without one, stray trailing spaces
	// before EOL are trimmed.
	colonReplaceEnd := afterColon
	if bytes.IndexByte(tail, '#') < 0 {
		colonReplaceEnd = keyLineEnd
	}

	delStart, delEnd := adjustDeleteSpan(src, li, entryStart, entryEnd)

	// The two edits do not overlap: colonReplaceEnd <= delStart.
	var out []byte
	out = append(out, src[:afterColon]...)
	out = append(out, ' ')
	out = append(out, emptyLit...)
	out = append(out, src[colonReplaceEnd:delStart]...)
	out = append(out, src[delEnd:]...)
	return out, nil
}

// Flow mapping helpers.

func insertIntoFlowMap(src []byte, li *lineIndex, m *ast.MappingNode, parentEntry *ast.MappingValueNode, keys []string, val Value, step int, inFlow bool) ([]byte, error) {
	openOff, closeOff, ok := flowCollectionSpan(li, m)
	if !ok {
		return nil, ErrInvalidYAML
	}
	eol := li.lineBreak()

	// Empty flow mapping {}: convert to block mapping when under a block key or
	// at root, or populate in flow style when nested inside an outer flow
	// collection (e.g. `a: {b: {}}`).
	if len(m.Values) == 0 {
		startLine := m.Start.Position.Line
		endLine := m.End.Position.Line
		if hasCommentInFlowSpan(m.Start, m.End) {
			return nil, refuse(ErrUnsupportedShape, nil, startLine, m.Start.Position.Column, "flow mapping contains comments")
		}
		if inFlow {
			return splice(src, openOff, closeOff, "{"+formatFlowNested(keys, val)+"}"), nil
		}
		if parentEntry == nil {
			if li.hasNonSpacePrefixOnLine(startLine, m.Start.Position.Column) {
				return nil, refuse(ErrUnsupportedShape, nil, startLine, m.Start.Position.Column, "empty flow mapping shares line with sequence indicator")
			}
			block := renderNewNestedEntry(keys, val, 0, step, eol)
			return splice(src, openOff, closeOff, block), nil
		}
		keyPos := parentEntry.Key.GetToken().Position
		keyLine := keyPos.Line
		childIndent := (keyPos.Column - 1) + step
		block := renderNewNestedEntry(keys, val, childIndent, step, eol)

		// {} is on line(s) below the parent key (e.g. `a:\n  {}\n`).
		if startLine > keyLine || endLine > keyLine {
			if li.hasNonSpacePrefixOnLine(startLine, m.Start.Position.Column) {
				return nil, refuse(ErrUnsupportedShape, nil, startLine, m.Start.Position.Column, "empty flow mapping shares line with sequence indicator")
			}
			if bytes.IndexByte(src[closeOff:li.lineEnd(endLine)], '#') >= 0 {
				return nil, refuse(ErrUnsupportedShape, nil, endLine, m.End.Position.Column, "empty flow mapping on separate line has trailing comment")
			}
			repl := block
			if endLine < li.lineCount() || li.hasTrailingNewline {
				repl += eol
			}
			return splice(src, li.lineStart(startLine), li.lineTermEnd(endLine), repl), nil
		}

		// {} is on the same line as the parent key (`a: {} # comment\n`).
		colonOff, ok := li.tokenOffset(parentEntry.Start)
		if !ok {
			return nil, ErrInvalidYAML
		}
		afterColon := colonOff + 1
		afterBrace := src[closeOff:li.lineEnd(keyLine)]
		var tailComment string
		if bytes.IndexByte(afterBrace, '#') >= 0 {
			tailComment = string(afterBrace)
		}
		var b strings.Builder
		b.WriteString(tailComment)
		b.WriteString(eol)
		b.WriteString(block)
		if keyLine < li.lineCount() || li.hasTrailingNewline {
			b.WriteString(eol)
		}
		return splice(src, afterColon, li.lineTermEnd(keyLine), b.String()), nil
	}

	if len(keys) == 1 && val.kind == valueScalar && m.Start.Position.Line == m.End.Position.Line {
		closeBraceOff := closeOff - 1
		lastVal := m.Values[len(m.Values)-1].Value
		lastEnd, err := flowItemEndOffset(li, lastVal)
		if err != nil {
			return nil, err
		}
		entryText := formatMappingKey(keys[0]) + ": " + formatScalar(val.scalar, quotePlain, ctxFlowMap)
		between := src[lastEnd:closeBraceOff]
		if commaRel := bytes.IndexByte(between, ','); commaRel >= 0 {
			insOff := lastEnd + commaRel + 1
			return splice(src, insOff, insOff, " "+entryText), nil
		}
		return splice(src, lastEnd, lastEnd, ", "+entryText), nil
	}

	// Multi-line or nested insertion: re-render just this flow mapping's own
	// span.
	if hasCommentInFlowSpan(m.Start, m.End) {
		return nil, refuse(ErrUnsupportedShape, nil, m.Start.Position.Line, m.Start.Position.Column, "flow mapping contains comments")
	}
	var parts []string
	for _, mv := range m.Values {
		parts = append(parts, li.nodeText(mv.Key)+": "+li.nodeText(mv.Value))
	}
	parts = append(parts, formatFlowNested(keys, val))
	return splice(src, openOff, closeOff, "{"+strings.Join(parts, ", ")+"}"), nil
}

func replaceInFlowMap(src []byte, li *lineIndex, m *ast.MappingNode, mv *ast.MappingValueNode, val Value) ([]byte, error) {
	if val.kind == valueScalar && !isBlockCollection(mv.Value) && !isImplicitNull(mv.Value) {
		valTk := mv.Value.GetToken()
		if startOff, ok := li.tokenOffset(valTk); ok {
			if endOff, err := flowItemEndOffset(li, mv.Value); err == nil {
				formatted := formatScalar(val.scalar, tokenQuoteStyle(valTk), ctxFlowMap)
				return splice(src, startOff, endOff, formatted), nil
			}
		}
	}
	// Otherwise re-render only this flow mapping's own span.
	openOff, closeOff, ok := flowCollectionSpan(li, m)
	if !ok {
		return nil, ErrInvalidYAML
	}
	if hasCommentInFlowSpan(m.Start, m.End) {
		return nil, refuse(ErrUnsupportedShape, nil, m.Start.Position.Line, m.Start.Position.Column, "flow mapping contains comments")
	}
	var parts []string
	for _, entry := range m.Values {
		if entry == mv {
			parts = append(parts, li.nodeText(entry.Key)+": "+formatFlowValue(val))
		} else {
			parts = append(parts, li.nodeText(entry.Key)+": "+li.nodeText(entry.Value))
		}
	}
	return splice(src, openOff, closeOff, "{"+strings.Join(parts, ", ")+"}"), nil
}

func deleteFromFlowMap(src []byte, li *lineIndex, m *ast.MappingNode, mv *ast.MappingValueNode) ([]byte, error) {
	openOff, closeOff, ok := flowCollectionSpan(li, m)
	if !ok {
		return nil, ErrInvalidYAML
	}
	if hasCommentInFlowSpan(m.Start, m.End) {
		return nil, refuse(ErrUnsupportedShape, nil, m.Start.Position.Line, m.Start.Position.Column, "flow mapping contains comments")
	}
	if len(m.Values) == 1 {
		return splice(src, openOff, closeOff, "{}"), nil
	}
	var parts []string
	for _, entry := range m.Values {
		if entry == mv {
			continue
		}
		parts = append(parts, li.nodeText(entry.Key)+": "+li.nodeText(entry.Value))
	}
	return splice(src, openOff, closeOff, "{"+strings.Join(parts, ", ")+"}"), nil
}

func rerenderFlowSequence(src []byte, li *lineIndex, seq *ast.SequenceNode, removeIdx int, appendItem *string) ([]byte, error) {
	openOff, closeOff, ok := flowCollectionSpan(li, seq)
	if !ok {
		return nil, ErrInvalidYAML
	}
	if hasCommentInFlowSpan(seq.Start, seq.End) {
		return nil, refuse(ErrUnsupportedShape, nil, seq.Start.Position.Line, seq.Start.Position.Column, "multi-line flow sequence contains comments")
	}
	var parts []string
	for i, v := range seq.Values {
		if i == removeIdx {
			continue
		}
		parts = append(parts, li.nodeText(v))
	}
	if appendItem != nil {
		parts = append(parts, *appendItem)
	}
	return splice(src, openOff, closeOff, "["+strings.Join(parts, ", ")+"]"), nil
}

// hasCommentInFlowSpan reports whether any YAML comment token appears strictly
// between the opening and closing delimiters of a flow collection.
func hasCommentInFlowSpan(startTok, endTok *token.Token) bool {
	if startTok == nil || endTok == nil {
		return false
	}
	for tk := startTok.Next; tk != nil && tk != endTok; tk = tk.Next {
		if tk.Type == token.CommentType {
			return true
		}
	}
	return false
}

// Rendering helpers.

func renderNewNestedEntry(keys []string, val Value, indent, step int, eol string) string {
	var b strings.Builder
	for i := 0; i < len(keys)-1; i++ {
		b.WriteString(strings.Repeat(" ", indent+i*step))
		b.WriteString(formatMappingKey(keys[i]))
		b.WriteByte(':')
		b.WriteString(eol)
	}
	leafIndent := indent + (len(keys)-1)*step
	leafKey := formatMappingKey(keys[len(keys)-1])
	b.WriteString(strings.Repeat(" ", leafIndent))
	b.WriteString(leafKey)
	b.WriteByte(':')

	switch val.kind {
	case valueScalar:
		b.WriteByte(' ')
		b.WriteString(formatScalar(val.scalar, quotePlain, ctxBlock))
	case valueList:
		b.WriteByte(' ')
		b.WriteString(formatFlowList(val.items, quotePlain, ctxFlowSeq))
	case valueMapping:
		if len(val.fields) == 0 {
			b.WriteString(" {}")
		} else {
			b.WriteString(eol)
			b.WriteString(renderFieldsBlock(val.fields, leafIndent+step, eol))
		}
	}
	return b.String()
}

func renderFieldsBlock(fields []Field, indent int, eol string) string {
	prefix := strings.Repeat(" ", indent)
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteString(eol)
		}
		b.WriteString(prefix)
		b.WriteString(formatMappingKey(f.Key))
		b.WriteString(": ")
		b.WriteString(formatScalar(f.Value, quotePlain, ctxBlock))
	}
	return b.String()
}

func formatFlowList(items []Scalar, preferred quoteStyle, ctx scalarContext) string {
	if len(items) == 0 {
		return "[]"
	}
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = formatScalar(it, preferred, ctx)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatFlowValue(val Value) string {
	switch val.kind {
	case valueScalar:
		return formatScalar(val.scalar, quotePlain, ctxFlowMap)
	case valueList:
		return formatFlowList(val.items, quotePlain, ctxFlowMap)
	case valueMapping:
		if len(val.fields) == 0 {
			return "{}"
		}
		parts := make([]string, len(val.fields))
		for i, f := range val.fields {
			parts[i] = formatMappingKey(f.Key) + ": " + formatScalar(f.Value, quotePlain, ctxFlowMap)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		return "null"
	}
}

func formatFlowNested(keys []string, val Value) string {
	if len(keys) == 1 {
		return formatMappingKey(keys[0]) + ": " + formatFlowValue(val)
	}
	return formatMappingKey(keys[0]) + ": {" + formatFlowNested(keys[1:], val) + "}"
}

// Low-level splicing and geometry helpers.

func appendTopLevel(src []byte, li *lineIndex, block string) []byte {
	eol := li.lineBreak()
	if len(src) == 0 {
		return []byte(block)
	}
	var b bytes.Buffer
	b.Grow(len(src) + len(block) + 4)
	b.Write(src)
	if li.hasTrailingNewline {
		if !endsWithBlankLine(src) {
			b.WriteString(eol)
		}
		b.WriteString(block)
		b.WriteString(eol)
	} else {
		b.WriteString(eol)
		b.WriteString(eol)
		b.WriteString(block)
	}
	return b.Bytes()
}

func endsWithBlankLine(src []byte) bool {
	if bytes.Equal(src, []byte("\n")) || bytes.Equal(src, []byte("\r\n")) {
		return true
	}
	if bytes.HasSuffix(src, []byte("\r\n\r\n")) {
		return true
	}
	if bytes.HasSuffix(src, []byte("\n\n")) {
		return true
	}
	return false
}

func insertBlockAt(src []byte, li *lineIndex, insertOff int, block string) []byte {
	eol := li.lineBreak()
	if insertOff == len(src) && !li.hasTrailingNewline {
		return splice(src, insertOff, insertOff, eol+block)
	}
	return splice(src, insertOff, insertOff, block+eol)
}

func deleteLineSpan(src []byte, li *lineIndex, startOff, endOff int) []byte {
	s, e := adjustDeleteSpan(src, li, startOff, endOff)
	return splice(src, s, e, "")
}

func adjustDeleteSpan(src []byte, li *lineIndex, startOff, endOff int) (int, int) {
	if endOff == len(src) && !li.hasTrailingNewline {
		// Preserve absence of trailing newline when removing the final line(s),
		// including any blank lines directly preceding the deleted entry.
		for startOff > 0 {
			if startOff >= 2 && src[startOff-2] == '\r' && src[startOff-1] == '\n' {
				startOff -= 2
			} else if src[startOff-1] == '\n' {
				startOff--
			} else {
				break
			}
		}
	}
	return startOff, endOff
}

func splice(src []byte, start, end int, repl string) []byte {
	out := make([]byte, 0, len(src)-(end-start)+len(repl))
	out = append(out, src[:start]...)
	out = append(out, repl...)
	out = append(out, src[end:]...)
	return out
}

func flowCollectionSpan(li *lineIndex, node ast.Node) (startOff, endOff int, ok bool) {
	var start, end *token.Token
	switch n := node.(type) {
	case *ast.SequenceNode:
		if n.IsFlowStyle {
			start, end = n.Start, n.End
		}
	case *ast.MappingNode:
		if n.IsFlowStyle {
			start, end = n.Start, n.End
		}
	}
	if start == nil || end == nil {
		return 0, 0, false
	}
	s, ok1 := li.tokenOffset(start)
	e, ok2 := li.tokenOffset(end)
	if !ok1 || !ok2 || e < s {
		return 0, 0, false
	}
	return s, e + 1, true
}

func flowItemEndOffset(li *lineIndex, node ast.Node) (int, error) {
	if _, endOff, ok := flowCollectionSpan(li, node); ok {
		return endOff, nil
	}
	tk := node.GetToken()
	startOff, ok := li.tokenOffset(tk)
	if !ok {
		return 0, ErrInvalidYAML
	}
	endOff, ok := li.scalarEndOffset(tk, startOff)
	if !ok {
		return 0, ErrInvalidYAML
	}
	return endOff, nil
}

func isBlockCollection(node ast.Node) bool {
	switch n := node.(type) {
	case *ast.MappingNode:
		return !n.IsFlowStyle
	case *ast.SequenceNode:
		return !n.IsFlowStyle
	}
	return false
}

func pathKeysOnly(path Path, from int) ([]string, error) {
	keys := make([]string, 0, len(path)-from)
	for i := from; i < len(path); i++ {
		if path[i].IsIndex {
			return nil, refuse(ErrNotSequence, path[:i], 0, 0, "cannot create sequence index")
		}
		keys = append(keys, path[i].Key)
	}
	return keys, nil
}

func detectIndentStep(root ast.Node) int {
	m, ok := root.(*ast.MappingNode)
	if !ok || m.IsFlowStyle {
		return 2
	}
	for _, mv := range m.Values {
		if mv.Key == nil || mv.Key.GetToken() == nil || mv.Key.GetToken().Position == nil {
			continue
		}
		parentCol := mv.Key.GetToken().Position.Column
		if cm, ok := mv.Value.(*ast.MappingNode); ok && !cm.IsFlowStyle && len(cm.Values) > 0 {
			childCol := cm.Values[0].Key.GetToken().Position.Column
			if diff := childCol - parentCol; diff > 0 && diff <= 8 {
				return diff
			}
		}
	}
	return 2
}
