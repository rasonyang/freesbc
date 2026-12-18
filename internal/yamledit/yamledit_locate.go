package yamledit

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/token"
)

// Segment identifies one step in a YAML path: either a mapping key or a
// 0-based sequence index.
type Segment struct {
	Key     string
	Index   int
	IsIndex bool
}

// Key returns a mapping-key path segment. A key containing dots or brackets is
// kept as a single segment.
func Key(name string) Segment {
	return Segment{Key: name}
}

// Index returns a 0-based sequence-index path segment.
func Index(i int) Segment {
	return Segment{Index: i, IsIndex: true}
}

// Path is a sequence of segments from the document root.
type Path []Segment

// KeyPath builds a Path composed solely of mapping keys.
func KeyPath(keys ...string) Path {
	p := make(Path, len(keys))
	for i, k := range keys {
		p[i] = Key(k)
	}
	return p
}

// String formats the path in human-readable dotted/bracketed notation.
func (p Path) String() string {
	var b strings.Builder
	for i, s := range p {
		if s.IsIndex {
			fmt.Fprintf(&b, "[%d]", s.Index)
			continue
		}
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(s.Key)
	}
	return b.String()
}

// Location is the 1-based position of a YAML key or sequence item.
type Location struct {
	Line     int  // 1-based line number
	Column   int  // 1-based rune column
	Found    bool // true when the full path or label matched
	Ancestor bool // true when LocateLabel fell back to the deepest existing ancestor
	Matched  Path // segments that matched
}

// Locate returns the 1-based line and column of the key or sequence item named
// by path. It returns ErrNotFound if a key or index does not exist, and a
// *RefusalError for unsupported constructs (invariant 6).
func Locate(src []byte, path Path) (Location, error) {
	if len(path) == 0 {
		return Location{}, ErrEmptyPath
	}
	f, _, err := parseSource(src)
	if err != nil {
		return Location{}, err
	}
	root := docRoot(f)
	if root == nil {
		return Location{}, ErrNotFound
	}
	res, err := resolvePath(root, path)
	if err != nil {
		return Location{}, err
	}
	if !res.found {
		return Location{}, ErrNotFound
	}
	line, col := nodeLocation(res.entry, res.node)
	matched := make(Path, len(path))
	copy(matched, path)
	return Location{
		Line:    line,
		Column:  col,
		Found:   true,
		Matched: matched,
	}, nil
}

// LocateLabel resolves a dotted/bracketed label such as
// "edge.carriers.my.carrier.transport" or "edge.switch[0]" against src using
// the longest matching mapping key at each step. When the full label is not in
// the document, LocateLabel returns the deepest existing ancestor with
// Found=false and Ancestor=true (or zero Location if no segment matched).
func LocateLabel(src []byte, label string) (Location, error) {
	if label == "" {
		return Location{}, ErrEmptyPath
	}
	f, _, err := parseSource(src)
	if err != nil {
		return Location{}, err
	}
	root := docRoot(f)
	if root == nil {
		return Location{}, nil
	}

	var (
		cur      ast.Node = root
		curEntry *ast.MappingValueNode
		matched  Path
		rem      = label
	)

	for rem != "" {
		if err := checkNodeNotAnchorAlias(cur, matched); err != nil {
			return Location{}, err
		}
		if rem[0] == '[' {
			idx, rest, ok := parseBracketIndex(rem)
			if !ok {
				break
			}
			seq, ok := cur.(*ast.SequenceNode)
			if !ok {
				break
			}
			if idx < 0 || idx >= len(seq.Values) {
				break
			}
			next := seq.Values[idx]
			nextPath := append(matched[:len(matched):len(matched)], Index(idx))
			if err := checkNodeNotAnchorAlias(next, nextPath); err != nil {
				return Location{}, err
			}
			cur = next
			curEntry = nil
			matched = nextPath
			rem = rest
			if strings.HasPrefix(rem, ".") {
				rem = rem[1:]
				if rem == "" {
					// Trailing dot means incomplete label.
					return makeAncestorLocation(curEntry, cur, matched), nil
				}
			}
			continue
		}

		m, ok := cur.(*ast.MappingNode)
		if !ok {
			break
		}
		if err := checkMappingMergeKey(m, matched); err != nil {
			return Location{}, err
		}
		bestMV, bestKey, bestLen, err := findLongestKey(m, rem, matched)
		if err != nil {
			return Location{}, err
		}
		if bestMV == nil {
			break
		}
		nextPath := append(matched[:len(matched):len(matched)], Key(bestKey))
		if err := checkNodeNotAnchorAlias(bestMV.Value, nextPath); err != nil {
			return Location{}, err
		}
		cur = bestMV.Value
		curEntry = bestMV
		matched = nextPath
		rem = rem[bestLen:]
		if strings.HasPrefix(rem, ".") {
			rem = rem[1:]
			if rem == "" {
				return makeAncestorLocation(curEntry, cur, matched), nil
			}
		}
	}

	if rem == "" && len(matched) > 0 {
		line, col := nodeLocation(curEntry, cur)
		return Location{
			Line:    line,
			Column:  col,
			Found:   true,
			Matched: matched,
		}, nil
	}
	if len(matched) == 0 {
		return Location{}, nil
	}
	return makeAncestorLocation(curEntry, cur, matched), nil
}

func makeAncestorLocation(entry *ast.MappingValueNode, node ast.Node, matched Path) Location {
	line, col := nodeLocation(entry, node)
	return Location{
		Line:     line,
		Column:   col,
		Found:    false,
		Ancestor: true,
		Matched:  matched,
	}
}

// Get returns the raw text as written in src for the scalar or node at path.
func Get(src []byte, path Path) (string, error) {
	if len(path) == 0 {
		return "", ErrEmptyPath
	}
	f, li, err := parseSource(src)
	if err != nil {
		return "", err
	}
	root := docRoot(f)
	if root == nil {
		return "", ErrNotFound
	}
	res, err := resolvePath(root, path)
	if err != nil {
		return "", err
	}
	if !res.found {
		return "", ErrNotFound
	}
	return li.nodeText(res.node), nil
}

// nodeText extracts the exact written text of node from li.src.
func (li *lineIndex) nodeText(node ast.Node) string {
	if node == nil {
		return ""
	}
	switch n := node.(type) {
	case *ast.MappingNode:
		if n.IsFlowStyle {
			start, ok1 := li.tokenOffset(n.Start)
			end, ok2 := li.tokenOffset(n.End)
			if ok1 && ok2 && end >= start {
				return string(li.src[start : end+1])
			}
		}
		if len(n.Values) == 0 {
			return ""
		}
		firstTk := n.Values[0].Key.GetToken()
		firstLine := firstTk.Position.Line
		lastLine, ok := li.nodeLastLine(n)
		if !ok {
			return ""
		}
		if li.hasNonSpacePrefixOnLine(firstLine, firstTk.Position.Column) {
			return li.dedentedBlockText(firstLine, firstTk.Position.Column, lastLine)
		}
		return string(li.src[li.lineStart(firstLine):li.lineEnd(lastLine)])

	case *ast.SequenceNode:
		if n.IsFlowStyle {
			start, ok1 := li.tokenOffset(n.Start)
			end, ok2 := li.tokenOffset(n.End)
			if ok1 && ok2 && end >= start {
				return string(li.src[start : end+1])
			}
		}
		if len(n.Values) == 0 {
			return ""
		}
		firstTk := n.Start
		if len(n.Entries) > 0 && n.Entries[0].Start != nil && n.Entries[0].Start.Position != nil {
			firstTk = n.Entries[0].Start
		}
		firstLine := firstTk.Position.Line
		lastLine, ok := li.nodeLastLine(n)
		if !ok {
			return ""
		}
		if li.hasNonSpacePrefixOnLine(firstLine, firstTk.Position.Column) {
			return li.dedentedBlockText(firstLine, firstTk.Position.Column, lastLine)
		}
		return string(li.src[li.lineStart(firstLine):li.lineEnd(lastLine)])

	case *ast.LiteralNode:
		start, ok1 := li.tokenOffset(n.Start)
		lastLine, ok2 := li.literalLastLine(n)
		if ok1 && ok2 {
			return string(li.src[start:li.lineEnd(lastLine)])
		}
		return ""

	case *ast.NullNode:
		tk := n.GetToken()
		if tk == nil || tk.Type == token.ImplicitNullType {
			return ""
		}
		start, ok := li.tokenOffset(tk)
		if !ok {
			return ""
		}
		end, ok := li.scalarEndOffset(tk, start)
		if !ok {
			return ""
		}
		return string(li.src[start:end])
	}

	tk := node.GetToken()
	if tk == nil {
		return ""
	}
	start, ok := li.tokenOffset(tk)
	if !ok {
		return ""
	}
	end, ok := li.scalarEndOffset(tk, start)
	if !ok {
		return ""
	}
	return string(li.src[start:end])
}

// dedentedBlockText extracts a block node that starts on a line shared with an
// outer sequence indicator (e.g. "  - name: a\n    addr: x"), starting at
// (firstLine, firstCol) and stripping up to firstCol-1 leading spaces from
// subsequent lines so the returned text is valid standalone YAML.
func (li *lineIndex) dedentedBlockText(firstLine, firstCol, lastLine int) string {
	startOff, ok := li.byteOffset(firstLine, firstCol)
	if !ok {
		return ""
	}
	var b strings.Builder
	b.Write(li.src[startOff:li.lineEnd(firstLine)])
	indent := firstCol - 1
	eol := li.lineBreak()
	for l := firstLine + 1; l <= lastLine; l++ {
		b.WriteString(eol)
		lineBytes := li.lineContent(l)
		trim := 0
		for trim < indent && trim < len(lineBytes) && lineBytes[trim] == ' ' {
			trim++
		}
		b.Write(lineBytes[trim:])
	}
	return b.String()
}

func isImplicitNull(node ast.Node) bool {
	nn, ok := node.(*ast.NullNode)
	return ok && nn.GetToken() != nil && nn.GetToken().Type == token.ImplicitNullType
}

func docRoot(f *ast.File) ast.Node {
	if f == nil || len(f.Docs) == 0 {
		return nil
	}
	body := f.Docs[0].Body
	switch body.(type) {
	case nil, *ast.CommentGroupNode, *ast.CommentNode:
		return nil
	}
	return body
}

type pathResult struct {
	found  bool
	node   ast.Node
	entry  *ast.MappingValueNode // set when the final step was a mapping key
	parent ast.Node
	inFlow bool // true when any traversed ancestor is a flow collection
	// deepest records how far traversal got when found == false.
	depth        int
	deepestNode  ast.Node
	deepestEntry *ast.MappingValueNode
}

func resolvePath(root ast.Node, path Path) (pathResult, error) {
	var (
		cur      ast.Node = root
		curEntry *ast.MappingValueNode
		parent   ast.Node
		inFlow   bool
	)
	if err := checkNodeNotAnchorAlias(cur, nil); err != nil {
		return pathResult{}, err
	}
	for i, seg := range path {
		prefix := path[:i]
		if seg.IsIndex {
			switch n := cur.(type) {
			case *ast.SequenceNode:
				if n.IsFlowStyle {
					inFlow = true
				}
				if seg.Index < 0 || seg.Index >= len(n.Values) {
					return pathResult{
						found:        false,
						inFlow:       inFlow,
						depth:        i,
						deepestNode:  cur,
						deepestEntry: curEntry,
					}, nil
				}
				next := n.Values[seg.Index]
				if err := checkNodeNotAnchorAlias(next, path[:i+1]); err != nil {
					return pathResult{}, err
				}
				parent = cur
				cur = next
				curEntry = nil
			case *ast.MappingNode:
				line, col := nodeLocation(curEntry, cur)
				return pathResult{}, refuse(ErrNotSequence, prefix, line, col, "cannot index into a mapping")
			default:
				line, col := nodeLocation(curEntry, cur)
				return pathResult{}, refuse(ErrPathThroughScalar, prefix, line, col, "")
			}
			continue
		}

		// Mapping key lookup.
		switch n := cur.(type) {
		case *ast.MappingNode:
			if err := checkMappingMergeKey(n, prefix); err != nil {
				return pathResult{}, err
			}
			mv, err := findMappingKey(n, seg.Key, prefix)
			if err != nil {
				return pathResult{}, err
			}
			if mv == nil {
				return pathResult{
					found:        false,
					inFlow:       inFlow,
					depth:        i,
					deepestNode:  cur,
					deepestEntry: curEntry,
				}, nil
			}
			if n.IsFlowStyle {
				inFlow = true
			}
			if err := checkNodeNotAnchorAlias(mv.Value, path[:i+1]); err != nil {
				return pathResult{}, err
			}
			parent = cur
			cur = mv.Value
			curEntry = mv
		case *ast.SequenceNode:
			line, col := nodeLocation(curEntry, cur)
			return pathResult{}, refuse(ErrPathThroughScalar, prefix, line, col, "cannot look up key in a sequence")
		default:
			if isImplicitNull(cur) {
				return pathResult{
					found:        false,
					inFlow:       inFlow,
					depth:        i,
					deepestNode:  cur,
					deepestEntry: curEntry,
				}, nil
			}
			line, col := nodeLocation(curEntry, cur)
			return pathResult{}, refuse(ErrPathThroughScalar, prefix, line, col, "")
		}
	}
	return pathResult{
		found:  true,
		node:   cur,
		entry:  curEntry,
		parent: parent,
		inFlow: inFlow,
		depth:  len(path),
	}, nil
}

func nodeLocation(entry *ast.MappingValueNode, node ast.Node) (line, col int) {
	if entry != nil && entry.Key != nil && entry.Key.GetToken() != nil && entry.Key.GetToken().Position != nil {
		p := entry.Key.GetToken().Position
		return p.Line, p.Column
	}
	if node != nil && node.GetToken() != nil && node.GetToken().Position != nil {
		p := node.GetToken().Position
		return p.Line, p.Column
	}
	return 0, 0
}

func checkNodeNotAnchorAlias(node ast.Node, path Path) error {
	if node == nil {
		return nil
	}
	switch n := node.(type) {
	case *ast.AnchorNode:
		line, col := tokenPos(n.Start)
		return refuse(ErrAnchor, path, line, col, "")
	case *ast.AliasNode:
		line, col := tokenPos(n.Start)
		return refuse(ErrAlias, path, line, col, "")
	case *ast.TagNode:
		line, col := tokenPos(n.Start)
		return refuse(ErrTag, path, line, col, "")
	}
	return nil
}

func checkMappingMergeKey(m *ast.MappingNode, path Path) error {
	for _, mv := range m.Values {
		if mv.Key == nil {
			continue
		}
		if mv.Key.IsMergeKey() {
			line, col := tokenPos(mv.Key.GetToken())
			return refuse(ErrMergeKey, path, line, col, "")
		}
		if _, ok := mv.Key.(*ast.MergeKeyNode); ok {
			line, col := tokenPos(mv.Key.GetToken())
			return refuse(ErrMergeKey, path, line, col, "")
		}
	}
	return nil
}

// checkSubtreeNoAnchorAliasMerge checks that no anchor, alias or merge key
// appears anywhere inside node (used when replacing or deleting a subtree).
func checkSubtreeNoAnchorAliasMerge(node ast.Node, path Path) error {
	if node == nil {
		return nil
	}
	if err := checkNodeNotAnchorAlias(node, path); err != nil {
		return err
	}
	switch n := node.(type) {
	case *ast.MappingNode:
		if err := checkMappingMergeKey(n, path); err != nil {
			return err
		}
		for _, mv := range n.Values {
			if err := checkNodeNotAnchorAlias(mv.Key, path); err != nil {
				return err
			}
			k := keyString(mv.Key)
			childPath := append(path[:len(path):len(path)], Key(k))
			if err := checkSubtreeNoAnchorAliasMerge(mv.Value, childPath); err != nil {
				return err
			}
		}
	case *ast.SequenceNode:
		for i, v := range n.Values {
			childPath := append(path[:len(path):len(path)], Index(i))
			if err := checkSubtreeNoAnchorAliasMerge(v, childPath); err != nil {
				return err
			}
		}
	case *ast.TagNode:
		return checkSubtreeNoAnchorAliasMerge(n.Value, path)
	}
	return nil
}

func findMappingKey(m *ast.MappingNode, key string, parentPath Path) (*ast.MappingValueNode, error) {
	for _, mv := range m.Values {
		if mv.Key == nil {
			continue
		}
		if err := checkKeyNotAnchorAlias(mv.Key, parentPath); err != nil {
			return nil, err
		}
		if keyString(mv.Key) == key {
			return mv, nil
		}
	}
	return nil, nil
}

func findLongestKey(m *ast.MappingNode, rem string, parentPath Path) (*ast.MappingValueNode, string, int, error) {
	var (
		bestMV  *ast.MappingValueNode
		bestKey string
		bestLen = -1
	)
	for _, mv := range m.Values {
		if mv.Key == nil {
			continue
		}
		if err := checkKeyNotAnchorAlias(mv.Key, parentPath); err != nil {
			return nil, "", 0, err
		}
		k := keyString(mv.Key)
		if k == "" {
			continue
		}
		if !strings.HasPrefix(rem, k) {
			continue
		}
		rest := rem[len(k):]
		if rest != "" && rest[0] != '.' && rest[0] != '[' {
			continue
		}
		if len(k) > bestLen {
			bestLen = len(k)
			bestKey = k
			bestMV = mv
		}
	}
	return bestMV, bestKey, bestLen, nil
}

func checkKeyNotAnchorAlias(k ast.MapKeyNode, parentPath Path) error {
	switch kn := k.(type) {
	case *ast.AnchorNode:
		line, col := tokenPos(kn.Start)
		return refuse(ErrAnchor, parentPath, line, col, "")
	case *ast.AliasNode:
		line, col := tokenPos(kn.Start)
		return refuse(ErrAlias, parentPath, line, col, "")
	case *ast.TagNode:
		line, col := tokenPos(kn.Start)
		return refuse(ErrTag, parentPath, line, col, "")
	}
	return nil
}

func keyString(k ast.MapKeyNode) string {
	if k == nil {
		return ""
	}
	if mk, ok := k.(*ast.MappingKeyNode); ok && mk.Value != nil {
		if tk := mk.Value.GetToken(); tk != nil {
			return tk.Value
		}
	}
	if tk := k.GetToken(); tk != nil {
		return tk.Value
	}
	return ""
}

func tokenPos(tk *token.Token) (line, col int) {
	if tk == nil || tk.Position == nil {
		return 0, 0
	}
	return tk.Position.Line, tk.Position.Column
}

func parseBracketIndex(s string) (idx int, rest string, ok bool) {
	if len(s) < 3 || s[0] != '[' {
		return 0, "", false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx <= 1 {
		return 0, "", false
	}
	n, err := strconv.Atoi(s[1:closeIdx])
	if err != nil || n < 0 {
		return 0, "", false
	}
	return n, s[closeIdx+1:], true
}
