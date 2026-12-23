package app

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

const (
	switchKey      = "edge.switch"
	carrierPortKey = "edge.switch_carrier_port"
)

var (
	switchPath      = yamledit.KeyPath("edge", "switch")
	carrierPortPath = yamledit.KeyPath("edge", "switch_carrier_port")
)

// SwitchPool is the switch pool as the file has it, in file order.
// CarrierPort is nil when the file does not set it: carrier traffic then goes
// to each node's own port.
type SwitchPool struct {
	Nodes       []string `json:"nodes"`
	CarrierPort any      `json:"carrier_port,omitempty"`
}

// SwitchNode is one entry of edge.switch.
type SwitchNode struct {
	Node string `json:"node"` // as written, so a ${VAR} stays a reference
	Key  string `json:"key"`
	Line int    `json:"line,omitempty"`
}

// SwitchChanges names the changes of one `switch update`.
type SwitchChanges struct {
	AddNodes      []string
	RemoveNodes   []string
	CarrierPort   *int
	NoCarrierPort bool
}

// poolNode is one entry of edge.switch with the address it stands for.
type poolNode struct {
	text     string
	addr     netip.AddrPort // zero when the entry is not a switch node
	err      error          // a ${VAR} without a value, so the address is unknown
	variable bool           // written with a ${VAR}: text is the reference, not an address
}

type poolFile struct {
	SwitchPool
	nodes  []poolNode
	isList bool // false when the file has no list of nodes
}

func nodeKey(i int) string { return fmt.Sprintf("%s[%d]", switchKey, i) }

// readPool reads the pool from src, which need not validate.
func readPool(src []byte, lookup envLookup) (poolFile, error) {
	f := configFile{src: src}
	pool := poolFile{SwitchPool: SwitchPool{Nodes: []string{}}}
	key, _ := config.FindSchemaKey(switchKey)
	v, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return poolFile{}, err
	}
	var items []any
	if items, pool.isList = v.([]any); !pool.isList && v != nil {
		items = []any{v}
	}
	text := func(v any) string {
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	}
	for i, item := range items {
		n := poolNode{text: text(item)}
		n.variable = strings.Contains(n.text, "${")
		var expanded string
		if expanded, n.err = config.ExpandValue(nodeKey(i), n.text, lookup); n.err == nil {
			n.addr, _ = config.ParseSwitchNode(expanded)
		}
		n.text = text(f.masked(key, item))
		pool.nodes = append(pool.nodes, n)
		pool.Nodes = append(pool.Nodes, n.text)
	}
	key, _ = config.FindSchemaKey(carrierPortKey)
	port, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return poolFile{}, err
	}
	pool.CarrierPort = f.masked(key, port)
	return pool, nil
}

// index returns the place of node in the pool, or -1.
func (p poolFile) index(node netip.AddrPort) int {
	return slices.IndexFunc(p.nodes, func(n poolNode) bool { return n.addr == node })
}

// unresolved is why the address of an entry is unknown, or nil. While there is
// such an entry, no node can be called missing.
func (p poolFile) unresolved(src []byte, envFile string) error {
	for _, n := range p.nodes {
		if n.err != nil {
			return withLines(ConfigErrors(n.err, envFile), src)
		}
	}
	return nil
}

// loadPool reads the pool for a command that changes nothing.
func loadPool(path, envFile string) (poolFile, []byte, error) {
	lookup, err := LoadEnvLookup(envFile)
	if err != nil {
		return poolFile{}, nil, err
	}
	src, err := config.ReadFile(path)
	if err != nil {
		return poolFile{}, nil, ConfigErrors(err, envFile)
	}
	pool, err := readPool(src, lookup)
	if err != nil {
		_, base := config.ParseWithEnv(src, lookup)
		return poolFile{}, nil, yamlError(err, ConfigErrors(base, envFile))
	}
	return pool, src, nil
}

// SwitchList reads the pool. The file need not validate.
func SwitchList(path, envFile string) (SwitchPool, error) {
	pool, _, err := loadPool(path, envFile)
	return pool.SwitchPool, err
}

// SwitchGet finds one node by its address. The file need not validate.
func SwitchGet(path, envFile, node string) (SwitchNode, error) {
	want, err := parseNodes([]string{node})
	if err != nil {
		return SwitchNode{}, err
	}
	pool, src, err := loadPool(path, envFile)
	if err != nil {
		return SwitchNode{}, err
	}
	i := pool.index(want[0])
	if i < 0 {
		if err := pool.unresolved(src, envFile); err != nil {
			return SwitchNode{}, err
		}
		return SwitchNode{}, missingNode(want[0], "freesbc switch list shows the pool")
	}
	return SwitchNode{Node: pool.nodes[i].text, Key: nodeKey(i), Line: labelLine(src, nodeKey(i))}, nil
}

// SwitchAdd appends nodes to the pool. A node it already has is an error.
func SwitchAdd(opts EditOptions, nodes []string) (EditResult, error) {
	add, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{add: add, addArg: "argument"})
}

// SwitchSet makes the pool exactly nodes. Their order means nothing: a node
// that stays keeps its place and spelling.
func SwitchSet(opts EditOptions, nodes []string) (EditResult, error) {
	set, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{set: set})
}

// SwitchDelete removes nodes from the pool. A node it does not have is an
// error unless ifExists.
func SwitchDelete(opts EditOptions, nodes []string, ifExists bool) (EditResult, error) {
	remove, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{remove: remove, ifExists: ifExists, missingHint: "pass --if-exists to accept that"})
}

// SwitchUpdate makes several changes to the pool in one edit.
func SwitchUpdate(opts EditOptions, up SwitchChanges) (EditResult, error) {
	nodes, err := parseNodes(slices.Concat(up.AddNodes, up.RemoveNodes))
	if err != nil {
		return EditResult{}, err
	}
	switch p := up.CarrierPort; {
	case p != nil && up.NoCarrierPort:
		return EditResult{}, usageError(carrierPortKey, "--carrier-port and --no-carrier-port exclude each other", "")
	case p != nil && (*p < 1 || *p > 65535):
		return EditResult{}, usageError(carrierPortKey, fmt.Sprintf("%d is not a port (1-65535)", *p), "--no-carrier-port removes the key, so each node's own port is used")
	case len(nodes) == 0 && p == nil && !up.NoCarrierPort:
		return EditResult{}, usageError("", "names no change", "want --add-node, --remove-node, --carrier-port or --no-carrier-port")
	}
	return editPool(opts, poolEdit{
		add: nodes[:len(up.AddNodes)], addArg: "--add-node", remove: nodes[len(up.AddNodes):], missingHint: "freesbc switch list shows the pool",
		carrierPort: up.CarrierPort, noCarrierPort: up.NoCarrierPort,
	})
}

// parseNodes parses the nodes one command names. Each may be named once.
func parseNodes(args []string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, arg := range args {
		node, ok := config.ParseSwitchNode(arg)
		if !ok {
			return nil, usageError(switchKey, fmt.Sprintf("%q is not the literal IP:port of a switch node", arg),
				"such as 10.77.0.10:5060 or [fd00::10]:5060")
		}
		if slices.Contains(out, node) {
			return nil, usageError(switchKey, fmt.Sprintf("%s is named more than once", node), "")
		}
		out = append(out, node)
	}
	return out, nil
}

func missingNode(node netip.AddrPort, hint string) *Error {
	return &Error{Code: CodeNotFound, Key: switchKey, Message: fmt.Sprintf("%s is not in the pool", node), Hint: hint}
}

// poolEdit is one change of the pool: the whole of it (set) or nodes to add
// and remove, and the carrier port.
type poolEdit struct {
	set           []netip.AddrPort
	add, remove   []netip.AddrPort
	addArg        string // how a message names add[i] by its place: "argument", "--add-node"
	ifExists      bool   // a node to remove may be missing
	missingHint   string
	carrierPort   *int
	noCarrierPort bool
}

func editPool(opts EditOptions, ed poolEdit) (EditResult, error) {
	return editConfig(opts, func(src []byte, _ *config.Config, lookup envLookup) (editPlan, error) {
		pool, err := readPool(src, lookup)
		if err != nil {
			return editPlan{}, err
		}
		add, drop, err := ed.nodes(pool, src, opts.EnvFile)
		if err != nil {
			return editPlan{}, err
		}
		var ops []yamledit.Op
		if ed.set != nil && !pool.isList && len(pool.nodes) > 0 {
			// One value where the list belongs: there is no list to keep.
			var items []yamledit.Scalar
			for _, node := range add {
				items = append(items, yamledit.String(node.String()))
			}
			ops = append(ops, yamledit.Set(switchPath, yamledit.ListValue(items...)))
		} else {
			// Adding comes first: a list that is empty in between loses its
			// style. Removing goes backwards and by place: a place names an
			// entry whatever its spelling.
			for _, node := range add {
				ops = append(ops, yamledit.ListAppend(switchPath, yamledit.String(node.String())))
			}
			for _, i := range slices.Backward(drop) {
				ops = append(ops, yamledit.Delete(append(slices.Clone(switchPath), yamledit.Index(i))))
			}
		}

		entry := SwitchPool{Nodes: []string{}, CarrierPort: pool.CarrierPort}
		for i, n := range pool.nodes {
			if !slices.Contains(drop, i) {
				entry.Nodes = append(entry.Nodes, n.text)
			}
		}
		for _, node := range add {
			entry.Nodes = append(entry.Nodes, node.String())
		}
		switch {
		case ed.carrierPort != nil:
			ops = append(ops, yamledit.Set(carrierPortPath, yamledit.IntValue(*ed.carrierPort)))
			entry.CarrierPort = *ed.carrierPort
		case ed.noCarrierPort:
			ops = append(ops, yamledit.Delete(carrierPortPath))
			entry.CarrierPort = nil
		}
		return editPlan{ops: ops, entryName: "switch", entry: entry}, nil
	})
}

// nodes returns the nodes to append and the places, in order, of the entries
// to remove. A file that does not validate can list a node twice: every entry
// of a removed node goes, and set keeps the first. One value where the list
// belongs has no entry set could keep.
func (ed poolEdit) nodes(pool poolFile, src []byte, envFile string) (add []netip.AddrPort, drop []int, err error) {
	if ed.set != nil {
		for i, n := range pool.nodes {
			if !pool.isList || !slices.Contains(ed.set, n.addr) || pool.index(n.addr) != i {
				drop = append(drop, i)
			}
		}
		for _, node := range ed.set {
			if !pool.isList || pool.index(node) < 0 {
				add = append(add, node)
			}
		}
		return add, drop, nil
	}
	var failed Errors
	for k, node := range ed.add {
		if i := pool.index(node); i >= 0 {
			// A ${VAR} entry is named as written and the argument by its place:
			// the argument's value is not echoed, since it is the variable's value.
			var msg string
			if n := pool.nodes[i]; n.variable {
				msg = fmt.Sprintf("%s %d is already in the pool, written as %s", ed.addArg, k+1, strconv.Quote(n.text))
			} else {
				msg = node.String() + " is already in the pool"
				if text := n.text; text != node.String() {
					msg += ", written as " + strconv.Quote(text)
				}
			}
			failed.List = append(failed.List, Error{
				Code: CodeAlreadyExists, Key: nodeKey(i), Line: labelLine(src, nodeKey(i)), Message: msg,
				Hint: "leave it out, or give the whole pool to freesbc switch set",
			})
		}
	}
	for _, node := range ed.remove {
		if pool.index(node) < 0 {
			if err := pool.unresolved(src, envFile); err != nil {
				return nil, nil, err
			}
			if !ed.ifExists {
				failed.List = append(failed.List, *missingNode(node, ed.missingHint))
			}
		}
	}
	if len(failed.List) > 0 {
		return nil, nil, &failed
	}
	for i, n := range pool.nodes {
		if slices.Contains(ed.remove, n.addr) {
			drop = append(drop, i)
		}
	}
	return ed.add, drop, nil
}
