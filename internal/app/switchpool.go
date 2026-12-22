package app

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/yamledit"
)

const (
	switchKey      = "edge.switch"
	drainKey       = "edge.switch_drain"
	carrierPortKey = "edge.switch_carrier_port"
)

var (
	switchPath      = yamledit.KeyPath("edge", "switch")
	drainPath       = yamledit.KeyPath("edge", "switch_drain")
	carrierPortPath = yamledit.KeyPath("edge", "switch_carrier_port")
)

// SwitchPool is the switch pool as the file has it, in file order.
// CarrierPort is nil when the file does not set it: carrier traffic then goes
// to each node's own port.
type SwitchPool struct {
	Nodes       []string        `json:"nodes"`
	CarrierPort any             `json:"carrier_port,omitempty"`
	Draining    map[string]bool `json:"draining"`
	Drained     []string        `json:"drained,omitempty"`
	Undrained   []string        `json:"undrained,omitempty"`
}

// SwitchNode is one entry of edge.switch.
type SwitchNode struct {
	Node     string `json:"node"` // as written, so a ${VAR} stays a reference
	Key      string `json:"key"`
	Line     int    `json:"line,omitempty"`
	Draining bool   `json:"draining"`
}

// SwitchChanges names the changes of one `switch update`.
type SwitchChanges struct {
	AddNodes      []string
	RemoveNodes   []string
	DrainNodes    []string
	UndrainNodes  []string
	CarrierPort   *int
	NoCarrierPort bool
}

// poolNode is one entry of edge.switch with the address it stands for.
type poolNode struct {
	text string
	addr netip.AddrPort // zero when the entry is not a switch node
	err  error          // a ${VAR} without a value, so the address is unknown
}

type poolFile struct {
	SwitchPool
	nodes     []poolNode
	drain     []poolNode
	drainList bool
	isList    bool // false when the file has no list of nodes
}

func nodeKey(i int) string { return fmt.Sprintf("%s[%d]", switchKey, i) }

// readPool reads the pool from src, which need not validate.
func readPool(src []byte, lookup envLookup) (poolFile, error) {
	f := configFile{src: src}
	pool := poolFile{SwitchPool: SwitchPool{Nodes: []string{}, Draining: map[string]bool{}}}
	var err error
	pool.nodes, pool.isList, err = readPoolNodes(f, switchKey, lookup)
	if err != nil {
		return poolFile{}, err
	}
	pool.drain, pool.drainList, err = readPoolNodes(f, drainKey, lookup)
	if err != nil {
		return poolFile{}, err
	}
	for _, n := range pool.nodes {
		pool.Nodes = append(pool.Nodes, n.text)
		pool.Draining[n.text] = n.addr.IsValid() && containsNode(pool.drain, n.addr)
	}
	key, _ := config.FindSchemaKey(carrierPortKey)
	port, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return poolFile{}, err
	}
	pool.CarrierPort = f.masked(key, port)
	return pool, nil
}

func readPoolNodes(f configFile, name string, lookup envLookup) ([]poolNode, bool, error) {
	key, _ := config.FindSchemaKey(name)
	v, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return nil, false, err
	}
	items, isList := v.([]any)
	if !isList && v != nil {
		items = []any{v}
	}
	var nodes []poolNode
	for i, item := range items {
		if item == nil {
			item = ""
		}
		n := poolNode{text: fmt.Sprint(item)}
		var expanded string
		if expanded, n.err = config.ExpandValue(fmt.Sprintf("%s[%d]", name, i), n.text, lookup); n.err == nil {
			n.addr, _ = config.ParseSwitchNode(expanded)
		}
		n.text = fmt.Sprint(f.masked(key, item))
		nodes = append(nodes, n)
	}
	return nodes, isList, nil
}

func containsNode(nodes []poolNode, addr netip.AddrPort) bool {
	return slices.ContainsFunc(nodes, func(n poolNode) bool { return n.addr == addr })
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
	return SwitchNode{Node: pool.nodes[i].text, Key: nodeKey(i), Line: labelLine(src, nodeKey(i)), Draining: containsNode(pool.drain, want[0])}, nil
}

// SwitchAdd appends nodes to the pool. A node it already has is an error.
func SwitchAdd(opts EditOptions, nodes []string) (EditResult, error) {
	add, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{add: add})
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

// SwitchDrain marks existing nodes as draining.
func SwitchDrain(opts EditOptions, nodes []string) (EditResult, error) {
	return SwitchUpdate(opts, SwitchChanges{DrainNodes: nodes})
}

// SwitchUndrain returns existing nodes to the preferred pool.
func SwitchUndrain(opts EditOptions, nodes []string) (EditResult, error) {
	return SwitchUpdate(opts, SwitchChanges{UndrainNodes: nodes})
}

// SwitchUpdate makes several changes to the pool in one edit.
func SwitchUpdate(opts EditOptions, up SwitchChanges) (EditResult, error) {
	nodes, err := parseNodes(slices.Concat(up.AddNodes, up.RemoveNodes))
	if err != nil {
		return EditResult{}, err
	}
	drain, err := parseNodes(slices.Concat(up.DrainNodes, up.UndrainNodes))
	if err != nil {
		return EditResult{}, err
	}
	switch p := up.CarrierPort; {
	case p != nil && up.NoCarrierPort:
		return EditResult{}, usageError(carrierPortKey, "--carrier-port and --no-carrier-port exclude each other", "")
	case p != nil && (*p < 1 || *p > 65535):
		return EditResult{}, usageError(carrierPortKey, fmt.Sprintf("%d is not a port (1-65535)", *p), "--no-carrier-port removes the key, so each node's own port is used")
	case len(nodes) == 0 && len(drain) == 0 && p == nil && !up.NoCarrierPort:
		return EditResult{}, usageError("", "names no change", "want --add-node, --remove-node, --drain-node, --undrain-node, --carrier-port or --no-carrier-port")
	}
	return editPool(opts, poolEdit{
		add: nodes[:len(up.AddNodes)], remove: nodes[len(up.AddNodes):], missingHint: "freesbc switch list shows the pool",
		carrierPort: up.CarrierPort, noCarrierPort: up.NoCarrierPort,
		drain: drain[:len(up.DrainNodes)], undrain: drain[len(up.DrainNodes):],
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
	set            []netip.AddrPort
	add, remove    []netip.AddrPort
	drain, undrain []netip.AddrPort
	ifExists       bool // a node to remove may be missing
	missingHint    string
	carrierPort    *int
	noCarrierPort  bool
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

		entry := SwitchPool{Nodes: []string{}, CarrierPort: pool.CarrierPort, Draining: map[string]bool{}}
		var remaining []poolNode
		for i, n := range pool.nodes {
			if !slices.Contains(drop, i) {
				entry.Nodes = append(entry.Nodes, n.text)
				remaining = append(remaining, n)
			}
		}
		for _, node := range add {
			entry.Nodes = append(entry.Nodes, node.String())
			remaining = append(remaining, poolNode{text: node.String(), addr: node})
		}
		drainOps, err := ed.editDrain(src, opts.EnvFile, pool, remaining, &entry)
		if err != nil {
			return editPlan{}, err
		}
		ops = append(ops, drainOps...)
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
	for _, node := range ed.add {
		if i := pool.index(node); i >= 0 {
			msg := node.String() + " is already in the pool"
			if text := pool.nodes[i].text; text != node.String() {
				msg += ", written as " + strconv.Quote(text)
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

// editDrain updates the drain list against the pool that will remain after
// this edit. Keep each surviving entry's spelling, position and comments.
func (ed poolEdit) editDrain(src []byte, envFile string, pool poolFile, remaining []poolNode, entry *SwitchPool) ([]yamledit.Op, error) {
	for _, addr := range slices.Concat(ed.drain, ed.undrain) {
		if !containsNode(remaining, addr) {
			if err := pool.unresolved(src, envFile); err != nil {
				return nil, err
			}
			return nil, missingNode(addr, "freesbc switch list shows the pool")
		}
	}
	var drop []int
	var add []yamledit.Scalar
	var drained []poolNode
	for i, n := range pool.drain {
		if n.err != nil {
			return nil, withLines(ConfigErrors(n.err, envFile), src)
		}
		if (!containsNode(remaining, n.addr) && (ed.set != nil || slices.Contains(ed.remove, n.addr))) || slices.Contains(ed.undrain, n.addr) {
			drop = append(drop, i)
			entry.Undrained = append(entry.Undrained, n.text)
		} else {
			drained = append(drained, n)
		}
	}
	for _, addr := range ed.drain {
		if !containsNode(drained, addr) {
			i := slices.IndexFunc(remaining, func(n poolNode) bool { return n.addr == addr })
			n := remaining[i]
			add = append(add, yamledit.String(n.text))
			drained = append(drained, n)
			entry.Drained = append(entry.Drained, n.text)
		}
	}
	for _, n := range remaining {
		entry.Draining[n.text] = n.addr.IsValid() && containsNode(drained, n.addr)
	}
	if len(add) == 0 && len(drop) == 0 {
		return nil, nil
	}
	if len(drained) == 0 {
		return []yamledit.Op{yamledit.Delete(drainPath)}, nil
	}
	if !pool.drainList {
		var items []yamledit.Scalar
		for _, n := range drained {
			items = append(items, yamledit.String(n.text))
		}
		val, err := yamledit.ListValueLike(src, switchPath, items...)
		if err != nil {
			return nil, err
		}
		return []yamledit.Op{yamledit.Set(drainPath, val)}, nil
	}
	var ops []yamledit.Op
	for _, item := range add {
		ops = append(ops, yamledit.ListAppend(drainPath, item))
	}
	for _, i := range slices.Backward(drop) {
		ops = append(ops, yamledit.Delete(append(slices.Clone(drainPath), yamledit.Index(i))))
	}
	return ops, nil
}
