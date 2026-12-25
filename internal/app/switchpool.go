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
	switchDrainKey = "edge.switch_drain"
	carrierPortKey = "edge.switch_carrier_port"
)

var (
	switchPath      = yamledit.KeyPath("edge", "switch")
	switchDrainPath = yamledit.KeyPath("edge", "switch_drain")
	carrierPortPath = yamledit.KeyPath("edge", "switch_carrier_port")
)

// SwitchPool is the switch pool as the file has it, in file order. Draining is
// the nodes edge.switch_drain names, each spelled as in Nodes, then the entries
// of that list that name no node: a file that has one does not validate.
// CarrierPort is nil when the file does not set it: carrier traffic then goes
// to each node's own port.
type SwitchPool struct {
	Nodes       []string `json:"nodes"`
	Draining    []string `json:"draining"`
	CarrierPort any      `json:"carrier_port,omitempty"`
}

// SwitchEdit is the pool an edit leaves and the nodes whose drain it changed.
// A node the edit removes is in neither list.
type SwitchEdit struct {
	SwitchPool
	StartedDraining []string `json:"started_draining,omitempty"`
	StoppedDraining []string `json:"stopped_draining,omitempty"`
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

// poolNode is one entry of edge.switch or edge.switch_drain with the address
// it stands for.
type poolNode struct {
	raw      string         // as written
	text     string         // raw, to show
	addr     netip.AddrPort // zero when the entry is not a switch node
	err      error          // a ${VAR} without a value, so the address is unknown
	variable bool           // written with a ${VAR}: text is the reference, not an address
}

// same reports whether n and m are the same node. Of two entries whose address
// is unknown only the text can say it.
func (n poolNode) same(m poolNode) bool {
	return n.addr.IsValid() && n.addr == m.addr || n.err != nil && m.err != nil && n.raw == m.raw
}

type poolFile struct {
	SwitchPool
	nodes   []poolNode
	isList  bool       // false when the file has no list of nodes
	drained []poolNode // the entries of edge.switch_drain
}

func nodeKey(i int) string { return fmt.Sprintf("%s[%d]", switchKey, i) }

// readPool reads the pool from src, which need not validate.
func readPool(src []byte, lookup envLookup) (poolFile, error) {
	f := configFile{src: src}
	var pool poolFile
	var err error
	if pool.nodes, pool.isList, err = readNodes(&f, switchKey, lookup); err != nil {
		return poolFile{}, err
	}
	if pool.drained, _, err = readNodes(&f, switchDrainKey, lookup); err != nil {
		return poolFile{}, err
	}
	pool.show()
	key, _ := config.FindSchemaKey(carrierPortKey)
	port, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return poolFile{}, err
	}
	pool.CarrierPort = f.masked(key, port)
	return pool, nil
}

// readNodes reads the entries of a list of nodes. isList is false when the
// file has no list there; one value in its place is read as its only entry.
func readNodes(f *configFile, name string, lookup envLookup) (nodes []poolNode, isList bool, err error) {
	key, _ := config.FindSchemaKey(name)
	v, err := f.value(key)
	if err != nil && !errors.Is(err, yamledit.ErrNotFound) {
		return nil, false, err
	}
	items, isList := v.([]any)
	if !isList && v != nil {
		items = []any{v}
	}
	text := func(v any) string {
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	}
	for i, item := range items {
		n := poolNode{raw: text(item)}
		n.variable = strings.Contains(n.raw, "${")
		var expanded string
		if expanded, n.err = config.ExpandValue(fmt.Sprintf("%s[%d]", name, i), n.raw, lookup); n.err == nil {
			n.addr, _ = config.ParseSwitchNode(expanded)
		}
		n.text = text(f.masked(key, item))
		nodes = append(nodes, n)
	}
	return nodes, isList, nil
}

// show fills in Nodes and Draining.
func (p *poolFile) show() {
	p.Nodes, p.Draining = []string{}, []string{}
	for _, n := range p.nodes {
		p.Nodes = append(p.Nodes, n.text)
		if p.isDrained(n) {
			p.Draining = append(p.Draining, n.text)
		}
	}
	for _, d := range p.drained {
		if !slices.ContainsFunc(p.nodes, d.same) {
			p.Draining = append(p.Draining, d.text)
		}
	}
}

func (p *poolFile) isDrained(n poolNode) bool { return slices.ContainsFunc(p.drained, n.same) }

// index returns the place of node in the pool, or -1.
func (p poolFile) index(node netip.AddrPort) int {
	return slices.IndexFunc(p.nodes, func(n poolNode) bool { return n.addr == node })
}

// unresolved is why the address of an entry is unknown, or nil. While there is
// such an entry, no node can be called missing.
func (p poolFile) unresolved(src []byte, envFile string) error {
	return unresolvedIn(p.nodes, src, envFile)
}

func unresolvedIn(nodes []poolNode, src []byte, envFile string) error {
	for _, n := range nodes {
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
		return SwitchNode{}, missingNode(want[0], poolHint)
	}
	n := pool.nodes[i]
	drained := pool.isDrained(n)
	if !drained {
		// An entry whose address is unknown may be this node.
		if err := unresolvedIn(pool.drained, src, envFile); err != nil {
			return SwitchNode{}, err
		}
	}
	return SwitchNode{Node: n.text, Key: nodeKey(i), Line: labelLine(src, nodeKey(i)), Draining: drained}, nil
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

// SwitchDrain puts nodes of the pool in edge.switch_drain. One that is there
// stays as it is.
func SwitchDrain(opts EditOptions, nodes []string) (EditResult, error) {
	drain, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{drain: drain, missingHint: poolHint})
}

// SwitchUndrain takes nodes of the pool out of edge.switch_drain. One that is
// not there stays as it is.
func SwitchUndrain(opts EditOptions, nodes []string) (EditResult, error) {
	undrain, err := parseNodes(nodes)
	if err != nil {
		return EditResult{}, err
	}
	return editPool(opts, poolEdit{undrain: undrain, missingHint: poolHint})
}

// SwitchUpdate makes several changes to the pool in one edit.
func SwitchUpdate(opts EditOptions, up SwitchChanges) (EditResult, error) {
	nodes, err := parseNodes(slices.Concat(up.AddNodes, up.RemoveNodes))
	if err != nil {
		return EditResult{}, err
	}
	// A node can be added and drained in one edit, so the two pairs of lists
	// are parsed apart.
	drains, err := parseNodes(slices.Concat(up.DrainNodes, up.UndrainNodes))
	if err != nil {
		return EditResult{}, err
	}
	add, remove := nodes[:len(up.AddNodes)], nodes[len(up.AddNodes):]
	drain, undrain := drains[:len(up.DrainNodes)], drains[len(up.DrainNodes):]
	for _, node := range drain {
		if slices.Contains(remove, node) {
			return EditResult{}, usageError(switchDrainKey, fmt.Sprintf("--drain-node and --remove-node both name %s", node), "a removed node leaves edge.switch_drain too")
		}
	}
	switch p := up.CarrierPort; {
	case p != nil && up.NoCarrierPort:
		return EditResult{}, usageError(carrierPortKey, "--carrier-port and --no-carrier-port exclude each other", "")
	case p != nil && (*p < 1 || *p > 65535):
		return EditResult{}, usageError(carrierPortKey, fmt.Sprintf("%d is not a port (1-65535)", *p), "--no-carrier-port removes the key, so each node's own port is used")
	case len(nodes) == 0 && len(drains) == 0 && p == nil && !up.NoCarrierPort:
		return EditResult{}, usageError("", "names no change", "want --add-node, --remove-node, --drain-node, --undrain-node, --carrier-port or --no-carrier-port")
	}
	return editPool(opts, poolEdit{
		add: add, addArg: "--add-node", remove: remove, drain: drain, undrain: undrain, missingHint: poolHint,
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

const poolHint = "freesbc switch list shows the pool"

func missingNode(node netip.AddrPort, hint string) *Error {
	return &Error{Code: CodeNotFound, Key: switchKey, Message: fmt.Sprintf("%s is not in the pool", node), Hint: hint}
}

// poolEdit is one change of the pool: the whole of it (set) or nodes to add
// and remove, the nodes to drain and undrain, and the carrier port.
type poolEdit struct {
	set           []netip.AddrPort
	add, remove   []netip.AddrPort
	addArg        string // how a message names add[i] by its place: "argument", "--add-node"
	ifExists      bool   // a node to remove may be missing
	drain         []netip.AddrPort
	undrain       []netip.AddrPort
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

		after := poolFile{SwitchPool: SwitchPool{CarrierPort: pool.CarrierPort}}
		for i, n := range pool.nodes {
			if !slices.Contains(drop, i) {
				after.nodes = append(after.nodes, n)
			}
		}
		for _, node := range add {
			after.nodes = append(after.nodes, poolNode{raw: node.String(), text: node.String(), addr: node})
		}
		drainOps, err := ed.drainOps(pool, &after, src, opts.EnvFile)
		if err != nil {
			return editPlan{}, err
		}
		ops = append(ops, drainOps...)
		after.show()
		entry := SwitchEdit{SwitchPool: after.SwitchPool}
		for _, n := range after.nodes {
			switch was, is := pool.isDrained(n), after.isDrained(n); {
			case is && !was:
				entry.StartedDraining = append(entry.StartedDraining, n.text)
			case was && !is:
				entry.StoppedDraining = append(entry.StoppedDraining, n.text)
			}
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

// drainOps returns the changes of edge.switch_drain and leaves its new entries
// in after.drained; after.nodes is the new pool. A node that leaves the pool
// leaves the list too. An entry whose address is unknown is never removed: the
// new file does not validate then, so no node is undrained by mistake.
func (ed poolEdit) drainOps(pool poolFile, after *poolFile, src []byte, envFile string) ([]yamledit.Op, error) {
	var failed Errors
	for _, node := range slices.Concat(ed.drain, ed.undrain) {
		if after.index(node) >= 0 || slices.Contains(ed.remove, node) {
			continue
		}
		if err := pool.unresolved(src, envFile); err != nil {
			return nil, err
		}
		failed.List = append(failed.List, *missingNode(node, ed.missingHint))
	}
	if len(failed.List) > 0 {
		return nil, &failed
	}
	if len(ed.drain)+len(ed.undrain) > 0 {
		if err := unresolvedIn(pool.drained, src, envFile); err != nil {
			return nil, err
		}
	}

	var drop []int
	for i, d := range pool.drained {
		gone := slices.Contains(ed.undrain, d.addr) || slices.Contains(ed.remove, d.addr)
		if ed.set != nil && d.err == nil {
			// As in the pool, set keeps the first of two entries for one node.
			first := slices.IndexFunc(pool.drained, d.same) == i
			gone = !first || after.index(d.addr) < 0
		}
		if gone {
			drop = append(drop, i)
		} else {
			after.drained = append(after.drained, d)
		}
	}
	var ops []yamledit.Op
	for _, node := range ed.drain {
		// Spelled as edge.switch has it, so a ${VAR} node stays that node when
		// the variable changes.
		n := after.nodes[after.index(node)]
		if after.isDrained(n) {
			continue
		}
		after.drained = append(after.drained, n)
		ops = append(ops, yamledit.ListAppendLike(switchDrainPath, yamledit.String(n.raw), switchPath))
	}
	if len(after.drained) == 0 && len(drop) > 0 {
		return []yamledit.Op{yamledit.Delete(switchDrainPath)}, nil
	}
	for _, i := range slices.Backward(drop) {
		ops = append(ops, yamledit.Delete(append(slices.Clone(switchDrainPath), yamledit.Index(i))))
	}
	return ops, nil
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
