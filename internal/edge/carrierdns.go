package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// This file is the carrier directory: what edge.carriers resolves to, and
// with it the set of public source addresses an out-of-dialog INVITE is
// admitted from as a carrier's.
//
// A DNS-name entry resolves on the PUBLIC side only (the switch is never
// asked): without a port through SRV ordered by priority and weight (RFC
// 2782) and then A/AAAA per target; with an explicit port through A/AAAA only
// (RFC 3263 §4.2). With no SRV record the port is the transport's default.
// There is no NAPTR and no failover across SRV targets. Go exposes no record
// TTL, so the cache times are constants. A failed refresh keeps the last good
// set: a resolver outage must never turn a carrier's source address into
// "unknown". A DNS failure at startup is not fatal either; the carrier is
// simply unresolved (and its calls dropped by admission) until a lookup
// succeeds.
//
// Run publishes an immutable snapshot through an atomic pointer, so the
// shield and the admission check read it without locking. Each snapshot
// carries the carrierView it was built from, so one atomic load gives a
// request what the config says and what it resolved to, always in step.

const (
	// carrierDNSTTL is how long a resolved carrier is cached.
	carrierDNSTTL = 300 * time.Second
	// carrierDNSNegTTL is how long a FAILED or EMPTY lookup is cached before
	// it is retried, so a transient fault is not pinned for the whole TTL.
	carrierDNSNegTTL     = 10 * time.Second
	carrierLookupTimeout = 3 * time.Second
)

// carrierView is the edge's compiled reading of edge.carriers and
// edge.carrier_sources, built in New and again by every reload that changes
// them or has to reread the files (Server.PrepareReload), and never written after.
type carrierView struct {
	// carriers are the edge.carriers entries sorted by name, each with its
	// transport filled in; byName holds the same entries by name.
	carriers []config.Carrier
	byName   map[string]config.Carrier
	// uris maps the carrierKey of each entry to its name
	// (classifySwitchRequest).
	uris map[string]string
	// extra is edge.carrier_sources alone: prefixes that match on any
	// public transport. A carrier's own addresses match by IP for the shield
	// but are admitted only on its transport (carrierFor).
	extra []netip.Prefix
	tls   map[string]*tls.Config
}

// newCarrierView loads every tls carrier's ca_file, client_cert and
// client_key, so a missing or malformed file is an error naming the carrier:
// a failed start in New, a failed reload in PrepareReload.
func newCarrierView(carriers []config.Carrier, sources []netip.Prefix) (*carrierView, error) {
	v := &carrierView{byName: map[string]config.Carrier{}, uris: map[string]string{},
		extra: sources, tls: map[string]*tls.Config{}}
	for _, c := range carriers {
		if c.Transport == "" {
			c.Transport = config.CarrierUDP
		}
		if c.Transport == config.CarrierTLS {
			conf, err := carrierTLSConfig(c)
			if err != nil {
				return nil, fmt.Errorf("edge.carriers.%s: %w", c.Name, err)
			}
			v.tls[c.Name] = conf
		}
		v.carriers = append(v.carriers, c)
		v.byName[c.Name] = c
		v.uris[carrierKey(c.Host, c.Port)] = c.Name
	}
	sort.Slice(v.carriers, func(i, j int) bool { return v.carriers[i].Name < v.carriers[j].Name })
	return v, nil
}

// carrierSnapshot is one immutable published view of the directory.
type carrierSnapshot struct {
	*carrierView
	addrs map[string][]netip.AddrPort // name → resolved destinations, in preference order
	nets  []netip.Prefix              // carrier source prefixes, sorted and deduplicated
}

func (c *carrierSnapshot) isSource(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range c.nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// isAddress reports whether src is exactly a resolved address (IP and port)
// of an edge.carriers entry whose transport is network (udp, tcp, tls). It
// is the shield's proof of a carrier socket: edge.carrier_sources match by
// IP alone, so they never qualify.
func (c *carrierSnapshot) isAddress(src netip.AddrPort, network string) bool {
	src = netip.AddrPortFrom(src.Addr().Unmap().WithZone(""), src.Port())
	network = strings.ToLower(network)
	for _, k := range c.carriers {
		if k.Transport != network {
			continue
		}
		for _, a := range c.addrs[k.Name] {
			if a == src {
				return true
			}
		}
	}
	return false
}

// carrierFor names the carrier a public source belongs to, for a request
// that arrived over network (udp, tcp, tls...). A carrier's resolved
// address counts only on that carrier's own transport: a tls carrier's IP
// over UDP is no carrier. An exact IP:port match wins; failing that the
// first entry (by sorted name) with that IP; then edge.carrier_sources, on
// any transport, as config.CarrierUnknown.
func (c *carrierSnapshot) carrierFor(src netip.AddrPort, network string) (name string, ok bool) {
	ip := src.Addr().Unmap().WithZone("")
	src = netip.AddrPortFrom(ip, src.Port())
	byIP := ""
	for _, k := range c.carriers {
		if k.Transport != network {
			continue
		}
		for _, a := range c.addrs[k.Name] {
			if a == src {
				return k.Name, true
			}
			if byIP == "" && a.Addr() == ip {
				byIP = k.Name
			}
		}
	}
	if byIP != "" {
		return byIP, true
	}
	for _, p := range c.extra {
		if p.Contains(ip) {
			return config.CarrierUnknown, true
		}
	}
	return "", false
}

func (c *carrierSnapshot) sourcesString() string {
	parts := make([]string, len(c.nets))
	for i, p := range c.nets {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// carrierEntry is the cached resolution of one DNS-name carrier.
type carrierEntry struct {
	addrs      []netip.AddrPort // last good set (empty until a lookup succeeded)
	expiry     time.Time
	failing    bool
	resolvedAt time.Time
	mode       string
	lastErr    string
	// refused is what the clamp refused in the latest answer, kept so that an
	// address refused again is logged at Debug rather than warned about every
	// time.
	refused map[netip.Addr]bool
}

const (
	carrierModeLiteral = "literal"
	carrierModeSRV     = "srv"
	carrierModeA       = "a"
)

type carrierDirectory struct {
	log    *slog.Logger
	policy carrierAddrPolicy

	// lookupSRV and lookupIP are the DNS seams; tests replace them.
	lookupSRV func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	lookupIP  func(ctx context.Context, host string) ([]netip.Addr, error)
	now       func() time.Time

	// mu serialises a refresh's outcomes with swap; it guards entries and
	// rnd, and every store to snap is made under it.
	mu      sync.Mutex
	entries map[string]*carrierEntry
	rnd     *rand.Rand

	snap atomic.Pointer[carrierSnapshot]
	// kick asks Run to refresh now: a swap brought DNS-name carriers that
	// have no cache entry.
	kick chan struct{}
}

// newCarrierDirectory builds the directory over view. cfg is the startup
// snapshot and priv the effective private SIP socket's address; isSwitch is
// the clamp's switch test (Server.isSwitchIP).
func newCarrierDirectory(cfg *config.Config, view *carrierView, priv netip.Addr, isSwitch func(netip.Addr) bool, log *slog.Logger) *carrierDirectory {
	d := &carrierDirectory{
		log:    log,
		policy: newCarrierAddrPolicy(cfg, priv, isSwitch),
		lookupSRV: func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
			return net.DefaultResolver.LookupSRV(ctx, service, proto, name)
		},
		lookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		now:     time.Now,
		entries: map[string]*carrierEntry{},
		rnd:     rand.New(rand.NewSource(time.Now().UnixNano())),
		kick:    make(chan struct{}, 1),
	}
	d.publish(view)
	return d
}

func (d *carrierDirectory) snapshot() *carrierSnapshot { return d.snap.Load() }

// swap makes view the directory's input: a published reload of
// edge.carriers or edge.carrier_sources. The cache of a DNS-name carrier
// whose whole entry is unchanged is kept; that of one that changed or left
// is dropped, so its old addresses stop being a destination and a carrier
// source at once, and a lookup for it still in flight is discarded when it
// returns (apply). Run then resolves the carriers left without an entry at
// once, not at its next tick.
func (d *carrierDirectory) swap(view *carrierView) {
	d.mu.Lock()
	old := d.snapshot()
	for name := range d.entries {
		if c, ok := view.byName[name]; !ok || c != old.byName[name] {
			delete(d.entries, name)
		}
	}
	d.publish(view)
	d.mu.Unlock()
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// reclamp passes every cached DNS answer through the clamp again: a reload
// changed the switch nodes (Server.swapSwitches), and an address that is now
// a node's must stop being a carrier destination and source at once, not at
// the entry's next lookup. An entry left with no address is failing, as a
// lookup the clamp empties is.
func (d *carrierDirectory) reclamp() {
	d.mu.Lock()
	defer d.mu.Unlock()
	view := d.snapshot().carrierView
	now, changed := d.now(), false
	for name, e := range d.entries {
		c := view.byName[name]
		keep, refused := d.clampAgain(c.Host, e.addrs)
		if len(refused) == 0 {
			continue
		}
		changed = true
		if e.refused == nil {
			e.refused = map[netip.Addr]bool{}
		}
		for _, r := range refused {
			if !e.refused[r.addr] {
				e.refused[r.addr] = true
				d.log.Warn("carrier address refused after a reload: address not allowed for a DNS-name carrier",
					"carrier", name, "host", r.host, "addr", r.addr.String(), "reason", r.reason)
			}
		}
		e.addrs = keep
		if len(keep) == 0 {
			e.failing, e.lastErr = true, refusedError(c.Host, refused).Error()
			e.expiry = now.Add(carrierDNSNegTTL)
		}
	}
	if changed {
		d.publish(view)
	}
}

// clampAgain passes addresses that already passed the clamp through it
// again, with the switch nodes current now. The caller holds mu, which
// serialises it with reclamp.
func (d *carrierDirectory) clampAgain(host string, addrs []netip.AddrPort) (keep []netip.AddrPort, refused []refusedAddr) {
	for _, a := range addrs {
		if reason := d.policy.refuses(a.Addr()); reason != "" {
			refused = append(refused, refusedAddr{host: host, addr: a.Addr(), reason: reason})
			continue
		}
		keep = append(keep, a)
	}
	return keep, refused
}

// publish builds and stores a snapshot of view. The caller holds mu, or is
// the constructor.
func (d *carrierDirectory) publish(view *carrierView) {
	snap := &carrierSnapshot{carrierView: view, addrs: map[string][]netip.AddrPort{}}
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			snap.nets = append(snap.nets, p)
		}
	}
	for _, p := range view.extra {
		add(p)
	}
	for _, c := range view.carriers {
		if c.Literal() {
			add(netip.PrefixFrom(c.Addr, c.Addr.BitLen()))
			snap.addrs[c.Name] = []netip.AddrPort{netip.AddrPortFrom(c.Addr, uint16(c.DialPort()))}
			continue
		}
		if e := d.entries[c.Name]; e != nil {
			snap.addrs[c.Name] = e.addrs
			for _, a := range e.addrs {
				add(netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
			}
		}
	}
	sort.Slice(snap.nets, func(i, j int) bool {
		if c := snap.nets[i].Addr().Compare(snap.nets[j].Addr()); c != 0 {
			return c < 0
		}
		return snap.nets[i].Bits() < snap.nets[j].Bits()
	})
	d.snap.Store(snap)
}

// refresh resolves every DNS-name carrier whose cache entry is missing or
// expired, then publishes a new snapshot.
//
// mu is held only to read and to apply an outcome, never across a lookup, so
// the operator views (snapshotInfo, and the health conditions built on it)
// never wait on a slow resolver. refresh itself is called from one goroutine.
// It resolves the carriers of the view current when it starts; a swap while
// it runs is honoured by apply and by publishing the view current then.
func (d *carrierDirectory) refresh(ctx context.Context) {
	changed := false
	for _, c := range d.snapshot().carriers {
		if c.Literal() {
			continue
		}
		d.mu.Lock()
		now := d.now()
		e := d.entries[c.Name]
		fresh := e != nil && now.Before(e.expiry)
		d.mu.Unlock()
		if fresh {
			continue
		}
		addrs, refused, mode, err := d.resolve(ctx, c)
		if d.apply(c, now, addrs, refused, mode, err) {
			changed = true
		}
	}
	if changed {
		d.mu.Lock()
		d.publish(d.snapshot().carrierView)
		d.mu.Unlock()
	}
}

// apply records one lookup outcome and reports whether it was a success.
// refused is what the clamp took out of the answer, addrs what is left. An
// outcome for a carrier that a swap removed or changed while the lookup ran
// is dropped: it answers for an entry the config no longer has. It takes mu.
func (d *carrierDirectory) apply(c config.Carrier, now time.Time, addrs []netip.AddrPort, refused []refusedAddr, mode string, err error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cur, ok := d.snapshot().byName[c.Name]; !ok || cur != c {
		return false
	}
	if err == nil {
		// hostAddrs clamped the answer outside mu. A reload that made one of
		// its addresses a switch node's meanwhile has run reclamp already,
		// or runs it after this, so the address is refused either way.
		var late []refusedAddr
		addrs, late = d.clampAgain(c.Host, addrs)
		if refused = append(refused, late...); len(addrs) == 0 {
			err = refusedError(c.Host, refused)
		}
	}
	e := d.entries[c.Name]
	if e == nil {
		e = &carrierEntry{}
		d.entries[c.Name] = e
	}
	d.logRefused(c, e, addrs, refused)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		// Keep the last good set; retry soon.
		e.expiry = now.Add(carrierDNSNegTTL)
		if !e.failing {
			d.log.Warn("carrier DNS lookup failed; keeping the last good addresses",
				"carrier", c.Name, "host", c.Host, "err", err, "have", len(e.addrs))
		} else {
			d.log.Debug("carrier DNS lookup still failing", "carrier", c.Name, "err", err)
		}
		e.failing = true
		e.lastErr = err.Error()
		return false
	}
	if e.failing || fmt.Sprint(e.addrs) != fmt.Sprint(addrs) {
		d.log.Info("carrier resolved", "carrier", c.Name, "host", c.Host, "addrs", fmt.Sprint(addrs))
	}
	e.addrs, e.expiry, e.failing = addrs, now.Add(carrierDNSTTL), false
	e.resolvedAt, e.mode, e.lastErr = now, mode, ""
	return true
}

// logRefused reports the addresses the clamp took out of one answer: a Warn
// for an address not refused in the previous answer, Debug for one that was.
// Each address is reported once per refresh however many SRV targets or ports
// carried it. A lookup that produced no answer at all (a resolver error)
// keeps the previous set, so an outage does not re-arm the Warn. The caller
// holds mu.
func (d *carrierDirectory) logRefused(c config.Carrier, e *carrierEntry, addrs []netip.AddrPort, refused []refusedAddr) {
	if len(addrs) == 0 && len(refused) == 0 {
		return
	}
	now := make(map[netip.Addr]bool, len(refused))
	for _, r := range refused {
		if now[r.addr] {
			continue
		}
		now[r.addr] = true
		if e.refused[r.addr] {
			d.log.Debug("carrier DNS answer still holds a refused address",
				"carrier", c.Name, "host", r.host, "addr", r.addr.String(), "reason", r.reason)
			continue
		}
		d.log.Warn("carrier DNS answer refused: address not allowed for a DNS-name carrier",
			"carrier", c.Name, "host", r.host, "addr", r.addr.String(), "reason", r.reason)
	}
	e.refused = now
}

// Run refreshes the directory until ctx ends: at once, then at half the
// negative TTL and whenever a swap asks (kick).
func (d *carrierDirectory) Run(ctx context.Context) {
	d.refresh(ctx)
	t := time.NewTicker(carrierDNSNegTTL / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.refresh(ctx)
		case <-d.kick:
			d.refresh(ctx)
		}
	}
}

// resolve returns the destinations of one DNS-name carrier in preference
// order, the addresses the clamp refused, and the resolution mode. The clamp
// runs per target before the targets are joined, so a refused address never
// takes the first place (carrierDest) whatever its position in the answer.
func (d *carrierDirectory) resolve(ctx context.Context, c config.Carrier) ([]netip.AddrPort, []refusedAddr, string, error) {
	if c.ExplicitPort {
		addrs, refused, err := d.hostAddrs(ctx, c.Host, uint16(c.Port))
		return addrs, refused, carrierModeA, err
	}
	service, proto := srvName(c.Transport)
	sctx, cancel := context.WithTimeout(ctx, carrierLookupTimeout)
	_, recs, err := d.lookupSRV(sctx, service, proto, c.Host)
	cancel()
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			return nil, nil, "", fmt.Errorf("srv lookup: %w", err)
		}
		recs = nil // no SRV record: fall back to the host itself
	}
	var out []netip.AddrPort
	var refused []refusedAddr
	var lastErr error
	for _, t := range orderSRV(recs, d.rnd) {
		addrs, ref, err := d.hostAddrs(ctx, t.host, t.port)
		refused = append(refused, ref...)
		if err != nil {
			lastErr = err
			continue
		}
		out = append(out, addrs...)
	}
	if len(out) > 0 {
		return dedupeAddrPorts(out), refused, carrierModeSRV, nil
	}
	if len(recs) > 0 && len(refused) > 0 {
		return nil, refused, "", refusedError(c.Host, refused)
	}
	if len(recs) > 0 && lastErr != nil {
		return nil, nil, "", lastErr // SRV exists but none of its targets resolved
	}
	addrs, refused, err := d.hostAddrs(ctx, c.Host, uint16(c.DialPort()))
	return addrs, refused, carrierModeA, err
}

// srvName is the SRV service and protocol of a carrier transport (RFC 3263
// §4.2).
func srvName(transport string) (service, proto string) {
	switch transport {
	case config.CarrierTLS:
		return "sips", "tcp"
	case config.CarrierTCP:
		return "sip", "tcp"
	}
	return "sip", "udp"
}

// hostAddrs resolves host to A/AAAA addresses on port, in the answer's order.
// What the clamp refuses is returned apart, and an answer it leaves empty is
// an error that says so.
func (d *carrierDirectory) hostAddrs(ctx context.Context, host string, port uint16) ([]netip.AddrPort, []refusedAddr, error) {
	lctx, cancel := context.WithTimeout(ctx, carrierLookupTimeout)
	defer cancel()
	ips, err := d.lookupIP(lctx, host)
	if err != nil {
		return nil, nil, fmt.Errorf("lookup %s: %w", host, err)
	}
	out := make([]netip.AddrPort, 0, len(ips))
	var refused []refusedAddr
	for _, ip := range ips {
		ip = ip.Unmap().WithZone("")
		if reason := d.policy.refuses(ip); reason != "" {
			refused = append(refused, refusedAddr{host: host, addr: ip, reason: reason})
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	if len(out) == 0 {
		if len(refused) > 0 {
			return nil, refused, refusedError(host, refused)
		}
		return nil, nil, fmt.Errorf("lookup %s: no addresses", host)
	}
	return out, refused, nil
}

func dedupeAddrPorts(in []netip.AddrPort) []netip.AddrPort {
	seen := map[netip.AddrPort]bool{}
	out := in[:0]
	for _, a := range in {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

type srvTarget struct {
	host string
	port uint16
}

// orderSRV orders SRV records by priority ascending, then by RFC 2782
// weighted-random selection within each priority. Records whose target is
// "." (service unavailable) or whose port is 0 are skipped.
func orderSRV(recs []*net.SRV, rnd *rand.Rand) []srvTarget {
	byPrio := map[uint16][]*net.SRV{}
	var prios []uint16
	for _, rec := range recs {
		if rec.Target == "." || rec.Port == 0 {
			continue
		}
		if _, seen := byPrio[rec.Priority]; !seen {
			prios = append(prios, rec.Priority)
		}
		byPrio[rec.Priority] = append(byPrio[rec.Priority], rec)
	}
	sort.Slice(prios, func(i, j int) bool { return prios[i] < prios[j] })

	var out []srvTarget
	for _, p := range prios {
		// RFC 2782: weight-0 records go first, so they keep a small chance
		// of being picked.
		var zeros, nonzeros []*net.SRV
		for _, rec := range byPrio[p] {
			if rec.Weight == 0 {
				zeros = append(zeros, rec)
			} else {
				nonzeros = append(nonzeros, rec)
			}
		}
		group := append(zeros, nonzeros...)
		for len(group) > 0 {
			total := 0
			for _, rec := range group {
				total += int(rec.Weight)
			}
			pick := 0
			if total == 0 {
				pick = rnd.Intn(len(group))
			} else {
				target := rnd.Intn(total + 1) // 0..total inclusive
				acc := 0
				for i, rec := range group {
					acc += int(rec.Weight)
					if acc >= target {
						pick = i
						break
					}
				}
			}
			rec := group[pick]
			out = append(out, srvTarget{host: strings.TrimSuffix(rec.Target, "."), port: rec.Port})
			group = append(group[:pick], group[pick+1:]...)
		}
	}
	return out
}

// CarrierInfo is the operator view of one configured carrier.
type CarrierInfo struct {
	Name string
	// Host is the configured host[:port] as written.
	Host      string
	Transport string
	// Mode is "literal", "srv" or "a" (A/AAAA). Empty until a lookup has
	// succeeded.
	Mode string
	// Addresses are the resolved destinations in preference order; the
	// first is the one in use.
	Addresses []CarrierAddress
	// ResolvedAt and ExpiresAt bound the cache window; both are zero for a
	// literal or an unresolved carrier. A failing carrier's ExpiresAt is
	// its next retry.
	ResolvedAt time.Time
	ExpiresAt  time.Time
	// Failing is true while the latest lookup failed (the addresses, if
	// any, are the last good set). LastError is its text.
	Failing   bool
	LastError string
}

// CarrierAddress is one resolved carrier destination.
type CarrierAddress struct {
	Address string // "IP:port"
	InUse   bool
}

// snapshotInfo copies the state of every configured carrier, sorted by name.
// The result is never nil.
func (d *carrierDirectory) snapshotInfo() []CarrierInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	carriers := d.snapshot().carriers
	out := make([]CarrierInfo, 0, len(carriers))
	for _, c := range carriers {
		host := c.Host
		if c.ExplicitPort {
			host = net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
		}
		info := CarrierInfo{Name: c.Name, Host: host, Transport: c.Transport, Addresses: []CarrierAddress{}}
		var addrs []netip.AddrPort
		if c.Literal() {
			info.Mode = carrierModeLiteral
			addrs = []netip.AddrPort{netip.AddrPortFrom(c.Addr, uint16(c.DialPort()))}
		} else if e := d.entries[c.Name]; e != nil {
			addrs = e.addrs
			info.Mode, info.ResolvedAt, info.ExpiresAt = e.mode, e.resolvedAt, e.expiry
			info.Failing, info.LastError = e.failing, e.lastErr
		}
		for i, a := range addrs {
			info.Addresses = append(info.Addresses, CarrierAddress{Address: a.String(), InUse: i == 0})
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
