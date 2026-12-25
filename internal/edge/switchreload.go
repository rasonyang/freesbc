package edge

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// This file applies a reload of edge.switch, edge.switch_drain and
// edge.switch_carrier_port and retires the nodes it removes.
//
// A drained node (edge.switch_drain) is not one of those: it stays a live node
// of the pool and only comes after every undrained node in the dial order
// (upstreamDialOrder), so nothing below applies to it.
//
// A removed node leaves the hash pool at once, but stays in the pool as
// retiring: its IP is still trusted by the read filter, masked by topology
// hiding and refused by the carrier clamp, so the calls it carries keep their
// in-dialog requests, responses and BYEs in both directions, and in the
// single-IP layout its datagrams take no public path (no admission strike, no
// ban). It starts nothing new, or every call it placed would keep it in use:
// an out-of-dialog request from it other than an OPTIONS, a NOTIFY or a
// carrier un-REGISTER is answered 503 (fromRetiringNode; a carrier REGISTER by
// switchNodeFor), and a subscription on it is never extended
// (forwardInSubscription). It is dropped once nothing has referred to it for
// cancelLinger: no dialog (confirmed or early) or subscription whose private
// end has its IP, unless that IP is a live node's too. The disuse is that
// long because a call's transactions can outlast its dialog: a cancelled
// INVITE held for its final (lingerForFinal), a BYE retransmitted after a
// lost 200, the ACK of a 487. The tables are not refcounted: sweepRetiring
// reads them on the prune tick, and only while a node is retiring.
//
// A request that took the pool just before the swap may still dial a removed
// node, or wait for its answer, before the dialog that would refer to it
// exists. switchRetireGrace covers that: no node is dropped sooner after it
// left.

// switchRetireGrace is the least time a removed node stays retiring. It is
// the INVITE backstop, the longest an out-of-dialog request that took the
// pool before the reload can go on dialing nodes from it (an INVITE series
// failing over); every other transaction is shorter (Timer F,
// registerTimeout: 32 s). An INVITE leg refers to its node from the moment it
// is sent (dialog.earlyPrivate), so a call that rings longer is held by its
// dialog, not by the grace.
const switchRetireGrace = inviteTimeout

// fromRetiringNode reports whether a request that arrived on the private
// path comes from a retiring node, not a live one: a new out-of-dialog
// request from it is refused 503.
func (s *Server) fromRetiringNode(src netip.AddrPort) bool {
	return !s.switches().liveIP(src.Addr().Unmap())
}

// checkRetiringCarriers fails a reload, in the single-IP layout, whose
// literal edge.carriers address or edge.carrier_sources entry covers the IP
// of a switch node that is retiring once nodes apply (one already retiring
// and not re-added, or one nodes removes). Config validation refuses the
// same for a live node (validateSharedSocket), and a retiring node's IP is
// still trusted as the switch's (readFilter), so such a carrier's requests
// would take the private path and skip the shield. A DNS-named carrier is
// left to the clamp, which refuses a retiring node's IP too. The reload
// passes once the node is dropped.
//
// The error has one line for each entry at fault and names it by its place in
// the file, never by an address: one may come from a ${VAR}, and a node may be
// in no config any more that could redact it.
func (s *Server) checkRetiringCarriers(nodes map[string]endpoint, next *config.Config) error {
	if !s.shared {
		return nil
	}
	before := s.switches()
	after := before.replace(nodes, time.Now())
	var ips []netip.Addr
	for _, n := range after.retiring {
		// A live node's IP is left out: config validation checks it.
		if ip := n.addr.Addr().Unmap(); !after.liveIP(ip) {
			ips = append(ips, ip)
		}
	}
	const retiring = " a switch node that a reload removed and that is still trusted by its source IP while it retires; the reload passes once /api/switch-nodes no longer lists any such node"
	// A refused reload removes nothing, so waiting does not help here.
	const removedNow = " a switch node that this same reload removes; save the removal without this entry first, then add it once /api/switch-nodes no longer lists the node"
	why := func(at func(netip.Addr) bool) string {
		if slices.ContainsFunc(ips, func(ip netip.Addr) bool { return at(ip) && before.liveIP(ip) }) {
			return removedNow
		}
		return retiring
	}
	var errs []error
	for i, pfx := range next.CarrierSourceNets() {
		if slices.ContainsFunc(ips, pfx.Contains) {
			errs = append(errs, fmt.Errorf("edge.carrier_sources[%d]: covers%s", i, why(pfx.Contains)))
		}
	}
	for _, k := range next.CarrierList() {
		at := func(ip netip.Addr) bool { return ip == k.Addr.Unmap() }
		if k.Literal() && slices.ContainsFunc(ips, at) {
			errs = append(errs, fmt.Errorf("edge.carriers.%s: is at the address of%s", k.Name, why(at)))
		}
	}
	return errors.Join(errs...)
}

// swapSwitches makes nodes the live nodes, on a published reload that changed
// edge.switch, edge.switch_drain or edge.switch_carrier_port (PrepareReload's
// apply). A removed node retires; a node that stays, drained or not, keeps its
// cooldown and REGISTER breaker state, which are keyed by name, and takes its
// new carrier port for new calls only. Every cached DNS answer of a carrier is
// clamped again, so an address that is now a node's stops being a carrier
// destination and source at once.
func (s *Server) swapSwitches(nodes map[string]endpoint) {
	s.poolMu.Lock()
	next := s.switches().replace(nodes, time.Now())
	s.pool.Store(next)
	// Disuse is counted again from the next sweep, so a node this reload
	// re-adds and a later one removes again does not inherit it.
	clear(s.retireIdle)
	s.poolMu.Unlock()
	s.carriers.reclamp()
	s.log.Info("switch nodes reloaded", "switch_nodes", strings.Join(next.names, ","),
		"draining", strings.Join(next.drainedNames(), ","), "retiring", strings.Join(next.retiringNames(), ","))
}

// sweepRetiring drops every retiring node that left at least
// switchRetireGrace before now and that nothing has referred to since a sweep
// at least cancelLinger before now (retireIdle), and forgets its cooldown and
// REGISTER breaker state. Run calls it on its prune tick.
func (s *Server) sweepRetiring(now time.Time) {
	if len(s.switches().retiring) == 0 {
		return
	}
	ips := map[netip.Addr]struct{}{}
	s.dialogs.privateIPs(ips)
	s.subs.privateIPs(ips)

	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	cur := s.switches()
	var drop []string
	for name, r := range cur.retiring {
		if now.Sub(r.since) < switchRetireGrace {
			continue
		}
		// A live node at the same IP keeps that IP trusted and masked by
		// itself, and a dialog is routed by its own address, not the pool.
		used := false
		if ip := r.addr.Addr().Unmap(); !cur.liveIP(ip) {
			_, used = ips[ip]
		}
		idle, seen := s.retireIdle[name]
		switch {
		case used:
			delete(s.retireIdle, name)
		case !seen:
			if s.retireIdle == nil {
				s.retireIdle = map[string]time.Time{}
			}
			s.retireIdle[name] = now
		case now.Sub(idle) >= cancelLinger:
			drop = append(drop, name)
		}
	}
	if len(drop) == 0 {
		return
	}
	slices.Sort(drop)
	next := cur.without(drop)
	s.pool.Store(next)
	for _, name := range drop {
		delete(s.retireIdle, name)
		s.upstreamCooldown.forget(name)
	}
	s.log.Info("retired switch nodes dropped: nothing uses them any more", "nodes", strings.Join(drop, ","),
		"retiring", strings.Join(next.retiringNames(), ","))
}
