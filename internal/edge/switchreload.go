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

// This file applies a reload of edge.switch and edge.switch_carrier_port
// (issue #425) and retires the nodes it removes.
//
// A removed node leaves the hash pool at once, so it is no longer hashed to
// (only the calls of a carrier registration it holds still reach it), but
// it stays in the pool as retiring: its IP is still trusted by the read
// filter, masked by topology hiding and refused by the carrier clamp, so the
// calls it carries keep their in-dialog requests, responses and BYEs in both
// directions, and in the single-IP layout its datagrams take no public path
// (no admission strike, no ban). It starts nothing new: an out-of-dialog
// request from it other than an OPTIONS or a NOTIFY is answered 503
// (fromRetiringNode; a carrier REGISTER by switchNodeFor), or every call it
// placed would keep it in use, and a subscription on it is never extended
// (forwardInSubscription), so what holds it ends. In the single-IP layout no
// reload may put a carrier on its IP (checkRetiringCarriers). It is dropped
// once nothing has referred to it for cancelLinger: no dialog (confirmed or
// early) or subscription whose private end has its IP, unless that IP is a
// live node's too, and no live carrier registration that names it. The
// disuse is that long because a call's transactions can outlast its dialog:
// a cancelled INVITE held for its final (lingerForFinal), a BYE
// retransmitted after a lost 200, the ACK of a 487. The tables are not
// refcounted: sweepRetiring reads them on the prune tick, and only while a
// node is retiring.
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
func (s *Server) checkRetiringCarriers(nodes map[string]endpoint, next *config.Config) error {
	if !s.shared {
		return nil
	}
	after := s.switches().replace(nodes, time.Now())
	var errs []error
	for _, name := range after.retiringNames() {
		ip := after.retiring[name].addr.Addr().Unmap()
		if after.liveIP(ip) {
			continue // a live node's IP: config validation checks it
		}
		for _, pfx := range next.CarrierSourceNets() {
			if pfx.Contains(ip) {
				errs = append(errs, fmt.Errorf("edge.carrier_sources: %s covers %s, the switch node %s a reload removed, which is still trusted by its source IP while it retires; the reload passes once /api/switch-nodes no longer lists it", pfx, ip, name))
			}
		}
		for _, k := range next.CarrierList() {
			if k.Literal() && k.Addr.Unmap() == ip {
				errs = append(errs, fmt.Errorf("edge.carriers.%s: %s is the address of the switch node %s a reload removed, which is still trusted by its source IP while it retires; the reload passes once /api/switch-nodes no longer lists it", k.Name, k.Addr, name))
			}
		}
	}
	return errors.Join(errs...)
}

// swapSwitches makes nodes the hash pool, on a published reload that changed
// edge.switch or edge.switch_carrier_port (PrepareReload's apply). A removed
// node retires; a node that stays keeps its cooldown and REGISTER breaker
// state, which are keyed by name, and takes its new carrier port for new
// calls (a live call keeps the address it has). Every cached DNS answer of a
// carrier is clamped again, so an address that is now a node's stops being a
// carrier destination and source at once.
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
		"retiring", strings.Join(next.retiringNames(), ","))
}

// sweepRetiring drops every retiring node that left at least
// switchRetireGrace before now and that nothing has referred to since a sweep
// at least cancelLinger before now (retireIdle), and forgets its cooldown and
// REGISTER breaker state. Run calls it on its prune tick; it does nothing
// while no node is retiring.
func (s *Server) sweepRetiring(now time.Time) {
	if len(s.switches().retiring) == 0 {
		return
	}
	// What refers to a node, read before the pool: a dialog or a
	// subscription by the IP of its private end, a carrier registration by
	// the node's name.
	ips := map[netip.Addr]struct{}{}
	s.dialogs.privateIPs(ips)
	s.subs.privateIPs(ips)
	regs := s.carrierRegs.nodes(now)

	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	cur := s.switches()
	var drop []string
	for name, r := range cur.retiring {
		if now.Sub(r.since) < switchRetireGrace {
			continue
		}
		_, used := regs[name]
		// A live node at the same IP keeps that IP trusted and masked by
		// itself, and a dialog is routed by its own address, not the pool.
		if ip := r.addr.Addr().Unmap(); !used && !cur.liveIP(ip) {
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
