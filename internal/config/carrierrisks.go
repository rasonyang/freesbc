package config

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The guardrails on edge.carriers and edge.carrier_sources. The two carrier
// address rules are the literal-IP counterpart of the edge's carrierAddrPolicy
// (internal/edge/carrierclamp.go), which clamps only DNS answers; a test in
// internal/edge holds the two together.
//
// Redaction recognises a ${VAR} value only as expanded, so a message prints an
// address only as the config holds it, never cut down or masked, and never
// names the other value of a comparison: it names its key.

// Why a literal carrier address is refused.
const (
	addrThisNetwork = "a this-network"
	addrMulticast   = "a multicast or broadcast"
	addrLoopback    = "a loopback"
	addrLinkLocal   = "a link-local"
	addrOwn         = "own"
	addrPrivate     = "a private"
)

var (
	thisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
	loopbackPrefix    = netip.MustParsePrefix("127.0.0.0/8")
)

// The widest edge.carrier_sources entry that is no risk.
const (
	wideSourceBits4 = 24
	wideSourceBits6 = 48
)

// keyedAddr is an address FreeSBC or a switch has, and where the config has it.
type keyedAddr struct {
	key   string
	value string // as the config holds it
	addr  netip.Addr
}

// ownAddresses are public.ip, public.bind, private.ip and the switch nodes.
func (c *Config) ownAddresses() []keyedAddr {
	out := []keyedAddr{{"public.ip", c.Public.IP, c.PublicIP()}}
	if c.Public.Bind != c.Public.IP {
		out = append(out, keyedAddr{"public.bind", c.Public.Bind, c.PublicBind()})
	}
	out = append(out, keyedAddr{"private.ip", c.Private.IP, c.PrivateIP()})
	for i, node := range c.Switches() {
		out = append(out, keyedAddr{fmt.Sprintf("edge.switch[%d]", i), c.Edge.Switch[i], node.Addr()})
	}
	for i := range out {
		out[i].addr = out[i].addr.WithZone("")
	}
	return out
}

// loopbackPlane is whether the public plane is itself on loopback.
func (c *Config) loopbackPlane() bool {
	return c.PublicIP().IsLoopback() || c.PublicBind().IsLoopback()
}

// carrierAddrRefusal is why the literal carrier address ip is refused, or "",
// with the entries of ownAddresses it equals. The order of the checks is that
// of carrierAddrPolicy.refuses.
func (c *Config) carrierAddrRefusal(ip netip.Addr) (string, []keyedAddr) {
	switch {
	case ip.IsUnspecified(), thisNetworkPrefix.Contains(ip):
		return addrThisNetwork, nil
	case ip.IsMulticast(), ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return addrMulticast, nil
	case ip.IsLoopback():
		if c.loopbackPlane() {
			return "", nil
		}
		return addrLoopback, nil
	case ip.IsLinkLocalUnicast():
		return addrLinkLocal, nil
	}
	var own []keyedAddr
	for _, a := range c.ownAddresses() {
		if a.addr == ip {
			own = append(own, a)
		}
	}
	if own != nil {
		return addrOwn, own
	}
	if PrivateOrCGNAT(ip) && !PrivateOrCGNAT(c.PublicIP()) {
		return addrPrivate, nil
	}
	return "", nil
}

// carrierAddrRisks finds the literal carriers whose address is refused: those
// at an own or switch address when own is true, else the others. A carrier and
// its address are one instance, so a new address is a new one.
func carrierAddrRisks(c *Config, own bool) []Risk {
	var out []Risk
	for _, k := range c.CarrierList() {
		if !k.Literal() {
			continue
		}
		ip := k.Addr.WithZone("")
		reason, at := c.carrierAddrRefusal(ip)
		if reason == "" || (reason == addrOwn) != own {
			continue
		}
		host := c.Edge.Carriers[k.Name].Host
		var msg string
		switch {
		case own:
			var keys, values []string
			for _, a := range at {
				keys, values = append(keys, a.key), append(values, a.value)
			}
			// A literal host beside a ${VAR} it equals would show the value.
			subject := "host " + host
			if c.envRedact.refs(values...) != "" && c.envRedact.refs(host) == "" {
				subject = "the host"
			}
			msg = fmt.Sprintf("%s is at the address of %s: a carrier there is FreeSBC itself or a switch", subject, strings.Join(keys, ", "))
		case reason == addrPrivate:
			msg = fmt.Sprintf("host %s is a private address and public.ip is not", host)
		case reason == addrLoopback:
			msg = fmt.Sprintf("host %s is a loopback address and neither public.ip nor public.bind is", host)
		default:
			msg = fmt.Sprintf("host %s is %s address", host, reason)
		}
		out = append(out, Risk{
			Subject: k.Name + " " + ip.String(),
			Key:     "edge.carriers." + k.Name,
			Message: msg + "; FreeSBC refuses this address when a carrier's DNS name resolves to it",
		})
	}
	return out
}

func carrierNonPublicAddress(c *Config) []Risk { return carrierAddrRisks(c, false) }

func carrierOwnAddress(c *Config) []Risk { return carrierAddrRisks(c, true) }

// sourceRisks calls check for each edge.carrier_sources entry, once per
// prefix. Each risk check returns is one instance: its Subject is what sets it
// apart from the other instances of the prefix.
func sourceRisks(c *Config, check func(written string, pfx netip.Prefix) []Risk) []Risk {
	var out []Risk
	seen := map[netip.Prefix]bool{}
	for i, pfx := range c.CarrierSourceNets() {
		if seen[pfx] {
			continue
		}
		seen[pfx] = true
		for _, r := range check(c.Edge.CarrierSources[i], pfx) {
			r.Subject = pfx.String() + " " + r.Subject
			r.Key = fmt.Sprintf("edge.carrier_sources[%d]", i)
			out = append(out, r)
		}
	}
	return out
}

func carrierSourceWide(c *Config) []Risk {
	return sourceRisks(c, func(written string, pfx netip.Prefix) []Risk {
		limit := wideSourceBits4
		if pfx.Addr().Is6() {
			limit = wideSourceBits6
		}
		if pfx.Bits() >= limit {
			return nil
		}
		return []Risk{{Message: fmt.Sprintf("%s is wider than /%d: every address in it is a carrier source, which is never banned and gets shield.carrier_rate_limit", written, limit)}}
	})
}

// carrierSourceOwnAddress raises a prefix once for each address it covers, so
// an address that comes to lie in a prefix the file already has is raised, and
// one that leaves it raises nothing.
func carrierSourceOwnAddress(c *Config) []Risk {
	return sourceRisks(c, func(written string, pfx netip.Prefix) []Risk {
		var addrs []netip.Addr
		var values []string
		keys := map[netip.Addr][]string{}
		for _, a := range c.ownAddresses() {
			if !pfx.Contains(a.addr) {
				continue
			}
			if keys[a.addr] == nil {
				addrs = append(addrs, a.addr)
			}
			keys[a.addr] = append(keys[a.addr], a.key)
			values = append(values, a.value)
		}
		subject := written
		if c.envRedact.refs(values...) != "" && c.envRedact.refs(written) == "" {
			subject = "the entry"
		}
		var out []Risk
		covers := func(instance, what string) {
			out = append(out, Risk{
				Subject: instance,
				Message: fmt.Sprintf("%s covers %s: a carrier source is never banned and gets shield.carrier_rate_limit", subject, what),
			})
		}
		for _, addr := range addrs {
			covers(addr.String(), strings.Join(keys[addr], ", "))
		}
		if !c.loopbackPlane() && (pfx.Overlaps(loopbackPrefix) || pfx.Contains(netip.IPv6Loopback())) {
			covers("loopback", "loopback")
		}
		return out
	})
}

// ParseSourcePrefix parses an edge.carrier_sources entry into the prefix it
// stands for, as validation does; equal results are the same entry however
// spelled. It does not judge the width.
func ParseSourcePrefix(s string) (netip.Prefix, bool) {
	pfx, err := parsePrefixOrAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	return pfx.Masked(), true
}

// CanonicalCarrierHost is the destination an edge.carriers host writes: equal
// results are the same host and the same written port, however spelled. A
// written port is part of it, also the default one (Carrier.ExplicitPort). A
// value that is no host[:port] stands for itself.
func CanonicalCarrierHost(s string) string {
	host, port, _, err := ParseCarrierHost(s)
	if err != nil {
		return s
	}
	if carrierHasPort(s) {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host
}

// coveredBy reports whether every address of p is in one of set.
func coveredBy(p netip.Prefix, set []netip.Prefix) bool {
	overlaps := false
	for _, q := range set {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
		overlaps = overlaps || p.Overlaps(q)
	}
	if !overlaps {
		return false
	}
	// Only narrower entries lie in p: each half needs cover of its own.
	upper := p.Addr().AsSlice()
	upper[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	addr, _ := netip.AddrFromSlice(upper)
	return coveredBy(netip.PrefixFrom(p.Addr(), p.Bits()+1), set) &&
		coveredBy(netip.PrefixFrom(addr, p.Bits()+1), set)
}

// carrierSourceDropped warns about what stops being a carrier source: a
// literal carrier is one on its own transport, a carrier_sources prefix on
// all of them. The addresses of a DNS-named carrier are not in the config.
func carrierSourceDropped(old, next *Config) []Risk {
	const then = "; a new request from an address that is no longer a carrier source is dropped and struck"
	var out []Risk
	nets := next.CarrierSourceNets()
	seen := map[netip.Prefix]bool{}
	for i, pfx := range old.CarrierSourceNets() {
		if seen[pfx] || coveredBy(pfx, nets) {
			continue
		}
		seen[pfx] = true
		out = append(out, Risk{
			Code:    "carrier_source_dropped",
			Subject: pfx.String(),
			Key:     "edge.carrier_sources",
			Message: old.Edge.CarrierSources[i] + " is no longer covered in full as a carrier source on every transport" + then,
		})
	}
	for _, k := range old.CarrierList() {
		if !k.Literal() {
			continue
		}
		ip := k.Addr.WithZone("")
		if slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(ip) }) ||
			slices.ContainsFunc(next.CarrierList(), func(n Carrier) bool {
				return n.Literal() && n.Transport == k.Transport && n.Addr.WithZone("") == ip
			}) {
			continue
		}
		out = append(out, Risk{
			Code:    "carrier_source_dropped",
			Subject: k.Name,
			Key:     "edge.carriers." + k.Name,
			Message: fmt.Sprintf("host %s is no longer a carrier source on %s", old.Edge.Carriers[k.Name].Host, k.Transport) + then,
		})
	}
	return out
}
