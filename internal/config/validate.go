package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// failFunc collects an error, so every problem in the file is reported in one
// pass.
type failFunc func(format string, args ...any)

// withheld ends a message that prints no address because one of the values it
// is about came from ${VAR} (envRedaction.refs).
const withheld = " (addresses withheld: they would echo %s)"

// validate checks value constraints and cross-references, and compiles derived
// state (switch and drained nodes, carrier list, carrier source prefixes). It
// does no locality checks (whether an address is assigned to this host is `run`'s
// business) and opens no files.
func (c *Config) validate() error {
	var errs []string
	// Messages may name a value, and validation runs after ${VAR}
	// expansion, so every argument is redacted: an error must never echo
	// an environment value (it reaches `freesbc check` output and the
	// admin validate response).
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf(format, c.envRedact.args(args)...))
	}

	c.validateTopology(fail)
	c.validateRTP(fail)
	c.validateTLS(fail)
	c.validateEdge(fail)
	c.validateAdvertise(fail)
	c.validateCarriers(fail)
	c.validateSharedSocket(fail)
	c.validateShield(fail)
	c.validateAdmin(fail)
	c.validateHEP(fail)
	c.validateSockets(fail)

	if len(errs) > 0 {
		return &validationError{lines: errs}
	}
	return nil
}

// specificIP parses an address that must be a specific unicast-style
// literal: set, valid, not 0.0.0.0 / ::.
func specificIP(fail failFunc, label, value string) (netip.Addr, bool) {
	if value == "" {
		fail("%s: required", label)
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(value)
	if err != nil {
		fail("%s: %q is not a valid IP", label, value)
		return netip.Addr{}, false
	}
	if ip.IsUnspecified() {
		fail("%s: %q is unspecified; a specific local address is required (no wildcard binds)", label, value)
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func (c *Config) validateTopology(fail failFunc) {
	specificIP(fail, "public.ip", c.Public.IP)
	bind, bindOK := specificIP(fail, "public.bind", c.Public.Bind)
	priv, privOK := specificIP(fail, "private.ip", c.Private.IP)
	// private.ip equal to public.bind is allowed only behind 1:1 NAT, where
	// public.ip differs from public.bind. The other conditions of that
	// single-IP layout are validateSharedSocket's, which runs once edge.switch
	// and the carrier lists are compiled.
	if bindOK && privOK && bind == priv {
		if pub, err := netip.ParseAddr(c.Public.IP); err != nil || pub.Unmap() == bind {
			if from := c.envRedact.refs(c.Private.IP, c.Public.Bind, c.Public.IP); from != "" {
				fail("private.ip: must differ from public.bind; the two sides need separate sockets"+withheld, from)
			} else {
				fail("private.ip: %q must differ from public.bind; the two sides need separate sockets", c.Private.IP)
			}
		}
	}
}

// cgnatPrefix is the shared address space (RFC 6598).
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// PrivateOrCGNAT reports whether ip is in a private class (RFC 1918, IPv6 ULA)
// or in CGNAT space.
func PrivateOrCGNAT(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || cgnatPrefix.Contains(ip)
}

// validateSharedSocket holds the conditions of the single-IP layout, where
// private.ip equals public.bind and one UDP socket serves both sides. When
// public.ip equals public.bind too, validateTopology has already refused it.
//
// The layout trusts the switch by its source IP on a socket the internet can
// reach, so everything that keeps that source IP unforgeable or unambiguous
// is checked: the shared address and the switch are private, no carrier
// source can be the switch, and the udp port is not translated. A carrier
// named by DNS cannot be checked here; the edge refuses any DNS answer that
// names a switch address (carrierAddrPolicy, internal/edge/carrierclamp.go).
func (c *Config) validateSharedSocket(fail failFunc) {
	if !c.SharedSocket() {
		return
	}
	pub, err := netip.ParseAddr(c.Public.IP)
	if err != nil || pub.Unmap() == c.PublicBind() {
		return
	}
	shared := c.PublicBind()
	if !PrivateOrCGNAT(shared) {
		const msg = "is shared with public.bind but is not a private or CGNAT address; one socket for both sides is allowed only behind 1:1 NAT on a private address"
		if from := c.envRedact.refs(c.Private.IP, c.Public.Bind); from != "" {
			fail("private.ip: "+msg+withheld, from)
		} else {
			fail("private.ip: %q "+msg, c.Private.IP)
		}
	}
	if c.Edge.Listen.UDP == 0 {
		fail("edge.listen.udp: required when private.ip equals public.bind (the one socket that serves both sides is the udp listener)")
	}
	if adv := c.Edge.Advertise.Port("udp"); adv != 0 && adv != c.Edge.Listen.UDP {
		fail("edge.advertise.udp: %d translates the udp port %d, which is not supported when private.ip equals public.bind (the NAT must forward udp/%d unchanged)", adv, c.Edge.Listen.UDP, c.Edge.Listen.UDP)
	}
	if pairs := c.PublicPairs(); c.RTP.Min >= 1024 && pairs < 2 {
		fail("rtp: %d-%d holds %d usable pair (the pair holding udp port %d is left out) when private.ip equals public.bind; a call takes two pairs from the one range, so it needs at least 2", c.RTP.Min, c.RTP.Max, pairs, c.Edge.Listen.UDP)
	}
	for i, s := range c.Edge.Switch {
		ap, ok := ParseSwitchNode(s)
		if !ok {
			continue // already reported by validateEdge
		}
		label := fmt.Sprintf("edge.switch[%d]", i)
		if !PrivateOrCGNAT(ap.Addr()) {
			fail("%s: %q is not a private or CGNAT address; the switch is trusted by its source IP when private.ip equals public.bind", label, s)
		}
		for j, src := range c.Edge.CarrierSources {
			pfx, ok := allowedPrefix(func(string, ...any) {}, "", src)
			if !ok || !pfx.Contains(ap.Addr()) {
				continue // a bad entry is already reported by validateEdge
			}
			const why = "; the switch is trusted by its source IP when private.ip equals public.bind, so no carrier source may include it"
			switch from := c.envRedact.refs(src, s); {
			case from == "":
				fail("edge.carrier_sources: %s covers %s (%s)"+why, pfx, ap.Addr(), label)
			// A literal prefix may stand next to a ${VAR} node, unless it
			// spells the node's address.
			case c.envRedact.refs(src) == "" && pfx.Addr() != ap.Addr():
				fail("edge.carrier_sources: %s covers %s (%s)"+why, pfx, s, label)
			default:
				fail("edge.carrier_sources: edge.carrier_sources[%d] covers %s"+why+withheld, j, label, from)
			}
		}
		for _, k := range c.Edge.carriers {
			if k.Literal() && k.Addr.Unmap() == ap.Addr() {
				const why = "; the switch is trusted by its source IP when private.ip equals public.bind, so no carrier may be at its address"
				if from := c.envRedact.refs(c.Edge.Carriers[k.Name].Host, s); from != "" {
					fail("edge.carriers.%s: is also %s"+why+withheld, k.Name, label, from)
				} else {
					fail("edge.carriers.%s: %s is also %s"+why, k.Name, k.Addr, label)
				}
			}
		}
	}
}

// validateRTP needs an unprivileged range that holds a pair. PortRange already
// guarantees 0 < min < max.
func (c *Config) validateRTP(fail failFunc) {
	r := c.RTP
	if r.Min < 1024 {
		fail("rtp: must start at or above 1024, got %d-%d", r.Min, r.Max)
		return
	}
	if r.Pairs() < 1 {
		fail("rtp: %d-%d holds no RTP/RTCP pair (RTP on an even port, RTCP on RTP+1) — widen it", r.Min, r.Max)
	} else if c.SessionPairs() < 1 && !c.SharedSocket() {
		fail("rtp: %d-%d holds no usable RTP/RTCP pair: the only pair holds a SIP socket (udp port %d or %d), which is left out of the media range — widen it", r.Min, r.Max, c.Edge.Listen.UDP, c.PrivateAddr().Port())
	}
}

func (c *Config) validateTLS(fail failFunc) {
	if c.TLS != nil {
		if c.TLS.Cert == "" || c.TLS.Key == "" {
			fail("tls: cert and key must both be set")
		}
		return
	}
	if c.Edge.Listen.TLS != 0 {
		fail("tls: required by edge.listen.tls")
	}
	if c.Edge.Listen.WSS != 0 {
		fail("tls: required by edge.listen.wss (browsers refuse an untrusted WSS certificate)")
	}
	if c.Admin != nil && c.Admin.AllowRemote {
		fail("tls: required by admin.allow_remote (the admin API must not serve Basic credentials in the clear)")
	}
}

func (c *Config) validateEdge(fail failFunc) {
	e := &c.Edge
	priv := c.PrivateAddr()
	e.switches = nil
	if len(e.Switch) == 0 {
		fail("edge.switch: at least one switch node (literal IP:port) required")
	}
	seen := map[netip.AddrPort]int{} // node -> its first entry
	for i, s := range e.Switch {
		label := fmt.Sprintf("edge.switch[%d]", i)
		ap, ok := parseIPPort(fail, label, s, c.envRedact.refs(s) != "")
		if !ok {
			continue
		}
		if first, dup := seen[ap]; dup {
			if from := c.envRedact.refs(e.Switch[first], s); from != "" {
				fail("%s: is listed twice, first as edge.switch[%d]"+withheld, label, first, from)
			} else {
				fail("%s: %q is listed twice", label, s)
			}
			continue
		}
		seen[ap] = i
		if c.Private.IP != "" && ap == priv {
			if from := c.envRedact.refs(s, c.Private.IP); from != "" {
				fail("%s: is FreeSBC's own private socket, at private.ip"+withheld, label, from)
			} else {
				fail("%s: %q is FreeSBC's own private socket", label, s)
			}
			continue
		}
		e.switches = append(e.switches, ap)
	}
	c.validateSwitchDrain(fail, seen)
	switch e.SRTP {
	case SRTPOff, SRTPOptional, SRTPRequired:
	default:
		fail("edge.srtp: must be off, optional or required, got %q", e.SRTP)
	}
	if p := e.SwitchCarrierPort; p < 0 || p > 65535 {
		fail("edge.switch_carrier_port: must be 1-65535 (0 = the node's switch port), got %d", p)
	}

	l := e.Listen
	if l.UDP == 0 && l.TCP == 0 && l.TLS == 0 && l.WS == 0 && l.WSS == 0 {
		fail("edge.listen: at least one of udp, tcp, tls, ws, wss required")
	}
	checkPort(fail, "edge.listen.udp", l.UDP)
	checkPort(fail, "edge.listen.tcp", l.TCP)
	checkPort(fail, "edge.listen.tls", l.TLS)
	checkPort(fail, "edge.listen.ws", l.WS)
	checkPort(fail, "edge.listen.wss", l.WSS)
	// tcp, tls, ws and wss are all TCP sockets on public.bind, so no two may
	// share a port. udp is its own port space and may share one with tcp
	// (SIP's usual 5060).
	streams := [...]struct {
		key  string
		port int
	}{{"edge.listen.tcp", l.TCP}, {"edge.listen.tls", l.TLS}, {"edge.listen.ws", l.WS}, {"edge.listen.wss", l.WSS}}
	for i := range streams {
		for j := 0; j < i; j++ {
			if streams[i].port != 0 && streams[i].port == streams[j].port {
				fail("%s: port %d already used by %s", streams[i].key, streams[i].port, streams[j].key)
				break
			}
		}
	}

	e.carrierNets = nil
	for _, s := range e.CarrierSources {
		if pfx, ok := allowedPrefix(fail, "edge.carrier_sources", s); ok {
			e.carrierNets = append(e.carrierNets, pfx)
		}
	}
}

// validateSwitchDrain checks edge.switch_drain by the rules of an edge.switch
// entry; nodes are the ones edge.switch names. An empty list is no key.
func (c *Config) validateSwitchDrain(fail failFunc, nodes map[netip.AddrPort]int) {
	e := &c.Edge
	e.drained = nil
	if len(e.SwitchDrain) == 0 {
		e.SwitchDrain = nil
	}
	seen := map[netip.AddrPort]int{} // node -> its first entry
	for i, s := range e.SwitchDrain {
		label := fmt.Sprintf("edge.switch_drain[%d]", i)
		ap, ok := parseIPPort(fail, label, s, c.envRedact.refs(s) != "")
		if !ok {
			continue
		}
		if first, dup := seen[ap]; dup {
			if from := c.envRedact.refs(e.SwitchDrain[first], s); from != "" {
				fail("%s: is listed twice, first as edge.switch_drain[%d]"+withheld, label, first, from)
			} else {
				fail("%s: %q is listed twice", label, s)
			}
			continue
		}
		seen[ap] = i
		if _, ok := nodes[ap]; !ok {
			fail("%s: %q is not an edge.switch node", label, s)
			continue
		}
		e.drained = append(e.drained, ap)
	}
	if len(e.drained) > 0 && len(e.drained) == len(nodes) {
		fail("edge.switch_drain: names every edge.switch node; at least one must take new registrations and calls")
	}
}

// validateAdvertise allows a port only for a transport edge.listen enables.
// tcp, tls, ws and wss are all TCP ports on public.ip once advertised, so no
// two of them may advertise one port, just as no two may listen on one.
func (c *Config) validateAdvertise(fail failFunc) {
	e := &c.Edge
	for _, tr := range Transports {
		p := e.Advertise.Port(tr)
		if p == 0 {
			continue
		}
		key := "edge.advertise." + tr
		checkPort(fail, key, p)
		if e.Listen.Port(tr) == 0 {
			fail("%s: edge.listen.%s is not set (only a listening transport can advertise a port)", key, tr)
		}
	}
	label := func(tr string) string {
		if e.Advertise.Port(tr) != 0 {
			return "edge.advertise." + tr
		}
		return "edge.listen." + tr
	}
	streams := [...]string{"tcp", "tls", "ws", "wss"}
	for i, a := range streams {
		for _, b := range streams[:i] {
			pa := c.AdvertisedPort(a)
			// Two equal listen ports with no advertise are validateEdge's
			// error already.
			if pa == 0 || pa != c.AdvertisedPort(b) || (e.Advertise.Port(a) == 0 && e.Advertise.Port(b) == 0) {
				continue
			}
			fail("%s: port %d is already advertised by %s", label(a), pa, label(b))
			break
		}
	}
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// carrierName is the allowed shape of an edge.carriers key: it ends up in
// logs, metrics labels and a SIP header value.
var carrierName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ParseCarrierHost splits an edge.carriers value "host[:port]" (port
// default 5060; IPv6 literals with a port need brackets) into its parts. The
// returned host is a literal IP or a DNS name, lower-cased without a trailing
// dot.
func ParseCarrierHost(s string) (host string, port int, addr netip.Addr, err error) {
	port = DefaultCarrierPort
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, netip.Addr{}, errors.New("empty")
	}
	if a, perr := netip.ParseAddr(s); perr == nil { // bare IP, incl. IPv6
		return finishCarrierHost(a.Unmap().String(), port)
	}
	h := s
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		hh, ps, serr := net.SplitHostPort(s)
		if serr != nil {
			return "", 0, netip.Addr{}, fmt.Errorf("%q is not host[:port]", s)
		}
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return "", 0, netip.Addr{}, fmt.Errorf("bad port in %q", s)
		}
		h, port = hh, p
	} else if strings.Contains(s, ":") {
		return "", 0, netip.Addr{}, fmt.Errorf("%q is not host[:port] (bracket an IPv6 literal that has a port)", s)
	}
	return finishCarrierHost(h, port)
}

// carrierHasPort reports whether a (valid) edge.carriers value wrote a
// port: a bare IP never does, anything bracketed or with exactly one colon
// does.
func carrierHasPort(s string) bool {
	s = strings.TrimSpace(s)
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	return strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1
}

func finishCarrierHost(h string, port int) (string, int, netip.Addr, error) {
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsUnspecified() {
			return "", 0, netip.Addr{}, fmt.Errorf("%q is an unspecified address", h)
		}
		return a.String(), port, a, nil
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", 0, netip.Addr{}, fmt.Errorf("%q is not a valid host name", h)
	}
	for _, lab := range strings.Split(h, ".") {
		if !dnsLabel.MatchString(lab) {
			return "", 0, netip.Addr{}, fmt.Errorf("%q is not a valid host name", h)
		}
	}
	return h, port, netip.Addr{}, nil
}

// validateCarriers checks edge.carriers and compiles the carrier list. It
// opens no file: the edge loads the PEM files at start and on a reload.
func (c *Config) validateCarriers(fail failFunc) {
	e := &c.Edge
	e.carriers = nil
	if len(e.Carriers) == 0 {
		return
	}
	listen := map[string]int{CarrierUDP: e.Listen.UDP, CarrierTCP: e.Listen.TCP, CarrierTLS: e.Listen.TLS}
	taken := map[string]string{}
	for _, name := range sortedKeys(e.Carriers) {
		label := "edge.carriers." + name
		if !carrierName.MatchString(name) {
			fail("edge.carriers: name %q must match [A-Za-z0-9._-]+", name)
			continue
		}
		if name == CarrierUnknown {
			fail("%s: the name is reserved for a carrier source that matches no entry", label)
		}
		cc := e.Carriers[name]
		tr := cc.Transport
		if tr == "" {
			tr = CarrierUDP
		}
		if tr != CarrierUDP && tr != CarrierTCP && tr != CarrierTLS {
			fail("%s.transport: must be udp, tcp or tls, got %q", label, tr)
			continue
		}
		if tr == CarrierUDP && e.Listen.UDP == 0 {
			fail("%s: a udp carrier requires edge.listen.udp (its traffic is SIP over UDP on the public side)", label)
		}
		if tr != CarrierTLS {
			for _, f := range [...]struct{ key, val string }{{"ca_file", cc.CAFile}, {"client_cert", cc.ClientCert}, {"client_key", cc.ClientKey}} {
				if f.val != "" {
					fail("%s.%s: only valid with transport: tls", label, f.key)
				}
			}
		}
		srtp := cc.SRTP
		if srtp == "" {
			srtp = SRTPOff
		}
		switch srtp {
		case SRTPOff:
		case SRTPOptional, SRTPRequired:
			if tr != CarrierTLS && !e.AllowInsecureSDES {
				fail("%s.srtp: %s needs transport: tls (SDES keys travel in the SDP), or edge.allow_insecure_sdes: true", label, srtp)
			}
		default:
			fail("%s.srtp: must be off, optional or required, got %q", label, srtp)
		}
		if (cc.ClientCert == "") != (cc.ClientKey == "") {
			fail("%s: client_cert and client_key must be set together", label)
		}
		host, port, addr, err := ParseCarrierHost(cc.Host)
		if err != nil {
			fail("%s: %v", label, c.envRedact.detail(cc.Host, err))
			continue
		}
		key := net.JoinHostPort(host, strconv.Itoa(port))
		if prev, dup := taken[key]; dup {
			if from := c.envRedact.refs(e.Carriers[prev].Host, cc.Host); from != "" {
				fail("%s: is already used by edge.carriers.%s"+withheld, label, prev, from)
			} else {
				fail("%s: %s is already used by edge.carriers.%s", label, key, prev)
			}
			continue
		}
		taken[key] = name
		if addr.IsValid() {
			ap := netip.AddrPortFrom(addr, uint16(port))
			var own []string // the public addresses this entry is at
			if lp := listen[tr]; lp != 0 {
				if ap == netip.AddrPortFrom(c.PublicBind(), uint16(lp)) {
					own = append(own, c.Public.Bind)
				}
				if ap == netip.AddrPortFrom(c.PublicIP(), uint16(c.AdvertisedPort(tr))) {
					own = append(own, c.Public.IP)
				}
			}
			if own != nil {
				socket := strings.ToUpper(tr)
				if c.envRedact.refs(cc.Transport) != "" {
					socket = cc.Transport // as written: redaction misses it upper-cased
				}
				if from := c.envRedact.refs(append(own, cc.Host)...); from != "" {
					fail("%s: is FreeSBC's own public %s socket, at public.ip or public.bind"+withheld, label, socket, from)
				} else {
					fail("%s: %s is FreeSBC's own public %s socket", label, key, socket)
				}
				continue
			}
			if slices.Contains(e.switches, ap) {
				i := slices.IndexFunc(e.Switch, func(s string) bool {
					n, ok := ParseSwitchNode(s)
					return ok && n == ap
				})
				if from := c.envRedact.refs(e.Switch[i], cc.Host); from != "" {
					fail("%s: is the node of edge.switch[%d], not a carrier"+withheld, label, i, from)
				} else {
					fail("%s: %s is an edge.switch node, not a carrier", label, key)
				}
			}
		}
		e.carriers = append(e.carriers, Carrier{Name: name, Host: host, Port: port, Addr: addr,
			ExplicitPort: carrierHasPort(cc.Host), Transport: tr, SRTP: srtp,
			CAFile: cc.CAFile, ClientCert: cc.ClientCert, ClientKey: cc.ClientKey})
	}
}

func (c *Config) validateShield(fail failFunc) {
	if _, err := ParseRateLimit(c.Shield.RateLimit); err != nil {
		fail("shield.rate_limit: %v", c.envRedact.detail(c.Shield.RateLimit, err))
	}
	if _, err := ParseRateLimit(c.Shield.CarrierRateLimit); err != nil {
		fail("shield.carrier_rate_limit: %v", c.envRedact.detail(c.Shield.CarrierRateLimit, err))
	}
	if c.Shield.Ban <= 0 {
		fail("shield.ban: must be > 0, got %s", c.Shield.Ban.Std())
	}
	if c.Shield.MaxSessions < 0 {
		fail("shield.max_sessions: must be >= 0, got %d", c.Shield.MaxSessions)
	} else if pairs := c.SessionPairs(); c.RTP.Min >= 1024 && c.RTP.Pairs() >= 1 && !c.SharedSocket() && pairs >= 1 && c.Shield.MaxSessions > pairs {
		fail("shield.max_sessions: %d exceeds the %d calls rtp %d-%d can anchor (one RTP/RTCP pair per call per plane, less any pair holding a SIP socket)",
			c.Shield.MaxSessions, pairs, c.RTP.Min, c.RTP.Max)
	} else if c.SharedSocket() && c.RTP.Min >= 1024 && c.Shield.MaxSessions > pairs {
		fail("shield.max_sessions: %d exceeds the %d calls rtp %d-%d can anchor when private.ip equals public.bind (both planes draw from the one range, two pairs per call, less the pair holding the SIP socket)",
			c.Shield.MaxSessions, pairs, c.RTP.Min, c.RTP.Max)
	}
	if c.Shield.InviteRateLimit != "" {
		if rl, err := ParseRateLimit(c.Shield.InviteRateLimit); err != nil {
			fail("shield.invite_rate_limit: %v", c.envRedact.detail(c.Shield.InviteRateLimit, err))
		} else if rl.PerIP {
			fail("shield.invite_rate_limit: per_ip is not allowed, the limit is global (per-source limits are shield.rate_limit)")
		}
	}
	if _, err := ParseStrikeLimit(c.Shield.RegisterBan); err != nil {
		fail("shield.register_ban: %v", c.envRedact.detail(c.Shield.RegisterBan, err))
	}
	if _, err := ParseStrikeLimit(c.Shield.RegisterBanAOR); err != nil {
		fail("shield.register_ban_aor: %v", c.envRedact.detail(c.Shield.RegisterBanAOR, err))
	}
	if _, err := ParseStrikeLimit(c.Shield.AdmissionBan); err != nil {
		fail("shield.admission_ban: %v", c.envRedact.detail(c.Shield.AdmissionBan, err))
	}
	// The long stages are validated alone: no relation to the short value is
	// required, so register_ban: 10/1h loads with the default long stage.
	if _, err := ParseStrikeLimit(c.Shield.RegisterBanLong); err != nil {
		fail("shield.register_ban_long: %v", c.envRedact.detail(c.Shield.RegisterBanLong, err))
	}
	if _, err := ParseStrikeLimit(c.Shield.RegisterBanAORLong); err != nil {
		fail("shield.register_ban_aor_long: %v", c.envRedact.detail(c.Shield.RegisterBanAORLong, err))
	}
	if _, err := ParseStrikeLimit(c.Shield.AdmissionBanLong); err != nil {
		fail("shield.admission_ban_long: %v", c.envRedact.detail(c.Shield.AdmissionBanLong, err))
	}
}

func (c *Config) validateAdmin(fail failFunc) {
	if c.Admin == nil {
		return
	}
	ap, err := netip.ParseAddrPort(c.Admin.Listen)
	if err != nil {
		fail("admin.listen: %q is not IP:port", c.Admin.Listen)
	} else if !ap.Addr().IsLoopback() && !c.Admin.AllowRemote {
		// The admin API exposes the full config guarded only by the admin
		// password, so a non-loopback bind must be an explicit opt-in.
		fail("admin.listen: %q is not loopback; set admin.allow_remote: true (requires tls) to bind it", c.Admin.Listen)
	}
	seen := make(map[string]int, len(c.Admin.AllowedHosts)) // host -> its first entry
	for i, h := range c.Admin.AllowedHosts {
		if msg := checkAllowedHost(h); msg != "" {
			fail("admin.allowed_hosts[%d]: %q %s", i, h, msg)
			continue
		}
		k := CanonicalHost(h)
		first, dup := seen[k]
		if !dup {
			seen[k] = i
		} else if from := c.envRedact.refs(c.Admin.AllowedHosts[first], h); from != "" {
			fail("admin.allowed_hosts[%d]: is a duplicate of admin.allowed_hosts[%d]"+withheld, i, first, from)
		} else {
			fail("admin.allowed_hosts[%d]: %q is a duplicate", i, h)
		}
	}
	cost, cerr := bcrypt.Cost([]byte(c.Admin.PasswordHash))
	if cerr != nil {
		fail("admin.password_hash: must be a bcrypt hash: %v", c.envRedact.detail(c.Admin.PasswordHash, cerr))
	} else if cost < MinBcryptCost {
		// Cost 4 (min) makes offline cracking ~50x cheaper; the hash
		// travels in backups, logs and the config itself.
		const then = " is below the minimum of %d; regenerate the hash with `freesbc hash-password`"
		if from := c.envRedact.refs(c.Admin.PasswordHash); from != "" {
			fail("admin.password_hash: the bcrypt cost of %s"+then, from, MinBcryptCost)
		} else {
			fail("admin.password_hash: bcrypt cost %d"+then, cost, MinBcryptCost)
		}
	}
}

// maxHEPNodeName keeps the node name chunk well inside one HEP packet.
const maxHEPNodeName = 255

// validateHEP opens no files: a missing CA file shows up when the sender is
// built.
func (c *Config) validateHEP(fail failFunc) {
	h := c.HEP
	if h == nil {
		return
	}
	if ap, err := netip.ParseAddrPort(h.Address); err != nil {
		fail("hep.address: %q is not a literal IP:port", h.Address)
	} else if ap.Addr().IsUnspecified() || ap.Port() == 0 {
		fail("hep.address: %q needs a specific IP and a port", h.Address)
	}
	switch h.Transport {
	case HEPUDP, HEPTCP, HEPTLS:
	default:
		fail("hep.transport: must be udp, tcp or tls, got %q", h.Transport)
	}
	if h.TLS != nil {
		if h.Transport != HEPTLS {
			fail("hep.tls: only valid with transport: tls")
		}
		if (h.TLS.Cert == "") != (h.TLS.Key == "") {
			fail("hep.tls: cert and key must be set together")
		}
	}
	if len(h.NodeName) > maxHEPNodeName {
		fail("hep.node_name: longer than %d bytes", maxHEPNodeName)
	}
}

// validateSockets rejects two listeners that would bind the same socket:
// `run` would fail with "address already in use", so `check` must too. The
// public UDP and TCP ports are separate namespaces; the admin API shares
// the TCP one with tcp/tls/ws/wss when it binds the same address.
func (c *Config) validateSockets(fail failFunc) {
	if c.Admin == nil {
		return
	}
	ap, err := netip.ParseAddrPort(c.Admin.Listen)
	if err != nil {
		return
	}
	bind := c.Public.Bind
	for _, l := range []struct {
		key  string
		port int
	}{{"edge.listen.tcp", c.Edge.Listen.TCP}, {"edge.listen.tls", c.Edge.Listen.TLS},
		{"edge.listen.ws", c.Edge.Listen.WS}, {"edge.listen.wss", c.Edge.Listen.WSS}} {
		if l.port != 0 && l.port == int(ap.Port()) && hostsCollide(bind, ap.Addr().String()) {
			if from := c.envRedact.refs(c.Admin.Listen, bind); from != "" {
				fail("admin.listen: tcp port already bound by %s on public.bind"+withheld, l.key, from)
			} else {
				fail("admin.listen: tcp/%s already bound by %s", c.Admin.Listen, l.key)
			}
		}
	}
}

// hostsCollide reports whether two listeners on one protocol and port bind
// overlapping addresses. An empty or unspecified host is every interface.
func hostsCollide(a, b string) bool {
	wildcard := func(h string) bool {
		ip, err := netip.ParseAddr(h)
		return h == "" || (err == nil && ip.IsUnspecified())
	}
	if wildcard(a) || wildcard(b) {
		return true
	}
	ia, errA := netip.ParseAddr(a)
	ib, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return ia.Unmap() == ib.Unmap()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ParseSwitchNode parses one edge.switch entry the way validation does. Equal
// results are the same node, however each entry is spelled.
func ParseSwitchNode(s string) (netip.AddrPort, bool) {
	return parseIPPort(func(string, ...any) {}, "", s, false)
}

// parseIPPort parses a literal "IP:port" with a port in 1-65535. The edge
// does no DNS for its switch nodes, so a hostname is refused. fromEnv is
// whether address came from ${VAR} expansion.
func parseIPPort(fail failFunc, label, address string, fromEnv bool) (netip.AddrPort, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		fail("%s: %q is not \"IP:port\"", label, address)
		return netip.AddrPort{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		named := host
		if fromEnv {
			named = address // redaction recognises the value, not its host
		}
		fail("%s: %q is not a literal IP — the switch is addressed by IP, no DNS", label, named)
		return netip.AddrPort{}, false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		fail("%s: bad port in %q", label, address)
		return netip.AddrPort{}, false
	}
	if ip.IsUnspecified() {
		fail("%s: %q is an unspecified address", label, address)
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(p)), true
}

// allowedPrefix parses one source-prefix entry into the canonical prefix to
// match sources against.
func allowedPrefix(fail failFunc, label, s string) (netip.Prefix, bool) {
	pfx, err := parsePrefixOrAddr(s)
	if err != nil {
		fail("%s: %v", label, err)
		return netip.Prefix{}, false
	}
	// Transport sources are Unmap()ed before matching (sip/addr.go), and an
	// IPv6 prefix never contains an IPv4 address, so an IPv4-mapped entry as
	// written could never match anything. Match the IPv4 prefix it maps.
	if pfx.Addr().Is4In6() {
		if pfx.Bits() < 96 {
			fail("%s: %q mixes IPv4-mapped and native IPv6 addresses; write the IPv4 prefix instead", label, s)
			return netip.Prefix{}, false
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	// Cap prefix width. carrier_sources is a trust boundary (source-IP
	// admission), so a fat-fingered 0.0.0.0/0 — or an over-wide range —
	// silently admits every host it covers. The floors are /8 (IPv4) and
	// /32 (IPv6): the widest real-world allocation boundaries. A bare IP
	// parses as its full-length prefix and always passes.
	minBits := 8
	if pfx.Addr().Is6() {
		minBits = 32
	}
	if pfx.Bits() < minBits {
		fail("%s: %q is wider than /%d", label, s, minBits)
		return netip.Prefix{}, false
	}
	// Masked, so a non-canonical input like 10.0.1.5/16 matches what the
	// operator meant.
	return pfx.Masked(), true
}

func checkPort(fail failFunc, label string, port int) {
	if port != 0 && (port < 1 || port > 65535) {
		fail("%s: must be 1-65535, got %d", label, port)
	}
}

// parsePrefixOrAddr accepts "10.0.0.0/8" or a bare "203.0.113.7"
// (treated as a single-host prefix).
func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither a CIDR nor an IP", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// hostNameRE is a DNS-style host name: dot-separated labels of letters,
// digits, hyphens and underscores, with an optional trailing dot.
var hostNameRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)

// checkAllowedHost returns why h is not a valid admin.allowed_hosts entry, or
// "" when it is.
func checkAllowedHost(h string) string {
	switch {
	case h == "":
		return "is empty"
	case strings.Contains(h, "://") || strings.Contains(h, "/"):
		return "must be a bare host, not a URL"
	case strings.Contains(h, "*"):
		return "must not contain a wildcard"
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	if strings.ContainsAny(h, ":[]") {
		return "must not carry a port or brackets (the listen port is implied)"
	}
	if !hostNameRE.MatchString(h) {
		return "is not a valid host name or IP address"
	}
	return ""
}

// CanonicalHost normalises a host name or IP literal for comparison: IP
// literals in their canonical form, names lower-cased without a trailing dot.
func CanonicalHost(h string) string {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
