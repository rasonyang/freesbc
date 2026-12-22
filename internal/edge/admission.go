package edge

import (
	"container/list"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/shield"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// This file is the admission policy for public requests that would otherwise
// reach the switch unauthenticated.
//
// Drops are silent: no response is sent, so a scanner learns nothing and
// sipgo's Timer G never retransmits a final to a spoofed source. The one
// exception is a dialog-less BYE or INFO, which is counted like a drop but
// answered 481 (as a REFER, MESSAGE or NOTIFY naming no dialog is); a
// non-INVITE final is never retransmitted by Timer G.
//
// Every drop except register_aor_locked is also a strike against its source
// for shield.admission_ban (admissionStrike); the ban scope follows the
// transport of the request: UDP strikes ban the IP on UDP only, stream
// transports ban every one. register_enumeration strikes because the
// enumeration window ends and the source starts again, and register_ban
// never sees its bare REGISTERs.

// dropReason is why a public request was dropped by admission. The set is
// fixed, so it is a bounded metric label.
type dropReason int

const (
	dropInviteNotAdmitted dropReason = iota
	dropRegisterEnumeration
	dropSubscribeNotAdmitted
	dropMessageNotAdmitted
	dropDialogless
	dropRegisterAORLocked
	dropOptions
	dropMethodNotAdmitted
	numDropReasons
)

var dropReasonLabels = [numDropReasons]string{
	dropInviteNotAdmitted:    "invite_not_admitted",
	dropRegisterEnumeration:  "register_enumeration",
	dropSubscribeNotAdmitted: "subscribe_not_admitted",
	dropMessageNotAdmitted:   "message_not_admitted",
	dropDialogless:           "dialogless_not_admitted",
	dropRegisterAORLocked:    "register_aor_locked",
	dropOptions:              "options_not_admitted",
	dropMethodNotAdmitted:    "method_not_admitted",
}

func (r dropReason) String() string { return dropReasonLabels[r] }

// inviteSource is who a public out-of-dialog INVITE is from, which decides
// where admission sends it.
type inviteSource int

const (
	// srcDrop: neither a live registration nor a carrier source.
	srcDrop inviteSource = iota
	// srcClient: the transport address of a live registration.
	srcClient
	// srcCarrier: a carrier source (resolved edge.carriers addresses plus
	// edge.carrier_sources).
	srcCarrier
)

// admitPublicInvite decides whether an out-of-dialog INVITE that arrived on
// a public listener may be relayed to the switch, and by which path. A public
// read from the switch's own address is an ordinary public INVITE. The source
// is, in order:
//
//   - exactly the transport address (transport + IP:port) of a live
//     registration binding: srcClient, delivered to the switch's client port.
//     It wins over a carrier source, so a client behind a carrier's address
//     is never sent down the unauthenticated carrier path;
//   - a carrier source (carrierFor): srcCarrier, with the carrier's name,
//     delivered to the switch's carrier port;
//   - anything else: srcDrop.
//
// The check keys on the transport source only, never on From or any
// identity header, so it cannot be talked past by a spoofed header.
func (s *Server) admitPublicInvite(snap *carrierSnapshot, req *sip.Request, src netip.AddrPort) (inviteSource, string) {
	if s.loc.HasSource(sip.NetworkToLower(req.Transport()), src) {
		return srcClient, ""
	}
	if name, ok := snap.carrierFor(src, sip.NetworkToLower(req.Transport())); ok {
		return srcCarrier, name
	}
	return srcDrop, ""
}

type outOfDialogVerdict int

const (
	// oodAdmitted: the source holds a live registration.
	oodAdmitted outOfDialogVerdict = iota
	// oodCarrier: a carrier source. The request is not supported from
	// carriers; the handler answers 405.
	oodCarrier
	// oodDropped: nobody. The request was counted and dropped silently
	// (dropSilently); the handler returns without responding.
	oodDropped
)

// admitPublicOutOfDialog is the admission check of an out-of-dialog MESSAGE
// or SUBSCRIBE that arrived on a public listener: only a registered client may
// send one. Like admitPublicInvite it keys on the transport source alone and
// a live registration wins over a carrier source. The Binding returned is the
// one whose user equals the From user, else the first live one at that source.
func (s *Server) admitPublicOutOfDialog(req *sip.Request, src netip.AddrPort, reason dropReason) (Binding, outOfDialogVerdict) {
	user := ""
	if f := req.From(); f != nil {
		user = f.Address.User
	}
	if b, ok := s.loc.SourceBinding(sip.NetworkToLower(req.Transport()), src, user); ok {
		return b, oodAdmitted
	}
	if _, ok := s.carriers.snapshot().carrierFor(src, sip.NetworkToLower(req.Transport())); ok {
		return Binding{}, oodCarrier
	}
	s.dropSilently(reason, req, src)
	return Binding{}, oodDropped
}

// admitDialogless is the admission check of a public BYE or INFO that
// matches no dialog on record. directionFor would hash such a request to
// a switch, which is right for a registered client or a carrier whose
// dialog record is gone (restart, early expiry), but would otherwise let
// any public sender make the edge deliver a request to the switch and
// relay its answer. On false the caller answers 481.
func (s *Server) admitDialogless(req *sip.Request, src netip.AddrPort) bool {
	if kind, _ := s.admitPublicInvite(s.carriers.snapshot(), req, src); kind != srcDrop {
		return true
	}
	s.dropSilently(dropDialogless, req, src)
	return false
}

// admitPublicLocal reports whether a public request the edge answers locally
// (OPTIONS in onOptions, or an unhandled method in onNoRoute) may be
// answered. A request naming a live confirmed dialog (Call-ID plus both
// tags) always may; any other needs a live registration or carrier source.
// On false the handler sends nothing.
func (s *Server) admitPublicLocal(req *sip.Request, src netip.AddrPort, reason dropReason) bool {
	if fsip.ToTag(req) != "" {
		if _, _, found := s.dialogs.lookup(fsip.CallID(req), fsip.FromTag(req), fsip.ToTag(req)); found {
			return true
		}
	}
	if kind, _ := s.admitPublicInvite(s.carriers.snapshot(), req, src); kind != srcDrop {
		return true
	}
	s.dropSilently(reason, req, src)
	return false
}

// dropSilently counts, logs and strikes an admission drop. It logs at WARN
// the first time a source IP is dropped for that reason and at Debug
// afterwards, so a scanner cannot flood the log. The handler returns without
// responding, and sipgo's Server.handleRequest then terminates the server
// transaction unanswered (see onInvite).
func (s *Server) dropSilently(reason dropReason, req *sip.Request, src netip.AddrPort, attrs ...any) {
	s.metrics.AdmissionDropped(reason)
	tr := sip.NetworkToLower(req.Transport())
	client := s.clientIP(tr, src)
	s.dropSummary.addAdmission(client)
	// A locked AoR may be a real user whose phone keeps retrying; a strike
	// would widen the lockout from that AoR to the user's whole IP.
	if reason != dropRegisterAORLocked {
		s.admissionStrike(src, tr)
	}
	args := append([]any{
		"reason", reason.String(),
		"method", req.Method.String(),
		"transport", tr,
		"public_remote", src.String(),
		"sip_call_id", fsip.CallID(req),
	}, attrs...)
	if client != src.Addr() {
		args = append(args, "client", client.String())
	}
	if s.dropWarned.first(reason, client) {
		s.log.Warn("public request dropped by admission; further drops from this source are logged at debug", args...)
		return
	}
	s.log.Debug("public request dropped by admission", args...)
}

// admissionStrike counts one admission drop against src in the shield
// (shield.admission_ban). It never counts a carrier source or an IP that
// holds a registration binding on any port (a phone that re-registers from a
// new port must recover).
func (s *Server) admissionStrike(src netip.AddrPort, transport string) {
	sh := s.currentShield()
	if sh == nil {
		return
	}
	// The carrier test is on the real socket; everything else counts the
	// client a same-host proxy reported (forwarded.go).
	client := s.clientIP(transport, src)
	if s.carriers.snapshot().isSource(src.Addr().Unmap()) || s.loc.HasIP(client) {
		return
	}
	sh.StrikeOn(client, shield.StrikeAdmission, transport)
}

// malformedStrike counts one malformed public read (a UDP datagram or a
// WS/WSS frame fsip.Malformed flagged) against its source in the shield. It
// shares shield.admission_ban with admissionStrike, so a source alternating
// both kinds hits one budget, and it has the same exemptions and ban scope. A
// tcp or tls read never reaches it: a chunk of a byte stream is not a
// message. A parsed public message over a structural cap, on any transport,
// takes the same strike (structDropped, structcap.go).
func (s *Server) malformedStrike(info sip.TransportReadProps) {
	sh := s.currentShield()
	if sh == nil {
		return
	}
	ap, err := netip.ParseAddrPort(info.RemoteAddr.String())
	if err != nil {
		return
	}
	ip := s.clientIP(info.Transport, ap)
	if s.carriers.snapshot().isSource(ap.Addr().Unmap()) || s.loc.HasIP(ip) {
		return
	}
	s.dropSummary.addMalformed(ip)
	sh.StrikeOn(ip, shield.StrikeMalformed, info.Transport)
}

// admissionSummaryEvery is the period of the drop summary WARN. An interval
// with no drop logs nothing.
const admissionSummaryEvery = time.Minute

// maxSummarySources bounds the per-source counts kept for one summary
// interval. Sources past it still count in the totals, only their per-source
// count is lost, so memory is bounded however many sources are dropped.
const maxSummarySources = 1024

type summaryCount struct{ admission, malformed, connection int }

func (c *summaryCount) addTo(n summaryCount) {
	c.admission += n.admission
	c.malformed += n.malformed
	c.connection += n.connection
}

func (c summaryCount) sum() int { return c.admission + c.malformed + c.connection }

// dropSummary counts the admission drops, struck malformed reads
// (malformedStrike) and struck connections (connectionStrike) of one
// interval: a total per kind and a bounded per-source tally.
type dropSummary struct {
	mu       sync.Mutex
	total    summaryCount
	bySrc    map[netip.Addr]summaryCount
	overflow bool // some source was not tracked (cap reached)
}

func (d *dropSummary) addAdmission(ip netip.Addr)  { d.add(ip, summaryCount{admission: 1}) }
func (d *dropSummary) addMalformed(ip netip.Addr)  { d.add(ip, summaryCount{malformed: 1}) }
func (d *dropSummary) addConnection(ip netip.Addr) { d.add(ip, summaryCount{connection: 1}) }

func (d *dropSummary) add(ip netip.Addr, n summaryCount) {
	ip = ip.Unmap().WithZone("")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.total.addTo(n)
	if d.bySrc == nil {
		d.bySrc = map[netip.Addr]summaryCount{}
	}
	c, ok := d.bySrc[ip]
	if !ok && len(d.bySrc) >= maxSummarySources {
		d.overflow = true
		return
	}
	c.addTo(n)
	d.bySrc[ip] = c
}

// take returns the summary line for the interval just ended and starts a
// new one; ok is false when there was nothing to report.
func (d *dropSummary) take(interval time.Duration) (msg string, ok bool) {
	d.mu.Lock()
	total, by, overflow := d.total, d.bySrc, d.overflow
	d.total, d.bySrc, d.overflow = summaryCount{}, nil, false
	d.mu.Unlock()
	if total.sum() == 0 {
		return "", false
	}
	var top netip.Addr
	var topC summaryCount
	topN := 0
	for ip, c := range by {
		if n := c.sum(); n > topN || (n == topN && ip.Less(top)) {
			top, topC, topN = ip, c, n
		}
	}
	more := ""
	if overflow {
		more = "+"
	}
	return fmt.Sprintf("admission drops: %d in %s (%d admission, %d malformed, %d connection) from %d%s sources, top=%s (%d admission, %d malformed, %d connection)",
		total.sum(), interval, total.admission, total.malformed, total.connection, len(by), more,
		top, topC.admission, topC.malformed, topC.connection), true
}

// maxWarnedSources bounds the set of sources already warned about. When
// full, the oldest entry is forgotten, so at worst a source is warned about
// again; memory never grows with the number of scanners.
const maxWarnedSources = 4096

// warnOnce remembers which (reason, source IP) pairs have already been
// logged at WARN, in a fixed-capacity FIFO.
type warnOnce struct {
	mu   sync.Mutex
	seen map[warnKey]struct{}
	ring []warnKey
	next int
	max  int
}

type warnKey struct {
	reason dropReason
	ip     netip.Addr
}

func newWarnOnce(max int) *warnOnce {
	return &warnOnce{seen: map[warnKey]struct{}{}, max: max}
}

// first reports whether this is the first drop remembered for (reason, ip),
// and remembers it.
func (w *warnOnce) first(reason dropReason, ip netip.Addr) bool {
	k := warnKey{reason, ip.Unmap().WithZone("")}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.seen[k]; ok {
		return false
	}
	if len(w.ring) < w.max {
		w.ring = append(w.ring, k)
	} else {
		delete(w.seen, w.ring[w.next])
		w.ring[w.next] = k
		w.next = (w.next + 1) % w.max
	}
	w.seen[k] = struct{}{}
	return true
}

// REGISTER enumeration limit. A scanner enumerating accounts sends
// REGISTERs for thousands of AoRs from one source, and the registrar
// rejects the unknown ones; a real phone, or a NAT full of phones, uses a
// handful of AoRs. So a source is cut off once enumMaxAORs DISTINCT AoRs
// have been rejected 403/404 within one enumWindow. Digest challenges
// (401/407) are the normal first leg of every registration and never count.
// Constants rather than config: the thresholds are far from real usage in
// both directions.
const (
	enumWindow     = 10 * time.Minute
	enumMaxAORs    = 10
	enumMaxSources = 4096
)

// enumLimiter tracks, per source key, the distinct AoRs rejected within a
// fixed window that opens at the first rejection. The table is an LRU capped
// at enumMaxSources: a new source past the cap evicts the least recently
// rejected one, so a flood of sources can never stop tracking.
type enumLimiter struct {
	mu      sync.Mutex
	entries map[netip.Addr]*list.Element // of *enumEntry
	lru     *list.List                   // front = most recently rejected
	max     int
	now     func() time.Time
}

type enumEntry struct {
	key   netip.Addr
	start time.Time
	aors  []string
}

func newEnumLimiter() *enumLimiter {
	return &enumLimiter{
		entries: map[netip.Addr]*list.Element{},
		lru:     list.New(),
		max:     enumMaxSources,
		now:     time.Now,
	}
}

// enumKey is the per-source key: an IPv4 address as is, an IPv6 address by
// its /64 (as the shield's rate limiter keys it), since one IPv6 host is
// normally given a whole /64.
func enumKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

func (l *enumLimiter) blocked(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.entries[enumKey(ip)]
	if !ok {
		return false
	}
	e := el.Value.(*enumEntry)
	return l.now().Sub(e.start) < enumWindow && len(e.aors) >= enumMaxAORs
}

// rejected records that the registrar rejected aor (403/404) for a
// REGISTER from ip. reached is true only for the rejection that took the
// source to the limit.
func (l *enumLimiter) rejected(ip netip.Addr, aor string) (reached bool) {
	key := enumKey(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	var e *enumEntry
	if el, ok := l.entries[key]; ok {
		e = el.Value.(*enumEntry)
		l.lru.MoveToFront(el)
		if now.Sub(e.start) >= enumWindow {
			e.start, e.aors = now, e.aors[:0]
		}
	} else {
		if l.lru.Len() >= l.max {
			oldest := l.lru.Back()
			delete(l.entries, oldest.Value.(*enumEntry).key)
			l.lru.Remove(oldest)
		}
		e = &enumEntry{key: key, start: now}
		l.entries[key] = l.lru.PushFront(e)
	}
	if len(e.aors) >= enumMaxAORs {
		return false // already at the limit
	}
	for _, a := range e.aors {
		if a == aor {
			return false
		}
	}
	e.aors = append(e.aors, aor)
	return len(e.aors) == enumMaxAORs
}

func countsAsEnumeration(code int) bool { return code == 403 || code == 404 }
