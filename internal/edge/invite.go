package edge

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/media"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// inviteTimeout bounds an INVITE transaction end to end. It is longer than
// a typical ring cap because the far end decides when to give up; this is a
// backstop against a transaction that never finalises pinning a media session.
const inviteTimeout = 5 * time.Minute

// maxEarlyPerSource caps the calls one public source IP may have in
// flight (media allocated, no answer yet) at once. Media is anchored
// before the INVITE reaches FreeSWITCH, and so before FreeSWITCH has
// authenticated the caller: without a cap, an unauthenticated flood holds
// a port pair per INVITE on each plane (plus, for a browser offer, an ICE
// agent) until FreeSWITCH's 407, or up to Timer B when the upstream is
// silent. It is per IP, so it also bounds a flood spread over many source
// ports, and generous enough for many phones ringing out through one NAT.
const maxEarlyPerSource = 64

// onInvite proxies a call in whichever direction it is going and anchors
// its media. Every direction has this shape:
//
//	parse the offer → allocate media → build the far-side offer →
//	forward → on each fork's answer, negotiate codecs and build the
//	near-side answer → on the 2xx, confirm the dialog → relay.
func (s *Server) onInvite(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	src := in.src
	inDialog := isInDialog(req)
	// The carrier view this INVITE is routed by, taken once.
	snap := s.carriers.snapshot()
	carrier := "" // the carrier a public out-of-dialog INVITE came from, if any
	if !inDialog && !in.private() {
		var kind inviteSource
		if kind, carrier = s.admitPublicInvite(snap, req, src); kind == srcDrop {
			// Admission (admission.go): dropped before anything answers it, so
			// a scanner learns nothing. Returning without a response is the
			// whole mechanism: sipgo's Server.handleRequest calls
			// TerminateGracefully when the handler returns, which, for a
			// transaction with no final response, is Terminate: it stops the
			// Timer_1xx that would otherwise send "100 Trying" at 200 ms,
			// removes the transaction and sends nothing. A retransmission of
			// the INVITE opens a fresh transaction and is dropped the same way.
			s.dropSilently(dropInviteNotAdmitted, req, src,
				"to", req.Recipient.User)
			return
		} else if kind == srcClient && s.credentialMismatch(req, src) {
			// Before admitEarly and beginDialog: no slot, token or port.
			s.rejectInvite(newInviteFlow(req, legSwitch, true, ""), req, tx, 403, "Forbidden", rejectCredentialMismatch)
			return
		}
	}
	if inDialog {
		s.onReInvite(req, tx, in.private())
		return
	}
	if in.private() {
		s.invitePrivate(req, tx, src, snap)
		return
	}
	s.inviteToUpstream(req, tx, src, snap, carrier)
}

// inviteReject is why the edge itself refused an out-of-dialog INVITE with a
// final response. The set is fixed, so it is a bounded metric label. A
// silent admission drop is not one (dropReason), nor is a response relayed
// from the far side, a re-INVITE refusal, or the 487 a caller's own CANCEL
// earns.
type inviteReject int

const (
	// rejectEarlyCap: the source has too many unanswered calls (503).
	rejectEarlyCap inviteReject = iota
	// rejectShuttingDown: the proxy is shutting down (503).
	rejectShuttingDown
	// rejectLoopDetected: the INVITE merges with a call in progress (482).
	rejectLoopDetected
	// rejectNoPublicSide: no public listener to carry the call (488, 480, 503).
	rejectNoPublicSide
	// rejectWebRTCDisabled: a call to a browser with WebRTC off (488).
	rejectWebRTCDisabled
	// rejectNoTarget: nowhere to send it: an unknown switch target, a
	// client with no binding, a carrier with no address, or a switch node a
	// reload removed, which starts nothing new (404, 503).
	rejectNoTarget
	// rejectTooManyHops: Max-Forwards is exhausted (483).
	rejectTooManyHops
	// rejectMediaFailed: the media could not be negotiated or anchored
	// (488).
	rejectMediaFailed
	// rejectPortExhausted: no media port was free (503).
	rejectPortExhausted
	// rejectUpstreamFailed: every switch or carrier attempt failed (503).
	rejectUpstreamFailed
	// rejectTimeout: the INVITE's own budget ran out (408).
	rejectTimeout
	// rejectSessionCap: shield.max_sessions calls already hold a session
	// slot (503 + Retry-After).
	rejectSessionCap
	// rejectInviteRate: shield.invite_rate_limit is exhausted (503 +
	// Retry-After).
	rejectInviteRate
	// rejectDraining: the edge is in drain mode (503 + Retry-After).
	rejectDraining
	// rejectCredentialMismatch: a registered source presented a credential
	// no binding at its source has proved (403; credentialcheck.go).
	rejectCredentialMismatch
	numInviteRejects
)

var inviteRejectLabels = [numInviteRejects]string{
	rejectEarlyCap:       "early_cap",
	rejectShuttingDown:   "shutting_down",
	rejectLoopDetected:   "loop_detected",
	rejectNoPublicSide:   "no_public_side",
	rejectWebRTCDisabled: "webrtc_disabled",
	rejectNoTarget:       "no_target",
	rejectTooManyHops:    "too_many_hops",
	rejectMediaFailed:    "media_failed",
	rejectPortExhausted:  "port_exhausted",
	rejectUpstreamFailed: "upstream_failed",
	rejectTimeout:        "timeout",
	rejectSessionCap:     "session_cap",
	rejectInviteRate:     "invite_rate",
	rejectDraining:       "draining",

	rejectCredentialMismatch: "credential_mismatch",
}

func (r inviteReject) String() string { return inviteRejectLabels[r] }

// rejectInvite refuses an out-of-dialog INVITE with a final response and
// counts it. Every handler returns after calling it, and sipgo hands a
// retransmitted INVITE to the existing server transaction rather than to
// the handler, so one INVITE is counted once.
//
// fc is the INVITE's failure record: the same call writes its one "invite
// failed" line (invitefail.go).
func (s *Server) rejectInvite(fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction, code int, reason string, why inviteReject) {
	s.rejectInviteAs(fc, req, tx, code, reason, why, failEdge)
}

// rejectInviteAs is rejectInvite for a final that stands for a far end that
// never answered (failTimeout): same counter, a Warn line.
func (s *Server) rejectInviteAs(fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction, code int, reason string, why inviteReject, src failSource) {
	s.metrics.InviteRejected(why)
	s.inviteFailed(fc, code, reason, "", src)
	s.reject(req, tx, code, reason)
}

// drainRetryAfter is the Retry-After (seconds) of a 503 refused because the
// edge is draining or shutting down: long enough for a carrier or the switch
// to try another route, short enough to come back soon after a restart.
const drainRetryAfter = 30

// sessionCapRetryAfter is the Retry-After (seconds) of a 503 for a full
// session cap.
const sessionCapRetryAfter = 5

// capWarnEvery is the least time between two WARN lines for the same
// admission-control reason; the rest are logged at DEBUG.
const capWarnEvery = 10 * time.Second

// capWarner rate-limits the WARN for each admission-control reject reason,
// so a flood against a full cap cannot flood the log.
type capWarner struct {
	mu   sync.Mutex
	last [numInviteRejects]time.Time
}

// allow reports whether a WARN for why may be logged now.
func (w *capWarner) allow(why inviteReject) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now := time.Now(); now.Sub(w.last[why]) >= capWarnEvery {
		w.last[why] = now
		return true
	}
	return false
}

// rejectBusy refuses an out-of-dialog INVITE from an admitted peer with a
// 503 and a Retry-After, through the same counting path as rejectInvite.
func (s *Server) rejectBusy(fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction, retryAfter int, why inviteReject, msg string, args ...any) {
	args = append(args, "reason", why.String(), "retry_after", retryAfter, "sip_call_id", fsip.CallID(req))
	failLevel := slog.LevelDebug // as the WARN: a flood against a full cap stays quiet
	if s.capWarn.allow(why) {
		s.log.Warn(msg, args...)
		failLevel = slog.LevelInfo
	} else {
		s.log.Debug(msg, args...)
	}
	s.metrics.InviteRejected(why)
	s.inviteFailedAt(fc, 503, "Service Unavailable", "", failEdge, failLevel)
	res := sip.NewResponseFromRequest(req, 503, "Service Unavailable", nil)
	res.AppendHeader(sip.NewHeader("Retry-After", strconv.Itoa(retryAfter)))
	s.respond(req, tx, res)
}

// sessionLimit is the effective session cap of cfg: shield.max_sessions,
// never above what the boot rtp range can anchor, less the pairs holding
// FreeSBC's own SIP sockets (config.SessionPairs). With the shared socket both
// planes bind one address over the one range, so a call takes two pairs from
// it and the range anchors half as many calls: overload must reach the clean
// 503 here, before the allocator runs out of ports.
func (s *Server) sessionLimit(cfg *config.Config) int {
	limit := cfg.Shield.MaxSessions
	pairs := config.SessionPairs(s.boot.RTP, s.boot.Edge.Listen.UDP, int(s.privAddr.Port()), s.shared)
	if limit <= 0 || limit > pairs {
		return pairs
	}
	return limit
}

// inviteRetryAfter is the whole seconds (at least 1) until a token of rl
// is free again.
func inviteRetryAfter(rl config.RateLimit) int {
	if rl.Rate <= 0 {
		return 1
	}
	secs := int(math.Ceil(rl.Interval.Seconds() / float64(rl.Rate)))
	return max(1, secs)
}

// beginDialog opens the call's record, or refuses the INVITE. It is where
// the global admission control applies, once per out-of-dialog INVITE and
// before any media is allocated:
//
//   - 503 + Retry-After for a carrier call (carrierCall: carrier to switch,
//     or switch to carrier) while the edge is draining (drain.go), checked
//     first so a refused call takes no slot and no rate token;
//   - 503 + Retry-After once shutdown has begun, for every direction;
//   - 482 when the INVITE merges with one still in progress (RFC 3261
//     §8.2.2.2: same Call-ID and From tag as a transaction the proxy is
//     already working on);
//   - 503 + Retry-After when shield.max_sessions calls already hold a slot;
//   - 503 + Retry-After when shield.invite_rate_limit is exhausted. The
//     refused INVITE's record is ended before the response, so its slot is
//     free again by the time the peer sees the 503.
func (s *Server) beginDialog(fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction, callerPlane plane, carrierCall bool) (*dialog, bool) {
	cfg := s.store.Current()
	if carrierCall && s.drain.on() {
		s.rejectBusy(fc, req, tx, drainRetryAfter, rejectDraining, "rejecting call: draining")
		return nil, false
	}
	limit := s.sessionLimit(cfg)
	d, res := s.dialogs.begin(req, callerPlane, limit)
	switch res {
	case beginClosed:
		s.rejectBusy(fc, req, tx, drainRetryAfter, rejectShuttingDown, "rejecting call: shutting down")
		return nil, false
	case beginMerged:
		s.rejectInvite(fc, req, tx, 482, "Loop Detected", rejectLoopDetected)
		return nil, false
	case beginFull:
		s.rejectBusy(fc, req, tx, sessionCapRetryAfter, rejectSessionCap,
			"rejecting call: session cap reached", "limit", limit)
		return nil, false
	}
	if cfg.Shield.InviteRateLimit != "" {
		// Validated at load; a parse failure here would mean a snapshot
		// that skipped validation, and then no limit applies.
		if rl, err := config.ParseRateLimit(cfg.Shield.InviteRateLimit); err == nil && !s.inviteLimiter.Allow(rl) {
			d.end(endShutdown) // never confirmed: frees the slot, counts nothing
			s.rejectBusy(fc, req, tx, inviteRetryAfter(rl), rejectInviteRate,
				"rejecting call: new-INVITE rate limit reached", "limit", cfg.Shield.InviteRateLimit)
			return nil, false
		}
	}
	return d, true
}

// bridgeCancel registers the CANCEL bridge on the INVITE server transaction
// tx of the call d: when the caller's CANCEL terminates tx, the INVITE this
// call sent must be cancelled too, or the far side would keep ringing. It is
// called once per call, before the first INVITE goes out, with the cancel that
// ends the whole call (for inviteToUpstream, the whole series of attempts).
//
// The hook runs inside sipgo's transaction lock, and sipgo sends the caller
// its 487 only after the hook returns, so it does no network I/O: it marks
// the call cancelled (from now on no 2xx can confirm it) and hands the CANCEL
// to a goroutine (cancelCall). With no attempt in flight there is nothing to
// CANCEL on the wire, but the call must still stop, so the hook calls cancel.
//
// The hook captures d.hook, not d: the transaction outlives the call by its
// terminate timers, and a closure holding d would retain an ended dialog
// (dialogHook).
//
// It returns false when tx is already terminated: the CANCEL beat the
// registration, the hook will never fire, nothing has been sent yet and sipgo
// has already answered the caller, so the caller of bridgeCancel just returns.
func (s *Server) bridgeCancel(tx sip.ServerTransaction, d *dialog, fc *inviteFlow, cancel context.CancelFunc) bool {
	h := d.hook
	// The caller's own CANCEL is a normal hang-up of a ringing call: its
	// "invite failed" line is Debug and uncounted. It is written first, so
	// a far-end 487 that follows is not reported as a failure.
	ok := tx.OnCancel(func(*sip.Request) {
		s.inviteFailed(fc, 487, "Request Terminated", "", failCancel)
		if dd := h.dialog(); dd == nil || !s.cancelCall(dd, cancelByCaller) {
			cancel()
		}
	})
	if !ok {
		s.inviteFailed(fc, 487, "Request Terminated", "", failCancel)
	}
	return ok
}

// inviteToUpstream handles a call from the public side to the switch. It
// serves two kinds of caller, told apart by carrier:
//
//   - carrier == "": a registered client placing a call. Everything it
//     does starts on the switch its From user hashes to, at the switch's
//     CLIENT port (edge.switch), where the switch authenticates it.
//   - carrier != "": a carrier delivering a call (the name is its
//     edge.carriers entry, or "unknown"). The node is the hash of the
//     Request-URI user (the DID), the destination is that node's CARRIER
//     port (edge.switch_carrier_port) and never the client port, the
//     Request-URI is left alone, and the request is stamped
//     X-FreeSBC-Carrier. Carriers are exempt from the per-source early-call
//     cap; shield.carrier_rate_limit bounds them.
//
// snap is the carrier snapshot admission named the carrier from.
func (s *Server) inviteToUpstream(req *sip.Request, tx sip.ServerTransaction, src netip.AddrPort, snap *carrierSnapshot, carrier string) {
	fc := newInviteFlow(req, legSwitch, true, carrier)
	from, ok := s.publicSideFor(req)
	if !ok {
		s.rejectInvite(fc, req, tx, 488, "Not Acceptable Here", rejectNoPublicSide)
		return
	}
	body := req.Body()

	if carrier == "" {
		release, ok := s.admitEarly(s.clientIP(sip.NetworkToLower(req.Transport()), src))
		if !ok {
			s.log.Warn("rejecting call: too many unanswered calls from one source",
				"public_remote", src.String(), "limit", maxEarlyPerSource, "sip_call_id", fsip.CallID(req))
			s.rejectInvite(fc, req, tx, 503, "Service Unavailable", rejectEarlyCap)
			return
		}
		defer release()
	} else {
		s.metrics.CarrierRequest(carrier, dirInbound, req.Method.String())
	}

	// ctx is the whole-series backstop: a client CANCEL cancels the series,
	// never just the attempt in flight.
	ctx, cancel := context.WithTimeout(context.Background(), s.inviteBudget())
	defer cancel()

	// One record from here to teardown: the dialog owns the media session,
	// and end() is the single exit whether the call connects or not.
	d, ok := s.beginDialog(fc, req, tx, planePublic, carrier != "")
	if !ok {
		return
	}
	defer d.endUnlessUp()
	if carrier != "" {
		d.setCarrier(carrier)
	}
	d.setSRTP(s.legSRTPPolicy(snap, carrier, from.transport))

	// An offerless INVITE is forwarded as it is; the offer is the
	// switch's first SDP (offerless.go).
	var offer *offerResult
	var offerless func([]byte) (*offerResult, error)
	if len(body) > 0 {
		var err error
		if offer, err = s.buildUpstreamOffer(ctx, d, body, src.Addr()); err != nil {
			s.rejectInviteMedia(fc, req, tx, err)
			return
		}
	} else {
		toBrowser := isBrowserTransport(from.transport)
		offerless = func(b []byte) (*offerResult, error) { return s.buildPublicOffer(d, b, toBrowser, src.Addr()) }
	}

	// Registered ONCE, for the whole series: the client's INVITE is a single
	// server transaction across every attempt. Each attempt is tracked below,
	// but the cancel it holds is ALWAYS this series', so a CANCEL landing
	// between two attempts still ends the series through the stale entry, and
	// the loop's ctx check stops the next attempt.
	if !s.bridgeCancel(tx, d, fc, cancel) {
		return
	}
	defer d.untrack()

	cooldown := switchCooldown

	// The switch pool, taken once: the dial order below and every node it
	// names come from this one pool, so a reload during the series cannot
	// leave an attempt without a destination: a node it removed stays
	// retiring, and trusted, for at least switchRetireGrace after the swap,
	// which is the series' own backstop (inviteTimeout), started before it.
	pool := s.switches()

	// A carrier's call to a registration's Contact names the registering
	// node and carries the switch's own Contact back: it goes to that node
	// only, with that Contact as the Request-URI (carrierreg.go).
	var pinned carrierBinding
	isPinned := false
	resp := respToClient
	if carrier != "" {
		pinned, isPinned = s.carrierRURI(pool, req, carrier)
		resp = respToCarrier
	}

	// Cooled nodes are at the tail: a switch that just failed is only dialed
	// once its alternatives have been tried.
	hashUser := hashUserFor(req)
	if carrier != "" {
		hashUser = carrierHashUser(req)
	}
	order := s.upstreamOrder(pool, hashUser)
	if isPinned {
		order = []string{pinned.node}
	}
	for attempt, name := range order {
		if ctx.Err() != nil {
			break // the caller is gone (or the backstop fired) mid-series
		}
		// name is a live node of pool: from its dial order, or the pinned
		// node carrierRURI found live in it.
		entry := pool.nodes[name]

		// Every attempt re-forwards the ORIGINAL request (prepareForward
		// clones it): a fresh Via branch and Record-Route pair per attempt,
		// same Call-ID/CSeq/From/To, because it is one dialog the client is
		// still waiting on.
		dest := entry.host
		if carrier != "" {
			dest = entry.carrierAddr().String()
		}
		out, err := s.prepareForward(req, from, s.topo.private, dest, true)
		if err != nil {
			s.rejectInvite(fc, req, tx, 483, "Too Many Hops", rejectTooManyHops)
			return
		}
		if carrier != "" {
			out.AppendHeader(sip.NewHeader(carrierHeader, carrier))
		}
		if isPinned {
			out.Recipient = pinned.contact
		}
		// The client's Contact must not reach FreeSWITCH: it names the
		// client's own address (or, for a browser, an unreachable .invalid
		// host), and FreeSWITCH would send in-dialog requests straight to it,
		// bypassing the SBC entirely.
		fsip.SetContact(out, s.topo.private.uri())
		if offer != nil {
			fsip.SetSDPBody(out, offer.sdp)
		} else {
			stripBody(out)
		}

		s.log.Info("proxying INVITE upstream",
			"sip_call_id", fsip.CallID(req), "direction", "public->private",
			"transport", from.transport, "public_remote", src.String(),
			"carrier", carrier, "upstream", name, "dest", dest, "attempt", attempt+1,
			"offerless", offer == nil)

		// Tracked BEFORE the INVITE is sent, so no CANCEL can land between
		// the two.
		a := &inviteAttempt{req: out, cancel: cancel}
		if !d.track(a) {
			break // the caller cancelled before this attempt started
		}
		// Started on ctx, the series context: the client transaction must
		// outlive the attempt so its CANCEL and its retransmissions are
		// still matched.
		releaseProv := s.prov.register(out)
		clTx, err := s.clientTx(ctx, out)
		if err != nil {
			releaseProv()
			s.log.Warn("forward INVITE upstream", "err", err, "sip_call_id", fsip.CallID(req),
				"upstream", name, "attempt", attempt+1)
			if ctx.Err() != nil {
				break // the caller is gone; nothing left to do
			}
			// The INVITE never got out: let the next node try.
			s.upstreamCooldown.Penalize(name, cooldown)
			continue
		}
		fc.markSent()
		if d.markSent(a) {
			// A CANCEL took the attempt while the INVITE was being sent: it
			// could not go out ahead of the INVITE, so it goes out now.
			go s.sendCancel(a)
		}

		// In-dialog traffic rides the WINNING switch: directionFor sends the
		// client's ACKs and BYEs to calleeRemote.
		l := &inviteLeg{req: req, tx: tx, out: out, clTx: clTx, d: d, fc: fc, offer: offer, offerless: offerless,
			near: from, far: s.topo.private, callee: calleeUpstream,
			calleeRemote: dest, transport: from.transport, resp: resp}
		r := s.pumpInvite(ctx, l)
		releaseProv()

		if r.final != nil {
			// ANY final response ends the series; pumpInvite has already
			// relayed it. A 486 is the callee's own judgement and must never be
			// retried on another switch.
			s.upstreamCooldown.Recover(name)
			return
		}
		if r.finalised {
			return // the pump answered the client itself (488)
		}
		responded := r.responded
		// No final response. Retry another node ONLY when this one produced
		// nothing at all AND the attempt failed at the transport level. The
		// `!responded` half is an invariant, not a heuristic: a node that
		// answered had its answer negotiated and its media relay started by
		// pumpInvite, and a second attempt would apply a second answer and
		// start the relay twice. A transaction that ended without a transport
		// error (the shared budget, a node that went quiet) is not something
		// another node fixes either.
		if responded || clTx.Err() == nil {
			break
		}
		if ctx.Err() != nil {
			break // the caller is gone; nothing left to try
		}
		s.upstreamCooldown.Penalize(name, cooldown)
		s.log.Warn("upstream INVITE unanswered; entering cooldown",
			"upstream", name, "cooldown", cooldown.String(), "sip_call_id", fsip.CallID(req))
	}

	// Every node failed and nothing was relayed.
	s.giveUp(ctx, d, fc, req, tx, 503, "Service Unavailable")
}

// giveUp sends the one final response a caller is owed when its INVITE
// ended without one being relayed: nothing when its own CANCEL already got
// it a 487 from sipgo; 408 when the backstop expired (RFC 3261 §16.7 step
// 6, §16.8); 487 when an orphan CANCEL ended it; the path's own status
// otherwise.
func (s *Server) giveUp(ctx context.Context, d *dialog, fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction,
	code int, reason string) {
	switch {
	case d.callerCancelled():
		s.inviteFailed(fc, 487, "Request Terminated", "", failCancel)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		s.rejectInviteAs(fc, req, tx, 408, "Request Timeout", rejectTimeout, failTimeout)
	case ctx.Err() != nil || d.wasCancelled():
		s.inviteFailed(fc, 487, "Request Terminated", "", failCancel)
		s.reject(req, tx, 487, "Request Terminated")
	default:
		// No final response from the far end: a transaction timeout or a
		// transport failure, whatever status stands in for it.
		s.rejectInviteAs(fc, req, tx, code, reason, rejectUpstreamFailed, failTimeout)
	}
}

// admitEarly counts a new unanswered call from a public source, refusing
// it when the source already has maxEarlyPerSource in flight. release
// uncounts it, and runs when the INVITE handler returns: by then the call
// is either up or gone.
func (s *Server) admitEarly(src netip.Addr) (release func(), ok bool) {
	s.earlyMu.Lock()
	defer s.earlyMu.Unlock()
	if s.early[src] >= maxEarlyPerSource {
		return nil, false
	}
	s.early[src]++
	return func() {
		s.earlyMu.Lock()
		defer s.earlyMu.Unlock()
		if s.early[src]--; s.early[src] <= 0 {
			delete(s.early, src)
		}
	}, true
}

// hashUserFor derives the hashing identity of a request: the From user
// part, else the To user, else the Call-ID. From is the caller's own
// identity, so a user's calls land on the switch its REGISTER landed on
// (aorOf hashes the same user for a REGISTER) with no shared state.
func hashUserFor(req *sip.Request) string {
	if f := req.From(); f != nil && f.Address.User != "" {
		return f.Address.User
	}
	if t := req.To(); t != nil && t.Address.User != "" {
		return t.Address.User
	}
	return fsip.CallID(req)
}

// inviteToClient handles a call FreeSWITCH is placing to a registered
// client.
func (s *Server) inviteToClient(req *sip.Request, tx sip.ServerTransaction) {
	fc := newInviteFlow(req, legClient, false, "")
	binding, ok := s.bindingForRequest(req)
	if !ok {
		// Nothing registered under that contact any more: 404 lets FreeSWITCH
		// fail over or play a treatment, rather than ringing into nothing.
		s.rejectInvite(fc, req, tx, 404, "Not Found", rejectNoTarget)
		return
	}
	dest := binding.Source.String()
	to, ok := s.topo.publicSide(binding.Transport)
	if !ok {
		// A registered client FreeSBC cannot reach is 480: the endpoint is
		// gone, not the service.
		s.rejectInvite(fc, req, tx, 480, "Temporarily Unavailable", rejectNoPublicSide)
		return
	}
	body := req.Body()
	// A client registered over ws or wss is a browser: it accepts only a
	// DTLS-SRTP offer, and without edge.listen.ws or edge.listen.wss there is
	// no DTLS identity to build one with. Plain RTP would only ring the browser
	// into a failure it reports as an opaque 480, so refuse here, loudly.
	toBrowser := isBrowserTransport(binding.Transport)
	if toBrowser && !s.webrtcEnabled {
		s.log.Warn("rejecting call to WebSocket client: WebRTC is not enabled, so no DTLS-SRTP offer can be built",
			"sip_call_id", fsip.CallID(req), "aor", binding.AOR, "transport", binding.Transport)
		s.rejectInvite(fc, req, tx, 488, "Not Acceptable Here", rejectWebRTCDisabled)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.inviteBudget())
	defer cancel()

	d, ok := s.beginDialog(fc, req, tx, planePrivate, false)
	if !ok {
		return
	}
	defer d.endUnlessUp()
	d.setSRTP(s.legSRTPPolicy(nil, "", binding.Transport))

	// An offerless INVITE is forwarded as it is; the offer is the
	// client's first SDP (offerless.go).
	var offer *offerResult
	var offerless func([]byte) (*offerResult, error)
	if len(body) > 0 {
		var err error
		if offer, err = s.buildPublicOffer(d, body, toBrowser, netip.Addr{}); err != nil {
			s.rejectInviteMedia(fc, req, tx, err)
			return
		}
	} else {
		src := binding.Source.Addr()
		offerless = func(b []byte) (*offerResult, error) { return s.buildUpstreamOffer(ctx, d, b, src) }
	}

	out, err := s.prepareForwardFor(req, s.topo.private, to, dest, true, hideClient)
	if err != nil {
		s.rejectInvite(fc, req, tx, 483, "Too Many Hops", rejectTooManyHops)
		return
	}
	// The Request-URI FreeSWITCH used names FreeSBC's own contact.
	out.Recipient = clientRequestURI(binding)
	fsip.SetContact(out, to.uri())
	if offer != nil {
		fsip.SetSDPBody(out, offer.sdp)
	} else {
		stripBody(out)
	}

	s.log.Info("proxying INVITE to client",
		"sip_call_id", fsip.CallID(req), "direction", "private->public",
		"transport", binding.Transport, "aor", binding.AOR,
		"public_remote", dest,
		"offerless", offer == nil)

	if !s.bridgeCancel(tx, d, fc, cancel) {
		return
	}
	a := &inviteAttempt{req: out, cancel: cancel}
	if !d.track(a) {
		return // cancelled before the INVITE went out
	}
	defer d.untrack()

	releaseProv := s.prov.register(out)
	defer releaseProv()
	clTx, err := s.clientTx(ctx, out)
	if err != nil {
		s.log.Warn("forward INVITE to client", "err", err, "aor", binding.AOR)
		s.giveUp(ctx, d, fc, req, tx, 480, "Temporarily Unavailable")
		return
	}
	fc.markSent()
	if d.markSent(a) {
		go s.sendCancel(a)
	}

	l := &inviteLeg{req: req, tx: tx, out: out, clTx: clTx, d: d, fc: fc, offer: offer, offerless: offerless,
		near: s.topo.private, far: to, callee: calleeClient,
		calleeRemote: dest, transport: binding.Transport, fromPrivate: true, resp: respToSwitch}
	if r := s.pumpInvite(ctx, l); !r.finalised {
		// The client never gave a final response: its INVITE timed out
		// (Timer B), its transport failed, or the backstop expired. The
		// proxy owes FreeSWITCH a final either way (RFC 3261 §16.7 step 6).
		code, reason := 480, "Temporarily Unavailable"
		if errors.Is(clTx.Err(), sip.ErrTransactionTimeout) {
			code, reason = 408, "Request Timeout"
		}
		s.giveUp(ctx, d, fc, req, tx, code, reason)
	}
}

// publicSideFor returns the public side matching a request's transport.
func (s *Server) publicSideFor(req *sip.Request) (side, bool) {
	return s.topo.publicSide(sip.NetworkToLower(req.Transport()))
}

// bindingForRequest finds the binding an inbound request is addressed to by
// the opaque token FreeSBC put in the registered Contact, taken from the
// Request-URI (or from the topmost Route, where a strict-routing element may
// have moved it). There is no address-of-record fallback.
func (s *Server) bindingForRequest(req *sip.Request) (Binding, bool) {
	if tok, ok := tokenOf(req.Recipient); ok {
		if b, found := s.loc.ByToken(tok); found {
			return b, true
		}
	}
	if r := s.firstForeignRoute(req); r != nil {
		if tok, ok := tokenOf(r.Address); ok {
			if b, found := s.loc.ByToken(tok); found {
				return b, true
			}
		}
	}
	return Binding{}, false
}

func tokenOf(u sip.Uri) (string, bool) {
	if u.UriParams == nil {
		return "", false
	}
	v, ok := u.UriParams.Get(contactTokenParam)
	if !ok || v == "" || len(v) > 64 {
		return "", false
	}
	return v, true
}

// clientRequestURI builds the Request-URI a client should see: its own
// address-of-record user at the address and transport it registered from.
func clientRequestURI(b Binding) sip.Uri {
	host := b.Source.Addr().String()
	port := int(b.Source.Port())
	params := sip.NewParams()
	if b.Transport != "udp" {
		params.Add("transport", b.Transport)
	}
	return sip.Uri{User: b.User, Host: host, Port: port, UriParams: params}
}

// rejectMedia maps a media-setup failure to its SIP status and refuses req.
func (s *Server) rejectMedia(req *sip.Request, tx sip.ServerTransaction, err error) (code int, reason string) {
	code, reason = 488, "Not Acceptable Here"
	switch {
	case errors.Is(err, errNoUsableCodec), errors.Is(err, errRenumbered), errors.Is(err, errSDES):
		s.log.Info("rejecting call: media not negotiable", "err", err, "sip_call_id", fsip.CallID(req))
	case errors.Is(err, errShuttingDown):
		code, reason = 503, "Service Unavailable"
	case errors.Is(err, media.ErrPortsExhausted):
		s.metrics.PortAllocationFailed()
		s.log.Error("rejecting call: media ports exhausted", "err", err, "sip_call_id", fsip.CallID(req))
		code, reason = 503, "Service Unavailable"
	default:
		s.log.Warn("rejecting call: media setup failed", "err", err, "sip_call_id", fsip.CallID(req))
	}
	s.reject(req, tx, code, reason)
	return code, reason
}

// rejectInviteMedia is rejectMedia for an out-of-dialog INVITE: it also
// counts the refusal.
func (s *Server) rejectInviteMedia(fc *inviteFlow, req *sip.Request, tx sip.ServerTransaction, err error) {
	switch {
	case errors.Is(err, errShuttingDown):
		s.metrics.InviteRejected(rejectShuttingDown)
	case errors.Is(err, media.ErrPortsExhausted):
		s.metrics.InviteRejected(rejectPortExhausted)
	default:
		s.metrics.InviteRejected(rejectMediaFailed)
	}
	code, reason := s.rejectMedia(req, tx, err)
	s.inviteFailed(fc, code, reason, "", failEdge)
}

// isInDialog reports whether a request belongs to an established dialog,
// which RFC 3261 §12.2 identifies by the presence of a To tag.
func isInDialog(req *sip.Request) bool { return fsip.ToTag(req) != "" }
