package edge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
	"github.com/freesbc/freesbc/internal/sip/sdp"
)

// onReInvite proxies an in-dialog INVITE — a hold or unhold from a client,
// a session-timer refresh from FreeSWITCH, a codec change from either.
//
// The body MUST be rewritten. Forwarding it unchanged would hand each side
// the other's media address mid-call and, for a browser, hand FreeSWITCH its
// ICE candidates and DTLS fingerprint. Nothing is re-allocated: the session
// keeps its ports and, for a WebRTC leg, its ICE and DTLS state, so a
// renegotiation never interrupts media.
func (s *Server) onReInvite(req *sip.Request, tx sip.ServerTransaction, onPrivate bool) {
	snap := s.carriers.snapshot() // once per request
	from, to, dest, d, ok := s.directionFor(snap, req, onPrivate)
	if !ok || d == nil || d.session() == nil {
		// No confirmed dialog with these tags, or no anchored session to
		// renegotiate against. Forwarding the body as it is would leak it.
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	// On stream transports sipgo terminates the server transaction as soon as
	// this handler returns. Record any non-2xx outcome before returning so a
	// late hop-by-hop ACK (RFC 3261 §17.1.1.3) that misses the transaction is
	// absorbed in onAck instead of being forwarded to the far end.
	if sip.NetworkToLower(req.Transport()) != "udp" {
		cseq := fsip.CSeqNumber(req)
		branch := topViaBranch(req)
		defer func() {
			ft, _ := tx.(*finalTracker)
			if ft == nil || ft.status() < 200 || ft.status() >= 300 {
				d.noteRefusedReInvite(from.plane, cseq, branch)
			}
		}()
	}
	d.noteCSeq(req)
	body := req.Body()
	offerless := len(body) == 0
	if !d.beginReInviteOffer() {
		// An UPDATE offer, or an answer owed in an ACK, is pending in this
		// dialog (RFC 3311 §5.2).
		s.reject(req, tx, 491, "Request Pending")
		return
	}
	// The offer slot is freed before the final goes out, relayed or
	// generated: the requester may send its next offer the moment it has
	// it. When this re-INVITE's 2xx carries an offer the slot is held until
	// the ACK instead, and released with it (owedAnswer.release). Only the
	// handler goroutine touches slotHeld.
	slotHeld := true
	freeSlot := func() {
		if slotHeld {
			slotHeld = false
			d.endReInviteOffer()
		}
	}
	defer freeSlot()
	cancelled, ok := watchReInviteCancel(tx)
	if !ok {
		// The CANCEL beat the registration: sipgo has answered the requester
		// and nothing has been forwarded.
		return
	}
	var reOffer []byte
	var parsed *sdp.Session
	if !offerless {
		var err error
		if reOffer, parsed, err = s.rebuildInDialogOffer(d, nil, body, to.plane); err != nil {
			freeSlot()
			code, reason := s.mediaRefusal(req, err)
			s.refuseReInvite(req, tx, cancelled, code, reason)
			return
		}
	}
	hide, resp := s.hideLeg(snap, req, d, from, to)
	out, err := s.prepareForwardFor(req, from, to, dest, false, hide)
	if err != nil {
		freeSlot()
		s.refuseReInvite(req, tx, cancelled, 483, "Too Many Hops")
		return
	}
	s.noteOutbound(req, d, hide)
	s.restoreToSwitch(out, from, to, d)
	s.retargetInDialog(req, out, to, d)
	if !onPrivate {
		s.stampCarrier(snap, out, req, d)
	}
	fsip.SetContact(out, to.uri())
	if offerless {
		stripBody(out)
	} else {
		fsip.SetSDPBody(out, reOffer)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.inviteBudget())
	defer cancel()

	if cancelled.hit() {
		return // before anything was sent, so there is nothing to CANCEL
	}
	// A CANCEL from here on is acted on in the loop below, once the
	// re-INVITE is on the wire.
	clTx, err := s.clientTx(ctx, out)
	if err != nil {
		s.log.Debug("forward re-INVITE", "err", err, "sip_call_id", fsip.CallID(req))
		freeSlot()
		s.refuseReInvite(req, tx, cancelled, 503, "Service Unavailable")
		return
	}

	// The answer built for THIS transaction, never for a re-INVITE crossing it
	// from the other side (glare), and the answer as the far end sent it. A 200
	// restating the answer an earlier provisional carried gets the same body.
	var answer []byte
	var farAnswer *sdp.Session
	// The relayed 2xx, for its retransmissions: as with the initial INVITE
	// the client transaction is kept until Timer M, and each retransmitted
	// 2xx is relayed again (RFC 3261 §13.3.1.4).
	var mu sync.Mutex
	var okOut *sip.Response
	refused := false
	clTx.OnRetransmission(func(res *sip.Response) {
		mu.Lock()
		ok, again := okOut, refused
		mu.Unlock()
		if again {
			// A 2xx FreeSBC ACKed itself and did not relay (one it could
			// not anchor, or one to an abandoned re-INVITE), retransmitted:
			// its ACK was lost, so send it again.
			go s.ack2xx(res, to)
			return
		}
		if ok == nil || fsip.ToTag(res) != fsip.ToTag(ok) {
			return
		}
		out := ok.Clone()
		out.SetDestination(req.Source())
		s.metrics.ResponseOut(out.StatusCode)
		_ = tx.Respond(out)
	})
	finalised := false
	defer func() {
		if !finalised {
			clTx.Terminate()
		}
	}()
	// A 2xx the requester never gets is ACKed here, and so is each
	// retransmission of it.
	markRefused := func() {
		mu.Lock()
		refused = true
		mu.Unlock()
	}
	ackOnly := func(res *sip.Response) {
		finalised = true
		markRefused()
		s.ack2xx(res, to)
	}
	// What a 2xx puts in place before it goes out, undone when the CANCEL
	// turns out to have beaten it.
	var owed *owedAnswer
	var move *mediaMove

	responses := clTx.Responses()
	for {
		select {
		case res, ok := <-responses:
			if !ok {
				// Unreachable, as in pumpInvite.
				responses = nil
				continue
			}
			if !fsip.Forwardable(res) {
				continue
			}
			is2xx := res.StatusCode/100 == 2
			if cancelled.hit() {
				// The requester has its 487: nothing more is relayed or
				// applied, and a final leaves nothing to CANCEL.
				if is2xx {
					ackOnly(res)
				}
				if res.StatusCode >= 200 {
					return
				}
				continue
			}
			err := s.relayResponseHide(req, out, tx, res, resp, beforeFinal(func(relayed *sip.Response) error {
				fsip.SetContact(relayed, from.uri())
				if offerless {
					// The far end's offer in the 2xx is rebuilt for the
					// requester; any other body (an unreliable 18x) is not
					// an offer it can answer and is dropped. The answer is
					// owed from here, and nothing moves until the ACK.
					if !is2xx || len(res.Body()) == 0 {
						stripBody(relayed)
						if is2xx {
							mu.Lock()
							okOut = relayed.Clone()
							mu.Unlock()
						}
						return nil
					}
					if answer == nil {
						offerBody, offerParsed, err := s.rebuildInDialogOffer(d, nil, res.Body(), from.plane)
						if err != nil {
							return err
						}
						answer = offerBody
						owed = &owedAnswer{offer: offerParsed, offerer: to.plane, answerer: from.plane,
							cseq: fsip.CSeqNumber(req), release: d.hook.endReInviteOffer}
						d.setOwed(owed)
						slotHeld = false // the owed answer releases it
					}
					fsip.SetSDPBody(relayed, answer)
					mu.Lock()
					okOut = relayed.Clone()
					mu.Unlock()
					return nil
				}
				if res.StatusCode >= 300 || provisionalNonSDP(res) {
					// A refusal, or a 1xx whose Content-Type is present and is
					// not application/sdp, carries no answer to negotiate; drop
					// the body and keep its status. A 1xx with a body and no
					// Content-Type still goes to negotiation.
					if len(relayed.Body()) > 0 {
						stripBody(relayed)
					}
					return nil
				}
				if len(res.Body()) > 0 && answer == nil {
					reAnswer, parsedAnswer, err := s.rebuildInDialogAnswer(d, nil, parsed, res.Body(), from.plane)
					if err != nil {
						return err
					}
					answer, farAnswer = reAnswer, parsedAnswer
				}
				if len(res.Body()) > 0 {
					fsip.SetSDPBody(relayed, answer)
				}
				if is2xx {
					// The offer/answer exchange is complete: whichever side
					// moved its media, the anchor follows (RFC 3264
					// §8.3.1-8.3.2) as soon as this 2xx is known to have
					// gone out.
					move = &mediaMove{offerer: from.plane, offer: parsed, answerer: to.plane, answer: farAnswer, cancelled: cancelled}
					s.stageMove(d, move)
					mu.Lock()
					okOut = relayed.Clone()
					mu.Unlock()
				}
				return nil
			}, freeSlot))
			switch {
			case errors.Is(err, errResponseDropped):
				s.log.Debug("dropping unroutable re-INVITE response", "code", res.StatusCode, "sip_call_id", fsip.CallID(req))
				continue
			case err != nil && res.StatusCode < 200:
				// A provisional leaves the forwarded re-INVITE open at the
				// far end, so it is CANCELled (RFC 3261 §16.7 step 10) as at
				// the backstop below, whichever final the requester got. The
				// slot stays taken until abandonReInvite returns.
				s.log.Warn("re-INVITE media negotiation failed", "err", err, "sip_call_id", fsip.CallID(req))
				finalised = true
				s.refuseReInvite(req, tx, cancelled, 488, "Not Acceptable Here")
				s.abandonReInvite(out, clTx, to, markRefused)
				return
			case err != nil:
				s.log.Warn("re-INVITE media negotiation failed", "err", err, "sip_call_id", fsip.CallID(req))
				freeSlot()
				if !s.refuseReInvite(req, tx, cancelled, 488, "Not Acceptable Here") {
					// The CANCEL won: the call goes on as it was.
					if !is2xx {
						// The CANCEL case below takes over. The far end still
						// has the offer, so the slot freed for the 488 is
						// taken back, unless an UPDATE offer got in first.
						slotHeld = d.beginReInviteOffer()
						continue
					}
					ackOnly(res)
					return
				}
				if is2xx {
					// The far end accepted a session FreeSBC cannot anchor.
					// Its 2xx must still be ACKed (RFC 3261 §13.3.1.4) or it
					// retransmits and then drops the call; and the two ends
					// now disagree about the session, so the call is ended on
					// both sides.
					ackOnly(res)
					if d.end(endReinviteRefused) {
						s.byeBothEnds(d, endReinviteRefused)
					}
				}
				return
			}
			if res.StatusCode >= 200 {
				finalised = is2xx
				// tx.Respond has returned, so a CANCEL that beat this final
				// has run its hook, and a later one never will: this answer
				// does not change any more.
				if move != nil {
					s.settleMove(d, move)
				}
				if is2xx && cancelled.hit() {
					ackOnly(res)
					if owed != nil && d.abandonOwed(owed) {
						owed.finish()
					}
					return
				}
				if is2xx {
					s.armOwedTimer(d)
				}
				return
			}
		case <-clTx.Done():
			freeSlot()
			s.refuseReInvite(req, tx, cancelled, 408, "Request Timeout")
			return
		case <-cancelled.fired:
			// The requester's CANCEL: sipgo answers it and the 487, and the
			// rest is as at the backstop below.
			finalised = true
			s.abandonReInvite(out, clTx, to, markRefused)
			return
		case <-ctx.Done():
			// The backstop expired with only provisionals seen. sipgo uses
			// ctx only to send, so the client transaction is still live. It
			// is abandonReInvite's from here: the deferred Terminate must not
			// cut short its wait for a 2xx that crossed the CANCEL. The far
			// end still has the offer until the CANCEL takes effect, so the
			// slot stays taken until abandonReInvite returns.
			finalised = true
			s.refuseReInvite(req, tx, cancelled, 408, "Request Timeout")
			s.abandonReInvite(out, clTx, to, markRefused)
			return
		}
	}
}

// reInviteCancel is the requester's CANCEL of one re-INVITE. sipgo runs its
// OnCancel hook only while no final has gone out on the transaction, and then
// answers 487 itself; both are decided under the transaction's lock, which
// Respond takes too. So once Respond has returned for a final, hit says for
// good which of the two the requester got.
type reInviteCancel struct {
	fired chan struct{}
	once  sync.Once
}

func (c *reInviteCancel) hit() bool {
	select {
	case <-c.fired:
		return true
	default:
		return false
	}
}

// watchReInviteCancel registers the CANCEL hook on a re-INVITE's server
// transaction. It returns false when the transaction is already cancelled or
// gone, and nothing may be forwarded for it.
//
// The hook runs under sipgo's transaction lock, so it only records the CANCEL;
// onReInvite acts on it. It lives as long as the transaction, so it captures
// nothing of the dialog (dialogHook).
func watchReInviteCancel(tx sip.ServerTransaction) (*reInviteCancel, bool) {
	c := &reInviteCancel{fired: make(chan struct{})}
	ft, _ := tx.(*finalTracker)
	ok := tx.OnCancel(func(*sip.Request) {
		// fired first: once noteCancelled has run, finalTracker.Respond returns
		// without taking sipgo's lock, so it no longer waits for this hook,
		// and hit must already be true by then.
		c.once.Do(func() { close(c.fired) })
		if ft != nil {
			ft.noteCancelled()
		}
	})
	return c, ok
}

// refuseReInvite answers a re-INVITE with a final of FreeSBC's own and
// reports whether it went out: after the requester's CANCEL sipgo's 487 is its
// only final, and nothing is sent or counted.
func (s *Server) refuseReInvite(req *sip.Request, tx sip.ServerTransaction, c *reInviteCancel, code int, reason string) bool {
	if c.hit() {
		return false
	}
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	res.SetDestination(req.Source())
	err := tx.Respond(res)
	if c.hit() {
		return false // the CANCEL came first after all
	}
	s.metrics.ResponseOut(code)
	if err != nil {
		s.log.Debug("respond", "err", err, "code", code, "sip_call_id", fsip.CallID(req))
	}
	return true
}

// abandonReInvite CANCELs the forwarded re-INVITE (RFC 3261 §16.7 step 10,
// §16.8) of a requester that CANCELled its own, whose backstop expired or that
// was refused over an unusable provisional answer, and that has had its final.
// Left alone, the far end would keep an open INVITE transaction and
// refuse every later re-INVITE (§14.2). The CANCEL is built from out, the
// request as it went on the wire, so it carries the same hidden identity
// (hide.go). The transaction is kept for the final the CANCEL provokes
// (lingerForFinal). The dialog itself is live, so a 2xx that crossed the CANCEL
// is only ACKed, never BYEd; acked runs first, so the relay's retransmission
// hook re-ACKs it too.
func (s *Server) abandonReInvite(out *sip.Request, clTx sip.ClientTransaction, to side, acked func()) {
	s.sendCancel(&inviteAttempt{req: out, cancel: func() {}})
	s.lingerForFinal(clTx, func(res *sip.Response) {
		acked()
		s.ack2xx(res, to)
	})
}

// applyReInvite points the anchored media at whatever a completed
// re-INVITE moved: the offerer's side at the address its offer signalled,
// the answerer's side at its answer's. A side whose address is unchanged
// (a hold, a session-timer refresh) is left alone, and a side that
// signalled no usable address (port 0, or the RFC 2543 hold address
// 0.0.0.0) keeps the one it had. A move still staged was agreed on earlier and
// goes first.
func (s *Server) applyReInvite(d *dialog, offerer plane, offer *sdp.Session, answerer plane, answer *sdp.Session) {
	d.moveMu.Lock()
	defer d.moveMu.Unlock()
	s.flushMoveLocked(d)
	s.moveMedia(d, offerer, offer, answerer, answer)
}

// mediaMove is the exchange a re-INVITE's 2xx completed, held back until it
// is known whether that 2xx or the 487 to the requester's CANCEL went out.
// Holding it, rather than a lock, lets the requester's next offer be handled
// while the 2xx is still being sent.
type mediaMove struct {
	offerer, answerer plane
	offer, answer     *sdp.Session
	cancelled         *reInviteCancel
}

// stageMove records m just before its 2xx is sent.
func (s *Server) stageMove(d *dialog, m *mediaMove) {
	d.moveMu.Lock()
	defer d.moveMu.Unlock()
	s.flushMoveLocked(d)
	d.staged = m
}

// settleMove applies m after its 2xx was sent, or drops it when the CANCEL
// won. A later exchange that completed meanwhile has already done so.
func (s *Server) settleMove(d *dialog, m *mediaMove) {
	d.moveMu.Lock()
	defer d.moveMu.Unlock()
	if d.staged == m {
		s.flushMoveLocked(d)
	}
}

func (s *Server) flushMoveLocked(d *dialog) {
	m := d.staged
	d.staged = nil
	if m != nil && !m.cancelled.hit() {
		s.moveMedia(d, m.offerer, m.offer, m.answerer, m.answer)
	}
}

func (s *Server) moveMedia(d *dialog, offerer plane, offer *sdp.Session, answerer plane, answer *sdp.Session) {
	sess := d.session()
	for _, x := range []struct {
		p    plane
		body *sdp.Session
	}{{offerer, offer}, {answerer, answer}} {
		if x.body == nil {
			continue
		}
		if remote, rtcp := signalledMedia(x.body); remote.IsValid() {
			s.pointMedia(sess, x.p, remote, rtcp)
		}
	}
	// Also for a side the loop skipped: 0.0.0.0 is a hold.
	d.noteTalk(offerer, offer, answerer, answer)
}

// signalledMedia is the RTP address body signals and its explicit RTCP
// address, if any. Both are invalid when it signals no usable address: port
// 0, or the hold address 0.0.0.0.
func signalledMedia(body *sdp.Session) (remote, rtcp netip.AddrPort) {
	a := body.Audio
	if !a.Address.IsValid() || a.Address.IsUnspecified() || a.Port <= 0 {
		return remote, rtcp
	}
	if a.RTCPPort > 0 {
		rtcp = netip.AddrPortFrom(a.Address, uint16(a.RTCPPort))
	}
	return netip.AddrPortFrom(a.Address, uint16(a.Port)), rtcp
}

func topViaBranch(req *sip.Request) string {
	if v := req.Via(); v != nil && v.Params != nil {
		if b, ok := v.Params.Get("branch"); ok {
			return b
		}
	}
	return ""
}

// onAck forwards an ACK. A 2xx ACK is a separate end-to-end transaction
// (RFC 3261 §13.2.2.4) and must be sent statelessly; sipgo refuses an ACK in
// TransactionRequest.
func (s *Server) onAck(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	snap := s.carriers.snapshot() // once per request
	from, to, dest, d, ok := s.directionFor(snap, req, in.private())
	if !ok {
		return // nothing to forward it to; an ACK gets no response
	}
	if d != nil && sip.NetworkToLower(req.Transport()) != "udp" &&
		d.isRefusedReInviteAck(from.plane, fsip.CSeqNumber(req), topViaBranch(req)) {
		s.log.Debug("late ACK to a non-2xx re-INVITE absorbed",
			"sip_call_id", fsip.CallID(req), "cseq", fsip.CSeqNumber(req))
		return
	}
	hide, _ := s.hideLeg(snap, req, d, from, to)
	out, err := s.prepareForwardFor(req, from, to, dest, false, hide)
	if err != nil {
		return
	}
	s.noteOutbound(req, d, hide)
	s.restoreToSwitch(out, from, to, d)
	s.retargetInDialog(req, out, to, d)
	if d == nil && !in.private() {
		s.restoreCarrierRURI(snap, req, out)
	}
	if !in.private() {
		s.stampCarrier(snap, out, req, d)
	}
	// The ACK carries a body only as the answer to an offer FreeSBC owes
	// the far end (offerless.go); that body is rebuilt, never passed on.
	// Any other body is dropped. An ACK cannot be refused, so when the owed
	// answer is missing or unusable it is forwarded without one and the
	// call is ended on both sides.
	answerFailed := false
	var owed *owedAnswer
	if d != nil {
		d.ackMu.Lock()
		defer d.ackMu.Unlock()
		d.clearAck(from.plane, fsip.CSeqNumber(req))
		owed = d.takeOwed(from.plane, fsip.CSeqNumber(req))
	}
	if owed != nil {
		body, err := s.answerFromACK(d, owed, req.Body())
		if err != nil {
			s.log.Warn("answer to a delayed offer unusable; ending the call", "err", err, "sip_call_id", fsip.CallID(req))
			stripBody(out)
			answerFailed = true
		} else {
			fsip.SetSDPBody(out, body)
			d.setAckAnswer(from.plane, owed.cseq, body)
		}
		owed.finish()
	} else {
		var again []byte
		if d != nil {
			again = d.ackAnswerFor(from.plane, fsip.CSeqNumber(req))
		}
		switch {
		case again != nil:
			fsip.SetSDPBody(out, again)
		case len(out.Body()) > 0:
			stripBody(out)
		}
	}
	if err := s.writeRequest(out); err != nil {
		s.log.Debug("forward ACK", "err", err, "sip_call_id", fsip.CallID(req))
	}
	if answerFailed && d.end(endAnswerUnusable) {
		s.byeBothEnds(d, endAnswerUnusable)
	}
}

// onCancel handles a CANCEL that sipgo did not already match to a live
// INVITE server transaction. When it DID match, sipgo answers 200 and
// terminates the INVITE itself, which fires the OnCancel hook that
// cancels our upstream leg — so this path only sees an orphan.
func (s *Server) onCancel(req *sip.Request, tx sip.ServerTransaction, _ inbound) {
	if d, ok := s.dialogs.early(fsip.CallID(req), fsip.FromTag(req), fsip.CSeqNumber(req)); ok && s.cancelCall(d, cancelOrphan) {
		s.respond(req, tx, sip.NewResponseFromRequest(req, 200, "OK", nil))
		return
	}
	// RFC 3261 §9.2: a CANCEL matching no transaction is answered 481. A 200
	// would tell the sender its request was cancelled when nothing was.
	s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
}

// onInDialog forwards BYE, INFO, NOTIFY, REFER, MESSAGE, PRACK and UPDATE
// (MESSAGE also out of dialog from the switch). Direction is decided by the
// dialog the request's tags name. A BYE also tears the media session down, but
// only of the dialog it names, and only once its far end has agreed the dialog
// is over. How each method is matched and refused: docs/design.md §7.8, §7.8a.
func (s *Server) onInDialog(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	snap := s.carriers.snapshot() // once per request
	if req.Method == sip.NOTIFY && fsip.ToTag(req) == "" && !in.private() {
		s.reject(req, tx, 481, "Subscription Does Not Exist")
		return
	}
	if in.private() && fsip.ToTag(req) == "" {
		// A node a reload removed sends none but a NOTIFY (fromRetiringNode).
		if req.Method != sip.NOTIFY && s.fromRetiringNode(in.src) {
			s.reject(req, tx, 503, "Service Unavailable")
			return
		}
		switch kind, _ := s.classifySwitchRequest(snap, req); kind {
		case targetClient:
		case targetCarrier:
			s.respond(req, tx, methodNotAllowed(req))
			return
		default:
			s.reject(req, tx, 404, "Not Found")
			return
		}
	}
	if req.Method == sip.REFER && fsip.ToTag(req) == "" {
		// FreeSBC routes a REFER in-dialog only, from either plane.
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	if req.Method == sip.NOTIFY && fsip.ToTag(req) != "" {
		// A NOTIFY on a subscription FreeSBC carried (subscribe.go) goes
		// back along it, whatever INVITE dialogs share the Call-ID.
		arrived := planePublic
		if in.private() {
			arrived = planePrivate
		}
		if sub, v, fromSub, ok := s.subs.lookup(fsip.CallID(req), fsip.FromTag(req), fsip.ToTag(req), arrived, req.Method); ok {
			s.forwardInSubscription(req, tx, sub, v, fromSub)
			return
		}
	}
	from, to, dest, d, ok := s.directionFor(snap, req, in.private())
	if !ok && req.Method == sip.NOTIFY && fsip.ToTag(req) != "" && in.private() {
		from, to, dest, d, ok = s.relaxedNotifyDirection(req)
	}
	if !ok {
		if req.Method == sip.MESSAGE && in.private() && fsip.ToTag(req) == "" {
			// An out-of-dialog switch MESSAGE whose token names no live
			// binding is nobody's: 404, as for any unknown token.
			s.reject(req, tx, 404, "Not Found")
			return
		}
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	// directionFor forwards a public in-dialog request that names no
	// dialog to the hashed switch. A REFER, MESSAGE or NOTIFY would then
	// reach the switch past admission with nothing but a made-up To tag,
	// so these are answered 481 here. So is a switch REFER, which has no
	// dialog to refer. A private MESSAGE with no dialog is the
	// out-of-dialog case, routed by its client token.
	if d == nil && (req.Method == sip.REFER || ((req.Method == sip.MESSAGE || req.Method == sip.NOTIFY) && !in.private())) {
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	// A BYE or INFO that names no dialog is forwarded to the hashed switch
	// only for a registered client or a carrier.
	if d == nil && !in.private() && (req.Method == sip.BYE || req.Method == sip.INFO) && !s.admitDialogless(req, in.src) {
		s.reject(req, tx, 481, "Call/Transaction Does Not Exist")
		return
	}
	// Call transfer is the switch's business, and a carrier leg's Refer-To
	// would name an address on the far side of the topology hiding. A
	// REFER on a carrier dialog is declined, never forwarded.
	if req.Method == sip.REFER && d.carrierName() != "" {
		s.log.Info("REFER on a carrier dialog declined", "sip_call_id", fsip.CallID(req),
			"carrier", d.carrierName())
		s.reject(req, tx, 603, "Decline")
		return
	}
	if d != nil {
		d.noteCSeq(req)
	}
	// An UPDATE with SDP is an offer (update.go). onPrackUpdate has
	// established that d is a dialog it belongs to.
	var ux *updateExchange
	if req.Method == sip.UPDATE && len(req.Body()) > 0 {
		var err error
		if ux, err = s.beginUpdate(req, d, from, to); err != nil {
			if errors.Is(err, errOfferPending) {
				s.reject(req, tx, 491, "Request Pending")
			} else {
				s.rejectMedia(req, tx, err)
			}
			return
		}
		defer ux.end()
	}
	// A PRACK with SDP is the answer to an offer in a reliable 18x of an
	// offerless INVITE: it is rebuilt for the callee and applied when the
	// callee accepts it. onPrackUpdate has checked that one is owed.
	var pk *owedAnswer
	var pkBody []byte
	var pkAnswer *sdp.Session
	if req.Method == sip.PRACK && len(req.Body()) > 0 {
		if pk = d.owedForPrack(req, from.plane); pk == nil {
			s.reject(req, tx, 488, "Not Acceptable Here")
			return
		}
		var err error
		if pkBody, pkAnswer, err = s.prepareOwed(d, pk, req.Body()); err != nil {
			s.rejectMedia(req, tx, err)
			return
		}
	}
	hide, resp := s.hideLeg(snap, req, d, from, to)
	out, err := s.prepareForwardFor(req, from, to, dest, false, hide)
	if err != nil {
		if ux != nil {
			ux.end()
		}
		s.reject(req, tx, 483, "Too Many Hops")
		return
	}
	s.noteOutbound(req, d, hide)
	s.restoreToSwitch(out, from, to, d)
	s.retargetInDialog(req, out, to, d)
	if d == nil && !in.private() {
		s.restoreCarrierRURI(snap, req, out)
	}
	if pk != nil {
		fsip.SetSDPBody(out, pkBody)
	}
	// A PRACK carries no Contact, and a MESSAGE only when the sender
	// supplied one.
	if req.Method != sip.PRACK && (req.Method != sip.MESSAGE || len(req.GetHeaders("Contact")) > 0) {
		fsip.SetContact(out, to.uri())
	}
	if !in.private() {
		s.stampCarrier(snap, out, req, d)
	}
	var adapt func(*sip.Response) error
	var answerErr error
	rebuilt := false // the response body in hand is one FreeSBC built
	if pk != nil {
		adapt = func(res *sip.Response) error {
			if res.StatusCode/100 == 2 && d.dropOwed(pk) {
				pk.finish()
				answerErr = s.applyOwed(d, pk, pkAnswer)
			}
			return answerErr
		}
	}
	if req.Method == sip.REFER || req.Method == sip.MESSAGE {
		adapt = func(res *sip.Response) error {
			// A 2xx to a REFER may carry a Contact (a target refresh,
			// RFC 3515), and a 3xx to a MESSAGE one (RFC 3428): it must
			// name FreeSBC, not the far endpoint.
			if len(res.GetHeaders("Contact")) > 0 {
				fsip.SetContact(res, from.uri())
			}
			return nil
		}
	}
	if req.Method == sip.UPDATE {
		if ux != nil {
			fsip.SetSDPBody(out, ux.offerBody)
		}
		adapt = func(res *sip.Response) error {
			// The 2xx's Contact refreshes the requester's remote target
			// (RFC 3311 §5.3): it must name FreeSBC, not the far endpoint.
			if len(res.GetHeaders("Contact")) > 0 {
				fsip.SetContact(res, from.uri())
			}
			if ux != nil && res.StatusCode/100 == 2 {
				had := len(res.Body()) > 0
				if answerErr = ux.answered(res); answerErr != nil {
					return answerErr
				}
				rebuilt = had
			}
			return nil
		}
	}

	// A response body FreeSBC did not rebuild never crosses: a PRACK or
	// UPDATE response carries SDP only as the answer rebuilt above, and any
	// SDP in another in-dialog response (INFO, NOTIFY, BYE) is the far
	// end's own addresses. Non-SDP bodies of INFO and the like pass.
	inner := adapt
	adapt = func(res *sip.Response) error {
		rebuilt = false
		if inner != nil {
			if err := inner(res); err != nil {
				return err
			}
		}
		if len(res.Body()) > 0 && !rebuilt &&
			(req.Method == sip.PRACK || req.Method == sip.UPDATE || isSDPBody(res)) {
			stripBody(res)
		}
		return nil
	}
	if ux != nil {
		adapt = beforeFinal(adapt, ux.end)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
	defer cancel()
	final, err := s.forwardAndRelay(ctx, req, tx, out, resp, adapt)
	if err != nil {
		s.log.Warn("forward in-dialog request failed", "err", err,
			"method", req.Method.String(), "sip_call_id", fsip.CallID(req))
		// The far side never answered, or the request never got out. For a
		// BYE the dialog is over either way, and answering 408 would tell the
		// switch its hangup FAILED: sofia treats that as a failed BYE and
		// keeps the leg. Answer 200 instead. And make one stateless attempt to
		// put the BYE on the wire, so a phone that never saw it stops sending
		// media. A duplicate BYE is harmless; the answer to it has no
		// transaction left to match and is absorbed by the transport layer.
		if req.Method == sip.BYE {
			// A clone: the failed client transaction may still hold the
			// original request (a retransmission timer winding down), so
			// handing the same object to WriteRequest would race it.
			if werr := s.writeRequest(out.Clone()); werr != nil {
				s.log.Warn("resend in-dialog BYE toward far side", "err", werr,
					"sip_call_id", fsip.CallID(req))
			}
			s.respond(req, tx, sip.NewResponseFromRequest(req, 200, "OK", nil))
		}
	}
	if answerErr != nil {
		// The far end accepted an offer whose answer FreeSBC cannot anchor
		// (nothing was relayed or applied): the requester is refused, and
		// since the two ends now disagree about the session the call is
		// ended on both, as for a re-INVITE.
		s.log.Warn("UPDATE media negotiation failed", "err", answerErr, "sip_call_id", fsip.CallID(req))
		if ux != nil {
			ux.end()
		}
		s.reject(req, tx, 488, "Not Acceptable Here")
		if ux != nil && ux.fork == nil {
			if d.end(endAnswerUnusable) {
				s.byeBothEnds(d, endAnswerUnusable)
			}
		} else {
			s.cancelCall(d, cancelBackstop)
		}
		return
	}
	if req.Method == sip.BYE && d != nil && byeEndsDialog(final) {
		// The media ends as soon as the dialog does, so its ports return to
		// the pool at once rather than when the silence watchdog fires.
		why, by := endByeCallee, byCallee
		if from.plane == d.callerPlane {
			why, by = endByeCaller, byCaller
		}
		switch {
		case d.ackOwedAfterGrace(from.plane, byeAckGrace):
			// The 2xx sender hangs up before the ACK it is owed: it gave
			// up on the ACK (RFC 3261 §15 allows no other BYE here). Checked
			// before err, because a caller that never ACKed often never
			// answers the relayed BYE either.
			s.noteAckMiss(d)
			why = endAckTimeout
		case err != nil:
			why = endByeUnanswered
		}
		d.endBy(why, by)
	}
}

// relaxedNotifyDirection routes a NOTIFY with a To tag from the private plane
// whose tags name no dialog. FreeSWITCH sends the uuid_phone_event NOTIFY
// (Event: talk/hold, BroadSoft remote call control) with a To header copied
// verbatim from the sip_full_to channel variable (mod_sofia.c,
// SWITCH_MESSAGE_INDICATE_PHONE_EVENT), so its tag can belong to another leg;
// the client accepts it when registered directly to FreeSWITCH, and a proxy
// stricter than the endpoint would leave a held call un-resumable.
//
// Such a NOTIFY goes to the public side of the dialog newestRoutedByCallID
// picks, whatever its tags. ok is false (answered 481) when there is none.
//
// The To header is forwarded verbatim: rewriting it to the dialog's tag
// would make FreeSBC fabricate dialog state.
func (s *Server) relaxedNotifyDirection(req *sip.Request) (from, to side, dest string, d *dialog, ok bool) {
	callID := fsip.CallID(req)
	dd, r, found := s.dialogs.newestRoutedByCallID(callID)
	if !found {
		return side{}, side{}, "", nil, false
	}
	to, ok = s.topo.publicSide(r.transport)
	if !ok {
		return side{}, side{}, "", nil, false
	}
	callerTag, calleeTag := dd.tags()
	attrs := []any{"sip_call_id", callID, "from_tag", fsip.FromTag(req), "stray_to_tag", fsip.ToTag(req),
		"dialog_caller_tag", callerTag, "dialog_callee_tag", calleeTag}
	if dd.noteRelaxedNotify() {
		s.log.Warn("NOTIFY tags match no dialog; routed by Call-ID", attrs...)
	} else {
		s.log.Debug("NOTIFY tags match no dialog; routed by Call-ID", attrs...)
	}
	return s.topo.private, to, r.publicRemote, dd, true
}

// byeEndsDialog reports whether the far end's answer to a tag-matched BYE
// ends the dialog: a 2xx; a 481 or 408, which RFC 3261 §12.2.1.2 says end
// it for the sender too; or no answer at all (the proxy could not deliver
// it, and has answered the sender 200). Anything else — a 401/407
// challenge, a 491 — leaves the call up.
func byeEndsDialog(final *sip.Response) bool {
	if final == nil {
		return true
	}
	return final.StatusCode/100 == 2 || final.StatusCode == 481 || final.StatusCode == 408
}

// directionFor decides where an in-dialog request goes, from which side
// (onPrivate: it arrived on the private bind, see arrival.go),
// and — when the request names one — which confirmed dialog it belongs
// to.
//
// A dialog is identified by the Call-ID and BOTH tags (RFC 3261 §12). The
// request's From and To tags say which endpoint sent it, and it must also
// have arrived on that endpoint's plane: a request that names the caller's
// tags but came in from the callee's side is not this dialog's. d is nil when
// the request names no dialog, so nothing is torn down on its account.
func (s *Server) directionFor(snap *carrierSnapshot, req *sip.Request, onPrivate bool) (from, to side, dest string, d *dialog, ok bool) {
	dd, fromCaller, found := s.dialogs.lookup(fsip.CallID(req), fsip.FromTag(req), fsip.ToTag(req))
	var r dialogRoute
	switch {
	case found:
		r = dd.routeSnapshot()
	case req.Method == sip.PRACK || req.Method == sip.UPDATE:
		// These two are valid in an early dialog. Everything else keeps
		// requiring a confirmed one (a re-INVITE needs a committed
		// session; a NOTIFY on an early dialog is routed by its token).
		dd, r, fromCaller, found = s.dialogs.lookupEarly(fsip.CallID(req), fsip.FromTag(req), fsip.ToTag(req))
	}
	if found {
		sender := dd.callerPlane
		if !fromCaller {
			sender = otherPlane(sender)
		}
		arrived := planePublic
		if onPrivate {
			arrived = planePrivate
		}
		if arrived == sender {
			if onPrivate {
				if to, ok = s.topo.publicSide(r.transport); ok && r.publicRemote != "" {
					return s.topo.private, to, r.publicRemote, dd, true
				}
				return side{}, side{}, "", nil, false
			}
			if from, ok = s.publicSideFor(req); ok && r.privateRemote != "" {
				return from, s.topo.private, r.privateRemote, dd, true
			}
			return side{}, side{}, "", nil, false
		}
	}
	if onPrivate {
		// An IN-DIALOG request from FreeSWITCH carries no binding token: the
		// token rides only on the contact FreeSBC REGISTERED, while a dialog's
		// remote target is the Contact FreeSBC put in the INVITE or the 200.
		// So only a PRE-dialog request can be routed by its token here.
		b, found := s.bindingForRequest(req)
		if !found {
			return side{}, side{}, "", nil, false
		}
		to, ok = s.topo.publicSide(b.Transport)
		if !ok {
			return side{}, side{}, "", nil, false
		}
		return s.topo.private, to, b.Source.String(), nil, true
	}
	from, ok = s.publicSideFor(req)
	if !ok {
		return side{}, side{}, "", nil, false
	}
	// No dialog on record: one already ended, or tags that name none.
	// Recompute the node from the same identity and pool the INVITE was
	// hashed with; the switch itself answers 481 if the dialog is unknown to
	// it. (A dialog that IS on record is found above and stays on its switch:
	// a dialog must never migrate between switches mid-call.)
	//
	// A carrier's request is hashed by the DID (as its INVITE was) and goes
	// to the node's carrier port; stampCarrier names the carrier.
	pool := s.switches()
	if _, isCarrier := s.carrierFallback(snap, req); isCarrier {
		if name, entry, found := s.selectUpstream(pool, carrierHashUser(req)); found {
			s.log.Debug("carrier in-dialog request without a dialog record; hashing upstream",
				"sip_call_id", fsip.CallID(req), "upstream", name)
			return from, s.topo.private, entry.carrierAddr().String(), nil, true
		}
		return side{}, side{}, "", nil, false
	}
	if name, entry, found := s.selectUpstream(pool, hashUserFor(req)); found {
		s.log.Debug("in-dialog request without a dialog record; hashing upstream",
			"sip_call_id", fsip.CallID(req), "upstream", name)
		return from, s.topo.private, entry.host, nil, true
	}
	// An empty pool cannot happen on a validated config.
	return side{}, side{}, "", nil, false
}

func otherPlane(p plane) plane {
	if p == planePublic {
		return planePrivate
	}
	return planePublic
}

// retargetInDialog replaces the Request-URI of a forwarded in-dialog
// request with the far endpoint's own Contact, undoing the topology hiding
// the proxy applied when the dialog was established. Falls back to the
// registration binding (for a request that reaches a client outside any
// dialog we track), and leaves the URI alone when neither is known.
func (s *Server) retargetInDialog(req, out *sip.Request, to side, d *dialog) {
	if d != nil {
		r := d.routeFor(req)
		u := r.privateContact
		if to.plane == planePublic {
			u = r.publicContact
		}
		if u.Host != "" {
			out.Recipient = u
			return
		}
	}
	if to.plane == planePublic {
		if b, ok := s.bindingForRequest(req); ok {
			out.Recipient = clientRequestURI(b)
		}
	}
}

// restoreToSwitch puts the switch's own From and To addresses back on a
// request a public party sent into a dialog, before it goes to the switch.
func (s *Server) restoreToSwitch(out *sip.Request, from, to side, d *dialog) {
	if d == nil || to.plane != planePrivate || from.plane != planePublic {
		return
	}
	s.restoreIdentity(out, from.advIP, d.uriForTag)
}

// byeBothEnds tells both endpoints of a confirmed dialog that the call is
// over, when FreeSBC ended it on its own (the silence watchdog, a WebRTC
// peer whose certificate did not match its fingerprint, an answer it could
// not anchor). Neither endpoint sent a BYE, so both still believe the call
// is up: FreeSWITCH would keep the channel and answer 481 to its own later
// BYE, and a phone would sit in a silent call (RFC 3261 §15). FreeSBC sends
// each one a BYE on behalf of the other, built from the identities and CSeqs
// the dialog record kept.
func (s *Server) byeBothEnds(d *dialog, why endReason) {
	s.byeBothEndsUntil(context.Background(), nil, d, why)
}

// byeBothEndsUntil is byeBothEnds with each BYE's transaction also bounded
// by ctx, and counted in wg (when not nil) until it is answered, fails or
// gives up: byeOnShutdown waits on it.
func (s *Server) byeBothEndsUntil(ctx context.Context, wg *sync.WaitGroup, d *dialog, why endReason) {
	s.log.Info("ending the call; sending BYE to both ends",
		"sip_call_id", d.callID, "reason", why.String())
	for _, b := range d.byes() {
		if wg == nil {
			go s.sendMiddleBye(ctx, b)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.sendMiddleBye(ctx, b)
		}()
	}
}

// sendMiddleBye sends one BYE FreeSBC originates in the middle of a
// dialog. Its transaction lasts at most 5 s, or until ctx ends.
func (s *Server) sendMiddleBye(ctx context.Context, b byeInfo) {
	var toward side
	if b.toward == planePrivate {
		toward = s.topo.private
	} else {
		var ok bool
		if toward, ok = s.topo.publicSide(b.transport); !ok {
			return
		}
	}
	if b.remote == "" {
		return
	}
	ruri := b.contact
	if ruri.Host == "" {
		host, port, err := net.SplitHostPort(b.remote)
		if err != nil {
			return
		}
		ruri = sip.Uri{Host: host}
		ruri.Port, _ = strconv.Atoi(port)
	}
	req := sip.NewRequest(sip.BYE, ruri)
	req.AppendHeader(toward.via(fsip.NewBranch()))
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	if toward.plane == planePublic {
		// Identity toward a carrier or a client never names the switch
		// (hide.go).
		s.maskURI(&b.fromURI, toward.advIP)
		s.maskURI(&b.toURI, toward.advIP)
	}
	from := &sip.FromHeader{Address: b.fromURI, Params: sip.NewParams()}
	from.Params.Add("tag", b.fromTag)
	req.AppendHeader(from)
	to := &sip.ToHeader{Address: b.toURI, Params: sip.NewParams()}
	to.Params.Add("tag", b.toTag)
	req.AppendHeader(to)
	callID := sip.CallIDHeader(b.callID)
	req.AppendHeader(&callID)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: b.cseq, MethodName: sip.BYE})
	cl := sip.ContentLengthHeader(0) // stream transports need it (see TeardownRequest)
	req.AppendHeader(&cl)
	req.SetTransport(toward.upperTransport())
	req.SetDestination(b.remote)
	if toward.laddr.IP != nil && toward.laddr.Port > 0 {
		// Pinned to the listener, as prepareForward does, so the BYE leaves
		// by the socket the endpoint's NAT pinhole or WebSocket is on.
		req.Laddr = toward.laddr
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	clTx, err := s.clientTx(ctx, req)
	if err != nil {
		s.log.Debug("bye after media end", "err", err, "sip_call_id", b.callID)
		return
	}
	defer clTx.Terminate()
	select {
	case <-clTx.Responses():
	case <-clTx.Done():
	case <-ctx.Done():
	}
}
