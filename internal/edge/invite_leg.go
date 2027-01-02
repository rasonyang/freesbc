package edge

import (
	"context"
	"errors"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// calleeKind says who answers the forwarded INVITE, which decides which
// media side a fork's answer points and whether the caller-facing answer
// carries the WebRTC block.
type calleeKind int

const (
	calleeUpstream calleeKind = iota
	calleeClient
	calleeCarrier
)

// calleePlane is the plane the callee's answers come from.
func (k calleeKind) calleePlane() plane {
	if k == calleeUpstream {
		return planePrivate
	}
	return planePublic
}

// inviteLeg is one forwarded INVITE and what relaying its responses needs.
type inviteLeg struct {
	req  *sip.Request // the caller's INVITE
	tx   sip.ServerTransaction
	out  *sip.Request // the INVITE as forwarded
	clTx sip.ClientTransaction
	// flow is the connection out was sent over when the callee is a ws or wss
	// client, which no answer can come over once it has closed; nil otherwise.
	flow *streamConn
	d    *dialog
	fc   *inviteFlow // the INVITE's failure record (invitefail.go)
	// offer is what the caller's SDP was turned into; nil for an offerless
	// INVITE, where offerless builds the near-side offer from the callee's
	// first SDP instead (offerless.go).
	offer     *offerResult
	offerless func(calleeBody []byte) (*offerResult, error)

	// near is the caller-facing side (the Contact the caller is given);
	// far the callee-facing one (the side a 2xx FreeSBC will not relay is
	// ACKed and BYEd on).
	near, far side
	callee    calleeKind

	// What commit records: where in-dialog traffic toward the callee goes,
	// the public transport, and which plane the caller is on.
	calleeRemote string
	transport    string
	fromPrivate  bool

	// resp is the topology-hiding rewrite the caller's responses get
	// (hide.go).
	resp respHide
}

func (l *inviteLeg) dialog() *dialog { return l.d }

// gone is closed with the leg's connection; nil, which never is, when the leg
// does not depend on one.
func (l *inviteLeg) gone() <-chan struct{} {
	if l.flow == nil {
		return nil
	}
	return l.flow.out.done
}

// watch2xx registers the Timer M hook: once the first 2xx has moved the
// client transaction to Accepted, sipgo passes every later 2xx
// (retransmissions of the one relayed, and 2xx from other forks) to this
// hook rather than to Responses(). The transaction is deliberately NOT
// terminated after the 2xx; Timer M (64·T1) ends it. The hook captures the
// dialog's hook, not the leg or the record, which it outlives (dialogHook).
func (s *Server) watch2xx(l *inviteLeg) {
	h, tx, src, far := l.d.hook, l.tx, l.req.Source(), l.far
	l.clTx.OnRetransmission(func(res *sip.Response) { s.onLate2xx(h, tx, src, far, res) })
}

// onLate2xx handles a 2xx that arrived after the first one.
//
// A retransmission of the confirmed dialog's own 2xx means the caller's ACK
// has not reached the callee yet: relay the same response again, so a lost
// 200 on the caller's leg does not fail the call. A 2xx from any other
// fork is a second dialog FreeSBC has no media anchor for: it is ACKed and
// BYEd rather than relayed, once, and its own retransmissions are only
// re-ACKed. While the record is still early the first 2xx is being
// processed by the pump; the far end retransmits, so this one is dropped.
func (s *Server) onLate2xx(h *dialogHook, tx sip.ServerTransaction, src string, far side, res *sip.Response) {
	tag := fsip.ToTag(res)
	if d := h.dialog(); d != nil {
		if ok := d.relayed2xx(tag); ok != nil {
			// The stored 2xx is shared, so it is cloned, and sent to the
			// caller's transport source, where every response to it goes
			// (RFC 3581).
			out := ok.Clone()
			out.SetDestination(src)
			s.metrics.ResponseOut(out.StatusCode)
			if err := tx.Respond(out); err != nil {
				s.log.Debug("relay 2xx retransmission", "err", err, "sip_call_id", fsip.CallID(res))
			}
			return
		}
		d.tab.mu.Lock()
		early := d.state == dialogEarly && !h.isRejected(tag)
		d.tab.mu.Unlock()
		if early {
			return
		}
	}
	s.refuse2xx(h, far, res)
}

// refuse2xx completes and tears down a dialog the far end believes it has
// established but FreeSBC will not relay: ACK then BYE the first time, ACK
// alone for a retransmission.
func (s *Server) refuse2xx(h *dialogHook, far side, res *sip.Response) {
	if h.reject(fsip.ToTag(res)) {
		go s.ackThenBye(res, far)
		return
	}
	go s.ack2xx(res, far)
}

var errNoAnswer = errors.New("proxy: 2xx without an answer")

var errDialogGone = errors.New("proxy: dialog already ended")

// relayInviteResponse relays one response of a forwarded INVITE to the
// caller.
//
// A 2xx that cannot be anchored is ACKed and BYEd instead, and the error is
// returned for the caller's final to be decided by the pump.
func (s *Server) relayInviteResponse(l *inviteLeg, res *sip.Response) error {
	is2xx := res.StatusCode/100 == 2
	err := s.relayResponseHide(l.req, l.out, l.tx, res, l.resp, func(out *sip.Response) error {
		if tag := fsip.ToTag(res); tag != "" && res.StatusCode < 300 {
			// Recorded before the response goes out, so a PRACK or UPDATE
			// the caller sends the moment it sees this 18x finds its route.
			l.dialog().setForkRoute(tag, s.legRoute(l, res))
		}
		if l.callee == calleeUpstream {
			if t := res.To(); t != nil {
				if tag := fsip.ToTag(res); tag != "" && res.StatusCode < 300 {
					// The early dialog's identity, for a PRACK or UPDATE.
					l.dialog().setForkTo(tag, t.Address)
				}
				if is2xx {
					l.dialog().setCalleeURI(t.Address)
				}
			}
		}
		fsip.SetContact(out, l.near.uri())
		if l.fromPrivate && res.StatusCode < 300 {
			// The switch's route set must start at the private socket, and
			// neither a carrier nor a client echoes that entry.
			s.addPrivateRecordRoute(out)
		}
		switch {
		case res.StatusCode >= 300 || provisionalNonSDP(res):
			// A refusal, or a 1xx whose Content-Type is present and is not
			// application/sdp, carries no answer to negotiate; drop the body
			// and keep its status. A 1xx with a body and no Content-Type
			// still goes to negotiation.
			if len(out.Body()) > 0 {
				stripBody(out)
			}
		case len(res.Body()) > 0 || is2xx:
			body, err := s.forkAnswer(l, res)
			if err != nil {
				return err
			}
			if body != nil {
				fsip.SetSDPBody(out, body)
			} else if len(out.Body()) > 0 {
				// An SDP the caller cannot use (an unreliable 18x of an
				// offerless call) must not reach it in the far end's words.
				stripBody(out)
			}
		}
		if !is2xx {
			if res.StatusCode >= 300 {
				// Here and not earlier: a response dropped above is not a
				// final, and the call goes on with its record.
				l.fc.release()
			}
			return nil
		}
		if !s.commit(l, res) {
			return errDialogGone
		}
		s.armOwedTimer(l.dialog())
		s.armAckTimer(l.dialog(), fsip.CSeqNumber(l.req))
		// What retransmissions of this 2xx are answered with. Stored last:
		// nothing changes out after adapt (relayResponseHide only reads and
		// sends it), so onLate2xx can clone it from another goroutine
		// without a copy here.
		l.dialog().setRelayed2xx(out)
		return nil
	})
	if err != nil && !errors.Is(err, errResponseDropped) && is2xx {
		s.refuse2xx(l.d.hook, l.far, res)
	}
	return err
}

// pumpResult is how a forwarded INVITE ended, for its caller.
//
// final is the final response relayed (a 2xx confirmed first), or nil.
// responded says whether the far side responded AT ALL: any
// fsip.Forwardable response, even a provisional one, counts, and forbids a
// retry on another node (see inviteToUpstream). finalised says the caller's
// transaction has had its final response, relayed or generated by the pump: a
// second final would only be counted, never delivered. gone says the connection
// to the far side closed before any response, a 100 included, was read.
type pumpResult struct {
	final     *sip.Response
	responded bool
	finalised bool
	gone      bool
}

// pumpInvite relays every response of a forwarded INVITE until the final
// one.
//
// Before a final response goes out, any provisional the wire delivered
// ahead of it that sipgo's transaction layer dropped (prov.go) is relayed
// first, in wire order, through the same path as a channel response. Once
// the final has been relayed the pump returns, so a 1xx read after it is
// never relayed (RFC 6026 §7.2).
//
// An INVITE whose connection closes (inviteLeg.flow) before any response was
// read ends at once: there is no other way to the client. One that has drawn a
// response is left alone, and a response read before the close is relayed.
func (s *Server) pumpInvite(ctx context.Context, l *inviteLeg) pumpResult {
	s.watch2xx(l)
	d := l.dialog()
	// The two ends of the leg, for usesRemote and privateIPs while the call
	// is early.
	if l.fromPrivate {
		d.setEarlyRemote(l.calleeRemote, l.transport, l.req.Source())
	} else {
		d.setEarlyRemote(l.req.Source(), l.transport, l.calleeRemote)
	}
	responded := false
	seen := make(map[*sip.Response]struct{}) // responses already read from the channel
	responses := l.clTx.Responses()
	gone := l.gone()

	// step relays one response; done says the pump ends with the result.
	step := func(res *sip.Response) (r pumpResult, done bool) {
		responded = true
		if ctx.Err() != nil || d.wasCancelled() {
			// The caller cancelled (or the backstop fired) while this
			// response was in flight: nothing may be relayed or
			// confirmed. A 2xx believes the call is up, so it is
			// completed and torn down.
			if res.StatusCode/100 == 2 {
				s.refuse2xx(l.d.hook, l.far, res)
				return pumpResult{responded: true, finalised: d.callerCancelled()}, true
			}
			s.abandonAttempt(l)
			return pumpResult{responded: true, finalised: d.callerCancelled()}, true
		}
		err := s.relayInviteResponse(l, res)
		switch {
		case errors.Is(err, errResponseDropped):
			return pumpResult{}, false
		case err != nil && d.wasCancelled():
			// The caller's CANCEL won the race with this 2xx (confirm
			// refused it); relayInviteResponse has ACKed and BYEd it.
			return pumpResult{responded: true, finalised: d.callerCancelled()}, true
		case err != nil:
			s.log.Warn("media negotiation failed", "err", err, "sip_call_id", fsip.CallID(l.req))
			// Refuse the requesting side once: this 488 is its final. A 2xx
			// has already been ACKed and BYEd by relayInviteResponse; a
			// provisional leaves the far side ringing, so its INVITE is
			// CANCELled (RFC 3261 §16.7 step 10). The attempt is taken before
			// the 488, which ends the record that holds it.
			is2xx := res.StatusCode/100 == 2
			if !is2xx {
				s.cancelAttempt(l)
			}
			s.rejectInvite(l.fc, l.req, l.tx, 488, "Not Acceptable Here", rejectMediaFailed)
			if !is2xx {
				s.drainCancelledInvite(l)
			}
			return pumpResult{responded: true, finalised: true}, true
		}
		if res.StatusCode >= 200 {
			// res is the response as received: relayResponseHide worked on a
			// clone, so the Reason header hiding strips is still readable.
			if res.StatusCode >= 400 {
				s.inviteFailedRelayed(l.fc, res)
			}
			return pumpResult{final: res, responded: true, finalised: true}, true
		}
		return pumpResult{}, false
	}

	for {
		select {
		case res, ok := <-responses:
			if !ok {
				// Unreachable: sipgo ends a transaction through Done() and never
				// closes this channel. A closed channel is always ready, so stop
				// selecting on it.
				responses = nil
				continue
			}
			seen[res] = struct{}{}
			if !fsip.Forwardable(res) {
				continue // a 100 Trying is hop-by-hop; ours already went out
			}
			if res.StatusCode >= 200 {
				for _, p := range s.prov.before(l.out, res, seen) {
					if r, done := step(p); done {
						return r
					}
				}
			}
			if r, done := step(res); done {
				return r
			}
		case <-gone:
			gone = nil
			l.flow.out.awaitReader()
			if s.prov.answered(l.out) {
				continue
			}
			l.clTx.Terminate() // or it would hold Timer B
			return pumpResult{gone: true, finalised: d.callerCancelled()}
		case <-l.clTx.Done():
			if err := l.clTx.Err(); err != nil {
				s.log.Debug("invite client transaction ended", "err", err, "sip_call_id", fsip.CallID(l.req))
			}
			return pumpResult{responded: responded, finalised: d.callerCancelled()}
		case <-ctx.Done():
			// The caller is gone (its CANCEL) or the backstop fired. A
			// caller's CANCEL is already on the wire; the backstop's is
			// sent here (RFC 3261 §16.8).
			s.abandonAttempt(l)
			return pumpResult{responded: responded, finalised: d.callerCancelled()}
		}
	}
}

// cancelDrain is how long lingerForFinal waits inline for the final
// response a CANCEL provokes. Long enough for a local far end's 487 (a few
// RTTs); a slower one is waited for in the background (cancelLinger), so the
// pump or re-INVITE relay never stalls on it.
const cancelDrain = 300 * time.Millisecond

// cancelLinger bounds how long a cancelled INVITE's (or abandoned
// re-INVITE's) client transaction is kept to match a final that has not
// come yet (64*T1, RFC 3261 Timer B). A final leaves the transaction to its
// own timers (D, or M after a 2xx). A 2xx that crossed the CANCEL can come
// well after cancelDrain; once the transaction is gone it matches nothing
// and is never ACKed: the far end's dialog lingers, or, for a re-INVITE, a
// confirmed call may be BYEd over the missing ACK. Any final ends the wait
// early, so the usual 487 releases it at once; only a far end that goes
// silent holds it for the full bound.
const cancelLinger = 32 * time.Second

// maxCancelLingers caps the transactions held in the background by
// lingerForFinal. Over it the transaction is terminated after the inline
// drain.
const maxCancelLingers = 4096

// drainCancelledInvite reads whatever the far end still has to say after the
// call has been cancelled, without relaying any of it.
//
// The final the CANCEL provokes (the 487, or a 2xx that raced the CANCEL) may
// still be in flight. A final response that matches no transaction is never
// ACKed (RFC 3261 §17.1.1.3): the far end retransmits it until Timer H and the
// log fills with "ACK missed". Keeping the transaction alive to match the
// final is what makes sipgo's transaction layer send that ACK. After a 2xx the
// far end believes it has a live dialog, so it is completed and torn down.
func (s *Server) drainCancelledInvite(l *inviteLeg) {
	h, far := l.d.hook, l.far // not l: the linger can outlive the call by cancelLinger
	s.lingerForFinal(l.clTx, l.gone(), func(res *sip.Response) { s.refuse2xx(h, far, res) })
}

// lingerForFinal waits on a CANCELled INVITE client transaction for the
// final the CANCEL provokes, handing a 2xx to on2xx. It waits cancelDrain
// inline; when nothing final has come by then the wait continues in the
// background for up to cancelLinger and lingerForFinal returns. The
// transaction is terminated only when the wait runs out: after a final it
// is left to its own timers (D, or M after a 2xx), and it owns the
// transaction from the call on, so the caller must not terminate it. gone, when
// not nil, closes with the only connection the final could come over, and ends
// the wait and the transaction.
func (s *Server) lingerForFinal(clTx sip.ClientTransaction, gone <-chan struct{}, on2xx func(*sip.Response)) {
	if awaitCancelledFinal(clTx, gone, cancelDrain, on2xx) {
		return
	}
	if s.cancelLingers.Add(1) > maxCancelLingers {
		s.cancelLingers.Add(-1)
		clTx.Terminate()
		return
	}
	go func() {
		defer s.cancelLingers.Add(-1)
		if !awaitCancelledFinal(clTx, gone, cancelLinger-cancelDrain, on2xx) {
			clTx.Terminate()
		}
	}()
}

// awaitCancelledFinal reads a cancelled INVITE's transaction for up to
// wait and reports whether it ended: a final arrived (a 2xx is handed to
// on2xx), the transaction died, or gone closed, which terminates it. false
// means the time ran out.
func awaitCancelledFinal(clTx sip.ClientTransaction, gone <-chan struct{}, wait time.Duration, on2xx func(*sip.Response)) bool {
	drain := time.NewTimer(wait)
	defer drain.Stop()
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
				continue // a 100 Trying carries nothing to match
			}
			if res.StatusCode/100 == 2 {
				on2xx(res)
			}
			if res.StatusCode >= 200 {
				// A non-2xx was ACKed by the transaction layer on its way in, a
				// 2xx has been handed on.
				return true
			}
		case <-clTx.Done():
			// The transaction died under us (a transport error, or a
			// Terminate from another path): nothing can be matched any more.
			return true
		case <-gone:
			// A 2xx still on its way up could be neither ACKed nor BYEd.
			clTx.Terminate()
			return true
		case <-drain.C:
			return false
		}
	}
}

// ackThenBye completes and immediately tears down a dialog FreeSBC
// accepted at the SIP layer but cannot anchor media for. RFC 3261 requires
// a 2xx to be ACKed; without that the far end retransmits its 200 for 64*T1.
func (s *Server) ackThenBye(res *sip.Response, from side) {
	if !s.ack2xx(res, from) {
		return
	}
	bye := fsip.TeardownRequest(sip.BYE, res, from.via(fsip.NewBranch()), fsip.CSeqNumber(res)+1, s.teardownOpts(from)...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clTx, err := s.clientTx(ctx, bye)
	if err != nil {
		s.log.Debug("bye unanchorable dialog", "err", err)
		return
	}
	defer clTx.Terminate()
	select {
	case <-clTx.Responses():
	case <-clTx.Done():
	case <-ctx.Done():
	}
}

// ack2xx sends the end-to-end ACK for a 2xx FreeSBC answers itself.
func (s *Server) ack2xx(res *sip.Response, from side) bool {
	ack := fsip.TeardownRequest(sip.ACK, res, from.via(fsip.NewBranch()), fsip.CSeqNumber(res), s.teardownOpts(from)...)
	if err := s.writeRequest(ack); err != nil {
		s.log.Debug("ack unanchorable answer", "err", err)
		return false
	}
	return true
}

// teardownOpts routes FreeSBC's own ACK/BYE for a dialog it tears down:
// out of the listener on side from, exactly as forward pins a relayed
// request, and along the route set beyond FreeSBC's own Record-Route
// entries (the INVITE carried them, so the 2xx lists them too).
func (s *Server) teardownOpts(from side) []fsip.TeardownOption {
	return []fsip.TeardownOption{fsip.FromListener(from.laddr), fsip.OwnRecordRoute(s.topo.isSelfRoute)}
}

func (s *Server) commit(l *inviteLeg, final *sip.Response) bool {
	return l.dialog().confirm(fsip.ToTag(final), s.legRoute(l, final))
}

// legRoute is the routing record for the dialog a response of the leg
// establishes (early or confirmed): where each endpoint is reached and the
// Contact it gave.
func (s *Server) legRoute(l *inviteLeg, res *sip.Response) dialogRoute {
	r := dialogRoute{transport: l.transport}
	// The callee's address is the destination this call was finally connected
	// to, so in-dialog traffic rides the WINNING switch or gateway.
	callerRemote, callerContact := &r.publicRemote, &r.publicContact
	calleeAddr, calleeContact := &r.privateRemote, &r.privateContact
	if l.fromPrivate {
		callerRemote, callerContact = &r.privateRemote, &r.privateContact
		calleeAddr, calleeContact = &r.publicRemote, &r.publicContact
	}
	*callerRemote, *calleeAddr = l.req.Source(), l.calleeRemote
	if u, ok := fsip.ContactURI(l.req); ok {
		*callerContact = u
	}
	if u, ok := fsip.ContactURI(res); ok {
		*calleeContact = u
	}
	return r
}

// cancelCall gives up on a call being placed and CANCELs its in-flight
// INVITE, reporting whether there was one.
//
// It runs inside sipgo's OnCancel hook (bridgeCancel), so it must not wait on
// the network: marking the call cancelled is synchronous, and the CANCEL goes
// out on a goroutine. An INVITE that is not on the wire yet is not CANCELled
// here: its sender does that the moment it is (see inviteAttempt).
func (s *Server) cancelCall(d *dialog, why cancelReason) bool {
	a, sendNow := d.cancelSeries(why)
	if a == nil {
		return false
	}
	if !sendNow {
		a.cancel()
		return true
	}
	go s.sendCancel(a)
	return true
}

// sendCancel sends a CANCEL for an INVITE FreeSBC forwarded.
//
// Once the CANCEL is on the wire the series context is cancelled: that ends
// the INVITE's pump (which then drains for the far end's 487) and releases its
// media promptly, rather than after the forwarded INVITE's own transaction
// timer, up to 32 seconds.
func (s *Server) sendCancel(a *inviteAttempt) {
	cancelReq := fsip.BuildCancel(a.req)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clTx, err := s.clientTx(ctx, cancelReq)
	a.cancel()
	if err != nil {
		s.log.Debug("forward CANCEL", "err", err, "sip_call_id", fsip.CallID(a.req))
		return
	}
	defer clTx.Terminate()
	select {
	case <-clTx.Responses():
	case <-clTx.Done():
	case <-ctx.Done():
	}
}

func (s *Server) abandonAttempt(l *inviteLeg) {
	s.cancelAttempt(l)
	s.drainCancelledInvite(l)
}

// cancelAttempt CANCELs the forwarded INVITE of a call being given up on,
// unless that has already been done (the caller's own CANCEL takes the
// attempt first).
func (s *Server) cancelAttempt(l *inviteLeg) {
	if a, sendNow := l.dialog().cancelSeries(cancelBackstop); sendNow {
		go s.sendCancel(a)
	}
}
