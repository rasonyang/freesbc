package edge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// This file holds the RFC 3261 §16 proxy mechanics: Via insertion and
// removal, Record-Route, Route-set processing, and the response relay.
//
// The rule that shapes all of it: FreeSBC is a proxy, so Call-ID, From,
// To, CSeq and every tag pass through byte-for-byte. Only the hop-by-hop
// headers — Via, Route, Record-Route, Max-Forwards, Contact — are the
// proxy's to touch, plus the SDP body, which it must rewrite because it
// anchors the media.

// errMaxForwards is returned when a request has looped enough.
var errMaxForwards = errors.New("proxy: max forwards reached")

// prepareForward turns an inbound request into the request FreeSBC will
// send on the far side. It returns the new request; the caller sets the
// body and sends it.
//
// Steps, in RFC 3261 §16.6 order:
//  1. clone, so the inbound request stays intact for the response path;
//  2. record the sender's real source in ITS Via (received/rport), which
//     is what lets the response find its way back through NAT;
//  3. strip our own Route values (we are the hop they name), and drop
//     the extensions the proxy cannot carry (sanitizeExtensions);
//  4. refuse a request that arrived with Max-Forwards 0, else decrement;
//  5. add Record-Route so in-dialog traffic keeps traversing us;
//  6. add our own Via with a fresh branch;
//  7. pin the outbound socket and destination.
func (s *Server) prepareForward(req *sip.Request, from, to side, dest string, recordRoute bool) (*sip.Request, error) {
	out := req.Clone()

	annotateVia(out, req.Source())
	s.stripOwnRoutes(out)
	sanitizeExtensions(out)
	// Hardening: no X-FreeSBC-* header is ever forwarded as received. They
	// are stripped on arrival; a switch that echoes one must not pass it
	// toward a public client. Whatever FreeSBC itself adds for the switch
	// is added after this returns.
	stripInternalHeaders(out)

	// RFC 3261 §16.3 step 3 rejects only a request that ARRIVES with zero;
	// §16.6 step 3 then decrements, so one that arrives with 1 leaves with
	// 0. Check before decrementing: the header is a uint32, so decrementing
	// a zero wraps it to 4294967295 instead of stopping the loop.
	//
	// sipgo's Clone shares the Max-Forwards header pointer with the
	// original, so decrementing it in place would also decrement req, and
	// every failover attempt re-forwarding req would lose one more hop.
	// Replace it with a fresh header instead.
	if mf := req.MaxForwards(); mf != nil {
		if mf.Val() == 0 {
			return nil, errMaxForwards
		}
		h := sip.MaxForwardsHeader(mf.Val() - 1)
		out.ReplaceHeader(&h)
	} else {
		h := sip.MaxForwardsHeader(70)
		out.AppendHeader(&h)
	}

	if recordRoute {
		// RFC 5658 double Record-Route: the two sides of this proxy speak
		// different transports (ws/wss on the public side, udp on the
		// private one), so ONE Record-Route value cannot describe both.
		//
		// Order is what makes it work. A UAS builds its route set from the
		// request's Record-Route list in order (RFC 3261 §12.1.1), so the
		// TOP value must name the interface facing the request's
		// DESTINATION. A UAC builds its route set from the response's list
		// in reverse (§12.1.2), so the BOTTOM value must name the
		// interface facing the request's ORIGIN. Prepending the origin's
		// value first and the destination's second lands them that way
		// round.
		out.PrependHeader(from.recordRoute())
		out.PrependHeader(to.recordRoute())
	}

	out.PrependHeader(to.via(fsip.NewBranch()))

	out.SetTransport(to.upperTransport())
	out.SetDestination(dest)
	if to.laddr.IP != nil && to.laddr.Port > 0 {
		// Pin the sending socket. sipgo's transport layer looks a
		// connection up by this local address first (see
		// TransportLayer.ClientRequestConnection), which is how a request
		// toward a UDP phone leaves through the same public listener the
		// phone's NAT pinhole points at, and a request toward FreeSWITCH
		// leaves through the private socket FreeSWITCH already talks to.
		out.Laddr = to.laddr
	} else {
		out.Laddr = sip.Addr{}
	}
	return out, nil
}

// annotateVia fills in received and rport on the request's TOP Via — the
// one the previous hop added — per RFC 3261 §18.2.1 and RFC 3581 §4.
// Without it a response cannot be routed back to a client behind NAT,
// because the client's own Via names an address the NAT does not map.
func annotateVia(req *sip.Request, source string) {
	via := req.Via()
	if via == nil {
		return
	}
	host, port, err := net.SplitHostPort(source)
	if err != nil {
		return
	}
	if via.Params == nil {
		via.Params = sip.NewParams()
	}
	if via.Host != host {
		via.Params.Add("received", host)
	}
	// rport is only filled when the client asked for it (an empty rport
	// parameter is the request); inventing one otherwise would change the
	// meaning of the header.
	if v, ok := via.Params.Get("rport"); ok && v == "" {
		via.Params.Add("rport", port)
	}
}

// stripOwnRoutes removes leading Route values that name FreeSBC itself.
// There may be two of them (see the double Record-Route above), and after
// a transport change the pair is exactly what an in-dialog request from
// either endpoint carries.
func (s *Server) stripOwnRoutes(req *sip.Request) {
	for {
		r := req.Route()
		if r == nil || !s.topo.isSelfRoute(r.Address) {
			return
		}
		req.RemoveHeader("Route")
	}
}

// noBuild is a ClientRequestOption that does nothing.
//
// Passing any option to sipgo's TransactionRequest suppresses its default
// request-building pass, which would otherwise add its own Via, From, To,
// Call-ID and CSeq. A proxy must send exactly the headers it assembled —
// especially the Via it built and the Call-ID it is forwarding unchanged —
// so "do nothing" is precisely the behaviour wanted.
func noBuild(*sipgo.Client, *sip.Request) error { return nil }

// popOwnVia removes the top Via from a response, but only when it is
// actually ours, and reports whether the result can still be forwarded.
//
// RFC 3261 §16.7 step 3 requires the check: a proxy compares the top Via
// against its own value and discards the response if it does not match.
// Removing it unconditionally is what a naive implementation does, and it
// is wrong in a way that shows up against real switches — sofia sends its
// 100 Trying with ONLY the topmost Via, so a blind pop leaves the response
// with no Via at all and the requester's transaction layer cannot match
// it.
//
// "Ours" is the advertised sent-by (isSelfVia) or, when branch is not empty,
// the branch FreeSBC put on the request this answers, whatever the sent-by.
// The branch is what a NAT SIP ALG leaves alone while it rewrites the host
// of FreeSBC's own address inside the message, and it is as good a proof as
// the sent-by: it is random, per request, and sipgo already matched the
// response to its client transaction on it. A top Via with another branch is
// refused as before. An empty branch (not known) keeps the exact check.
//
// ok=false means the response must not be forwarded.
//
// allowEmpty is for a response about to get the requester's own Vias back
// (respToSwitch, hide.go): nothing needs to be left to route by.
func (s *Server) popOwnVia(res *sip.Response, allowEmpty bool, branch string) (ok bool) {
	top := res.Via()
	if top == nil {
		return false
	}
	if !s.topo.isSelfVia(top) && !(branch != "" && viaBranch(top) == branch) {
		// Not our Via: the response does not belong to a request we sent.
		return false
	}
	res.RemoveHeader("Via")
	// After popping ours there must be a Via left to route by.
	return allowEmpty || res.Via() != nil
}

// viaBranch is the branch parameter of a Via, or "".
func viaBranch(v *sip.ViaHeader) string {
	if v == nil || v.Params == nil {
		return ""
	}
	b, _ := v.Params.Get("branch")
	return b
}

// topBranch is the branch of the request's top Via — the one FreeSBC added
// to a request it forwards — or "".
func topBranch(req *sip.Request) string {
	if req == nil {
		return ""
	}
	return viaBranch(req.Via())
}

// unroutableLog rate-limits the WARN for a response dropped because its top
// Via is not FreeSBC's: the first drop logs at once, the ones inside the next
// unroutableWarnEvery are counted and reported by the next line.
type unroutableLog struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

const unroutableWarnEvery = time.Minute

// take reports whether to log now, and how many drops were held back since
// the last line.
func (u *unroutableLog) take(now time.Time) (suppressed int, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.last.IsZero() && now.Sub(u.last) < unroutableWarnEvery {
		u.suppressed++
		return 0, false
	}
	u.last, suppressed, u.suppressed = now, u.suppressed, 0
	return suppressed, true
}

// logUnroutable records a response dropped by popOwnVia: a WARN, at most one
// a minute. res is the response as received (its top Via not yet popped);
// branch is the one FreeSBC put on the forwarded request. reason says why:
// "not_ours" (the top Via is neither FreeSBC's advertised address nor carries
// that branch, which is how a misrouted response or an ALG rewriting the
// branch looks) or "no_via_below" (it was ours but nothing was left to route
// by). branch_matches says whether the top Via's branch equals the forwarded
// request's. At Debug this was invisible.
func (s *Server) logUnroutable(res *sip.Response, branch string) {
	sentBy, topB, reason := "", "", "not_ours"
	matches := false
	if v := res.Via(); v != nil {
		sentBy = net.JoinHostPort(v.Host, strconv.Itoa(v.Port))
		topB = viaBranch(v)
		matches = branch != "" && topB == branch
		if matches || s.topo.isSelfVia(v) {
			reason = "no_via_below"
		}
	}
	s.log.Debug("dropping response that cannot be routed back",
		"code", res.StatusCode, "sip_call_id", fsip.CallID(res))
	if n, ok := s.unroutable.take(time.Now()); ok {
		s.log.Warn("dropped a response that cannot be routed back; a SIP ALG on the path may be rewriting FreeSBC's address (docs/troubleshooting.md)",
			"code", res.StatusCode, "sip_call_id", fsip.CallID(res), "reason", reason,
			"via_sent_by", sentBy, "via_branch", topB, "branch_matches", matches,
			"suppressed_since_last", n)
	}
}

// errResponseDropped reports a response that cannot be routed back: its
// top Via is not ours, or popping ours left none, or it is a public party's
// response over a structural cap (structcap.go). Every relay loop treats
// it the same way — keep pumping — which is why it is a sentinel rather
// than each loop's own bool.
var errResponseDropped = errors.New("proxy: response cannot be routed back")

// relayResponseHide forwards one response of a forwarded request back
// through the server transaction, toward whoever sent the original.
//
// This is the whole of the mechanics every relay loop shares: clone (the
// far end's response must stay intact for the transaction layer), pop our
// own Via, apply the topology-hiding rewrite mode selects (hide.go), let the
// caller rewrite what it owns, then send it to the request's transport
// SOURCE (symmetric response routing, RFC 3581) and count it. Everything
// else in the response is the far end's and is left alone, except the Allow
// and Supported values the proxy cannot carry (sanitizeExtensions).
//
// fwd is the request FreeSBC forwarded (orig is the one it received): its top
// Via branch is what popOwnVia accepts whatever the sent-by of the response's
// top Via says.
//
// adapt runs on the clone after the Via is popped, the rewrite applied and
// the destination set, before anything is sent, and is the last to change
// it. It is where each loop rewrites the Contact and the SDP body; the error
// it returns is the caller's own (a failed media negotiation), and aborts
// the relay without sending or counting anything.
//
// A failure to send is logged, not returned: the transaction layer owns
// retransmission, and there is nothing a relay loop can do about it.
func (s *Server) relayResponseHide(orig, fwd *sip.Request, tx sip.ServerTransaction, res *sip.Response,
	mode respHide, adapt func(out *sip.Response) error) error {

	if mode == respToSwitch && s.responseOverCap(res) {
		return errResponseDropped
	}
	out := res.Clone()
	branch := topBranch(fwd)
	if !s.popOwnVia(out, mode == respToSwitch, branch) {
		s.logUnroutable(res, branch)
		return errResponseDropped
	}
	sanitizeExtensions(out)
	stripInternalHeaders(out) // only FreeSBC adds X-FreeSBC-*, and never to a response
	s.hideResponse(out, orig, mode)
	out.SetDestination(orig.Source())
	// adapt makes the last change to out: from here on it is only read, so
	// adapt may hand it to another goroutine (relayInviteResponse keeps a 2xx
	// for its retransmissions).
	if adapt != nil {
		if err := adapt(out); err != nil {
			return err
		}
	}
	s.metrics.ResponseOut(out.StatusCode)
	if err := tx.Respond(out); err != nil {
		s.log.Debug("relay response", "err", err,
			"code", out.StatusCode, "sip_call_id", fsip.CallID(orig))
	}
	return nil
}

// forwardAndRelay is the whole stateful-proxy loop for a non-INVITE
// request: send it on, pump every response back, return the final one.
//
// It blocks until a final response, the transaction dies, or ctx is
// cancelled — which is correct for a handler goroutine: sipgo runs each
// request on its own goroutine, and the transaction layer, not this loop,
// owns retransmission.
//
// mode is the topology-hiding rewrite of the responses (hide.go) and adapt
// is for a request whose final response needs more (the carrier REGISTER's
// Contact).
func (s *Server) forwardAndRelay(ctx context.Context, req *sip.Request, tx sip.ServerTransaction, out *sip.Request,
	mode respHide, adapt func(out *sip.Response) error) (*sip.Response, error) {
	clTx, err := s.clientTx(ctx, out)
	if err != nil {
		return nil, fmt.Errorf("proxy: forward %s: %w", out.Method, err)
	}
	defer clTx.Terminate()
	responses := clTx.Responses()
	for {
		select {
		case res, ok := <-responses:
			if !ok {
				// sipgo never closes this channel — it ends a transaction
				// through Done() — so this arm is unreachable. A closed
				// channel is permanently ready, so stop selecting on it and
				// let the loop end the way it ends for any transaction
				// that produced no further response.
				responses = nil
				continue
			}
			if !fsip.Forwardable(res) {
				continue // a 100 Trying is hop-by-hop; ours already went out
			}
			_ = s.relayResponseHide(req, out, tx, res, mode, adapt)
			if res.StatusCode >= 200 {
				return res, nil
			}
		case <-clTx.Done():
			return nil, clTx.Err()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// errNoFlow reports a request for a client reachable only over a stream
// connection (tcp, tls, ws, wss) that is no longer there.
var errNoFlow = errors.New("proxy: no connection to the client")

// requireFlow refuses to send a request over a stream transport when the
// connection to its destination is not in sipgo's pool.
//
// A client on a stream transport is reachable only through the connection
// it opened: it is usually behind NAT, its Contact is no address to dial,
// and RFC 5626 §5.3 says a request for it uses its flow. sipgo, when the
// pool has no connection, dials the destination instead. That must never
// happen toward a client, so the request fails here and the caller answers
// as for any transport failure (480 or 408 to an INVITE, nothing sent for
// the rest).
//
// The one exception is a tcp or tls carrier: its destination is an address
// FreeSBC resolved from edge.carriers, so a missing connection is dialed
// here (carrierconn.go) with that carrier's TLS settings, never by sipgo.
func (s *Server) requireFlow(ctx context.Context, req *sip.Request) error {
	network := sip.NetworkToLower(req.Transport())
	if streamIndex(network) < 0 {
		return nil
	}
	c, err := s.srv.TransportLayer().GetConnection(network, req.Destination())
	if err == nil && c != nil {
		_, _ = c.TryClose() // GetConnection took a reference; hand it back
		return nil
	}
	snap := s.carriers.snapshot()
	if name, ok := snap.carrierTarget(network, req.Destination()); ok {
		return s.carrierConns.ensure(ctx, name, network, req.Destination(), snap.tls[name])
	}
	return errNoFlow
}

// clientTx starts a client transaction for a request FreeSBC built itself
// (noBuild), after requireFlow.
func (s *Server) clientTx(ctx context.Context, req *sip.Request) (sip.ClientTransaction, error) {
	if err := s.requireFlow(ctx, req); err != nil {
		return nil, err
	}
	return s.client.TransactionRequest(ctx, req, noBuild)
}

// writeRequest sends a request outside any transaction (an ACK), after
// requireFlow.
//
// The deadline bounds the carrier dial requireFlow may make, which only a
// stream transport can need: requireFlow passes every other request without
// looking at ctx, so a UDP ACK is sent without building one.
func (s *Server) writeRequest(req *sip.Request) error {
	if streamIndex(sip.NetworkToLower(req.Transport())) >= 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*streamHandshakeTimeout)
		defer cancel()
		if err := s.requireFlow(ctx, req); err != nil {
			return err
		}
	}
	return s.client.WriteRequest(req, noBuild)
}
