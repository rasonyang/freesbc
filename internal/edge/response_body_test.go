package edge

import (
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// sdpResponse answers req with code and the fake switch's own SDP.
func sdpResponse(f *fakeSwitch, req *sip.Request, code int) *sip.Response {
	res := sip.NewResponseFromRequest(req, code, "Test", []byte(sdpWith(f.rtpPort, "sendrecv")))
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	return res
}

func assertNoSDP(t *testing.T, what string, res *sip.Response) {
	t.Helper()
	if len(res.Body()) != 0 || strings.Contains(res.String(), "m=audio") {
		t.Errorf("%s: SDP the far end wrote crossed the proxy: %q", what, res.Body())
	}
}

// A 2xx with SDP to a body-less UPDATE or PRACK, and a refusal with SDP to
// an UPDATE that carried SDP, reach the requester without a body.
func TestResponseSDPNotRelayedVerbatim(t *testing.T) {
	t.Run("200 to a body-less UPDATE", func(t *testing.T) {
		r := startUpdRig(t)
		r.h.fs.setUpdateHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
			_ = tx.Respond(sdpResponse(r.h.fs, req, 200))
			return true
		})
		res := r.phoneUpdate(t, 2, "")
		if res.StatusCode != 200 {
			t.Fatalf("UPDATE: got %d, want 200", res.StatusCode)
		}
		assertNoSDP(t, "200 to UPDATE", res)
		r.end(t)
	})
	t.Run("200 to a body-less PRACK", func(t *testing.T) {
		r := startUpdRig(t)
		r.h.fs.setPrackHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
			_ = tx.Respond(sdpResponse(r.h.fs, req, 200))
			return true
		})
		pr := prackFor(r.invite, r.res, 2, "127.0.0.1", 0)
		res := r.phone.do(t, pr, r.h.publicUDP)
		if res.StatusCode != 200 {
			t.Fatalf("PRACK: got %d, want 200", res.StatusCode)
		}
		assertNoSDP(t, "200 to PRACK", res)
		r.end(t)
	})
	t.Run("488 with SDP to an UPDATE with SDP", func(t *testing.T) {
		r := startUpdRig(t)
		r.h.fs.setUpdateHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
			_ = tx.Respond(sdpResponse(r.h.fs, req, 488))
			return true
		})
		res := r.phoneUpdate(t, 2, sdpWith(udpPort(r.phoneRTP), "sendrecv"))
		if res.StatusCode != 488 {
			t.Fatalf("UPDATE: got %d, want 488", res.StatusCode)
		}
		assertNoSDP(t, "488 to UPDATE", res)
		r.end(t)
	})
}

// The same on a carrier leg: nothing of the carrier's SDP reaches the
// switch in a response to a PRACK or UPDATE.
func TestOutboundResponseSDPNotRelayed(t *testing.T) {
	o := startOutboundRig(t)
	answerWithTag(o.carrier)
	res := o.fs.call(t, o.ruri("+442071234567"), o.privateSIP, phoneOfferSDP(o.fs.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	o.fs.sendAckTo2xx(t, res)
	waitReceived(t, o.carrier, sip.ACK, 1)

	send := func(method sip.RequestMethod, cseq uint32, body string) *sip.Response {
		var r *sip.Request
		if method == sip.PRACK {
			r = uacRequestFrom(sip.PRACK, res, cseq, o.fs)
			r.AppendHeader(sip.NewHeader("RAck", "1 1 INVITE"))
		} else if body != "" {
			r = switchUpdateFrom(o.fs, res, cseq, body)
		} else {
			r = uacRequestFrom(sip.UPDATE, res, cseq, o.fs)
		}
		return switchSend(t, o.fs, r, res)
	}

	o.carrier.setUpdateHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		_ = tx.Respond(sdpResponse(o.carrier, req, 200))
		return true
	})
	assertNoSDP(t, "carrier 200 to a body-less UPDATE", send(sip.UPDATE, 2, ""))

	o.carrier.setPrackHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		_ = tx.Respond(sdpResponse(o.carrier, req, 200))
		return true
	})
	assertNoSDP(t, "carrier 200 to a PRACK", send(sip.PRACK, 3, ""))

	o.carrier.setUpdateHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		_ = tx.Respond(sdpResponse(o.carrier, req, 488))
		return true
	})
	r488 := send(sip.UPDATE, 4, sdpWith(o.fs.rtpPort, "sendrecv"))
	if r488.StatusCode != 488 {
		t.Errorf("UPDATE with SDP: got %d, want 488", r488.StatusCode)
	}
	assertNoSDP(t, "carrier 488 to an UPDATE with SDP", r488)
	if bye := o.fs.uacBye(t, res); bye.StatusCode != 200 {
		t.Errorf("BYE: %d", bye.StatusCode)
	}
	waitForRelease(t, o.harness)
}

// uacRequestFrom builds a body-less in-dialog request from the fake switch,
// as the UAC of the call whose 200 is res.
func uacRequestFrom(method sip.RequestMethod, res *sip.Response, cseq uint32, f *fakeSwitch) *sip.Request {
	r := switchUpdateFrom(f, res, cseq, "")
	r.Method = method
	r.CSeq().MethodName = method
	r.RemoveHeader("Content-Type")
	r.SetBody(nil)
	return r
}

// A retransmitted ACK (the first never reached the callee, which resends its
// 2xx) is restated with the same rebuilt answer, not stripped, and the media
// is left alone.
func TestRetransmittedACKRestatesAnswer(t *testing.T) {
	t.Run("initial INVITE", func(t *testing.T) {
		o := startOfferlessToSwitch(t, func(h *harness) func(*sip.Request, sip.ServerTransaction) bool {
			return offerIn200(h.fs, "uas-ol-dup", sdpWith(h.fs.rtpPort, "sendrecv"))
		})
		res := o.call.final200(t)
		sess := waitForDialog(t, o.h, o.invite.CallID().Value()).session()
		phoneAck(t, o.h, o.phone, o.invite, res, o.phoneAnswer())
		phoneAck(t, o.h, o.phone, o.invite, res, o.phoneAnswer())
		acks := waitReceived(t, o.h.fs, sip.ACK, 2)
		if len(acks[0].Body()) == 0 || string(acks[0].Body()) != string(acks[1].Body()) {
			t.Errorf("the retransmitted ACK carried a different answer:\n%s\n---\n%s", acks[0].Body(), acks[1].Body())
		}
		if !relayReaches(t, o.phoneRTP, loopback(sess.publicPort), o.fsRTP, rtpPacket(0, 400, 160)) {
			t.Error("media broke after the retransmitted ACK")
		}
		if r := o.phone.do(t, buildBye(o.phone, o.invite, res), o.h.publicUDP); r.StatusCode != 200 {
			t.Errorf("BYE: %d", r.StatusCode)
		}
		waitForRelease(t, o.h)
	})
	t.Run("re-INVITE", func(t *testing.T) {
		r := startUpdRig(t)
		req, res := offerlessReInvite(t, r, r.h.fs.rtpPort)
		answer := sdpWith(udpPort(r.phoneRTP), "sendrecv")
		phoneAck(t, r.h, r.phone, req, res, answer)
		phoneAck(t, r.h, r.phone, req, res, answer)
		acks := waitReceived(t, r.h.fs, sip.ACK, 3)
		if len(acks[1].Body()) == 0 || string(acks[1].Body()) != string(acks[2].Body()) {
			t.Errorf("the retransmitted ACK carried a different answer:\n%s\n---\n%s", acks[1].Body(), acks[2].Body())
		}
		r.end(t)
	})
}

func assertStrippedBody(t *testing.T, what string, res *sip.Response) {
	t.Helper()
	assertNoSDP(t, what, res)
	if len(res.Body()) != 0 {
		t.Errorf("%s: body = %q, want empty", what, res.Body())
	}
	if ct := res.GetHeader("Content-Type"); ct != nil {
		t.Errorf("%s: Content-Type = %q, want removed", what, ct.Value())
	}
}

func responseWithBody(req *sip.Request, code int, reason, ctype, body string) *sip.Response {
	res := sip.NewResponseFromRequest(req, code, reason, []byte(body))
	if ctype != "" {
		res.AppendHeader(sip.NewHeader("Content-Type", ctype))
	}
	return res
}

// Issue #577: a refusal (3xx+) on an INVITE or re-INVITE is never negotiated
// and is relayed with its own status and without its body, whether the body
// is text/plain or application/sdp.
func TestInviteRefusalBodyNotNegotiated(t *testing.T) {
	cases := []struct {
		name   string
		code   int
		reason string
		ctype  string
		body   string
	}{
		{"486 text", 486, "Busy Here", "text/plain", "busy"},
		{"503 text", 503, "Service Unavailable", "text/plain", "overloaded"},
		{"486 sdp", 486, "Busy Here", "application/sdp", unusableSDP},
	}
	for _, tc := range cases {
		t.Run("INVITE/"+tc.name, func(t *testing.T) {
			h := startHarness(t, false)
			phone := newUDPClient(t)
			h.fs.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
				_ = tx.Respond(responseWithBody(req, tc.code, tc.reason, tc.ctype, tc.body))
				return true
			})
			res := phone.do(t, phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(freePort(t))), h.publicUDP)
			if res.StatusCode != tc.code {
				t.Fatalf("got %d, want %d", res.StatusCode, tc.code)
			}
			assertStrippedBody(t, tc.name, res)
			waitForRelease(t, h)
		})
	}

	reCases := []struct {
		name   string
		code   int
		reason string
		ctype  string
		body   string
	}{
		{"486 text", 486, "Busy Here", "text/plain", "busy"},
		{"491 text", 491, "Request Pending", "text/plain", "glare"},
		{"486 sdp", 486, "Busy Here", "application/sdp", unusableSDP},
	}
	for _, tc := range reCases {
		t.Run("re-INVITE/"+tc.name, func(t *testing.T) {
			r := startUpdRig(t)
			c := switchCancelRig(r.h, r.h.fs)
			c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
			c.update = func(cseq uint32) int {
				return r.phoneUpdate(t, cseq, sdpWith(udpPort(r.phoneRTP), "sendrecv")).StatusCode
			}
			c.end = func() { r.end(t) }
			c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
				_ = tx.Respond(responseWithBody(req, tc.code, tc.reason, tc.ctype, tc.body))
			})
			before := c.mediaState()
			req := r.phoneRequest(sip.INVITE, 2, movingOffer(t))
			req.SetDestination(r.h.publicUDP)
			res := r.phone.do(t, req, r.h.publicUDP)
			if res.StatusCode != tc.code {
				t.Fatalf("got %d, want %d", res.StatusCode, tc.code)
			}
			assertStrippedBody(t, tc.name, res)
			if n := len(c.got(sip.CANCEL, 2)); n != 0 {
				t.Errorf("the switch saw %d CANCEL(s), want 0", n)
			}
			c.checkGoesOn(t, before, 0)
		})
	}
}

// Issue #577: a 1xx whose Content-Type is not application/sdp is relayed
// without its body and the exchange completes when the 200 OK arrives.
func TestInviteNonSDPProvisionalRelayed(t *testing.T) {
	t.Run("INVITE", func(t *testing.T) {
		h := startHarness(t, false)
		phone := newUDPClient(t)
		h.fs.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
			_ = tx.Respond(responseWithBody(req, 180, "Ringing", "text/plain", "ringing"))
			time.Sleep(300 * time.Millisecond)
			ok := sdpResponse(h.fs, req, 200)
			ok.Reason = "OK"
			ok.AppendHeader(&sip.ContactHeader{Address: sip.Uri{User: "gw", Host: hostOf(h.fs.addr), Port: portOf(h.fs.addr)}})
			_ = tx.Respond(ok)
			return true
		})
		inv := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(freePort(t)))
		call := phoneUAC(t, h, phone, inv)
		var saw180 bool
		var final *sip.Response
		for final == nil {
			res := call.next(t, 3*time.Second)
			switch {
			case res.StatusCode == 100:
			case res.StatusCode == 180:
				saw180 = true
				assertStrippedBody(t, "180 to INVITE", res)
			case res.StatusCode >= 200:
				final = res
			}
		}
		if !saw180 {
			t.Error("never saw 180 Ringing")
		}
		if final.StatusCode != 200 {
			t.Fatalf("final = %d, want 200", final.StatusCode)
		}
		if len(final.Body()) == 0 || !isSDPBody(final) {
			t.Errorf("200 OK missing rebuilt SDP body")
		}
		if n := len(h.fs.received(sip.CANCEL)); n != 0 {
			t.Errorf("the switch saw %d CANCEL(s), want 0", n)
		}
		phoneAck(t, h, phone, inv, final, "")
		if r := phone.do(t, buildBye(phone, inv, final), h.publicUDP); r.StatusCode != 200 {
			t.Errorf("BYE: got %d, want 200", r.StatusCode)
		}
		waitForRelease(t, h)
	})

	t.Run("re-INVITE", func(t *testing.T) {
		r := startUpdRig(t)
		c := switchCancelRig(r.h, r.h.fs)
		c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
			_ = tx.Respond(responseWithBody(req, 180, "Ringing", "text/plain", "ringing"))
			time.Sleep(300 * time.Millisecond)
			_ = tx.Respond(c.far2xx(req, sdpWith(r.h.fs.rtpPort, "sendrecv")))
		})
		req := r.phoneRequest(sip.INVITE, 2, movingOffer(t))
		call := phoneUAC(t, r.h, r.phone, req)
		var saw180 bool
		var final *sip.Response
		for final == nil {
			res := call.next(t, 3*time.Second)
			switch {
			case res.StatusCode == 100:
			case res.StatusCode == 180:
				saw180 = true
				assertStrippedBody(t, "180 to re-INVITE", res)
			case res.StatusCode >= 200:
				final = res
			}
		}
		if !saw180 {
			t.Error("never saw 180 Ringing")
		}
		if final.StatusCode != 200 {
			t.Fatalf("final = %d, want 200", final.StatusCode)
		}
		if len(final.Body()) == 0 || !isSDPBody(final) {
			t.Errorf("200 OK missing rebuilt SDP body")
		}
		if n := len(c.got(sip.CANCEL, 2)); n != 0 {
			t.Errorf("the switch saw %d CANCEL(s), want 0", n)
		}
		phoneAck(t, r.h, r.phone, req, final, "")
		waitReceived(t, r.h.fs, sip.ACK, 2)
		r.end(t)
	})
}

func assertRelayedSDP(t *testing.T, what string, res *sip.Response) {
	t.Helper()
	if len(res.Body()) == 0 || !strings.Contains(string(res.Body()), "m=audio") {
		t.Errorf("%s: body = %q, want SDP", what, res.Body())
	}
}

// A 1xx with SDP and no Content-Type is still an answer. A missing header
// must not strip the early body or turn the call into a 488.
func TestInviteSDPProvisionalWithoutContentType(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body200 bool
	}{{"200 without a body", false}, {"200 with SDP", true}} {
		t.Run("INVITE/"+tc.name, func(t *testing.T) {
			h := startHarness(t, false)
			phone := newUDPClient(t)
			h.fs.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
				_ = tx.Respond(responseWithBody(req, 183, "Session Progress", "", sdpWith(h.fs.rtpPort, "sendrecv")))
				time.Sleep(300 * time.Millisecond)
				var ok *sip.Response
				if tc.body200 {
					ok = sdpResponse(h.fs, req, 200)
					ok.Reason = "OK"
				} else {
					ok = sip.NewResponseFromRequest(req, 200, "OK", nil)
				}
				ok.AppendHeader(&sip.ContactHeader{Address: sip.Uri{User: "gw", Host: hostOf(h.fs.addr), Port: portOf(h.fs.addr)}})
				_ = tx.Respond(ok)
				return true
			})
			inv := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(freePort(t)))
			call := phoneUAC(t, h, phone, inv)
			var saw183 bool
			var final *sip.Response
			for final == nil {
				res := call.next(t, 3*time.Second)
				switch {
				case res.StatusCode == 100:
				case res.StatusCode == 183:
					saw183 = true
					assertRelayedSDP(t, "183 to INVITE", res)
				case res.StatusCode >= 200:
					final = res
				}
			}
			if !saw183 {
				t.Error("never saw 183 Session Progress")
			}
			if final.StatusCode != 200 {
				t.Fatalf("final = %d, want 200", final.StatusCode)
			}
			assertRelayedSDP(t, "200 to INVITE", final)
			if n := len(h.fs.received(sip.CANCEL)); n != 0 {
				t.Errorf("the switch saw %d CANCEL(s), want 0", n)
			}
			phoneAck(t, h, phone, inv, final, "")
			if r := phone.do(t, buildBye(phone, inv, final), h.publicUDP); r.StatusCode != 200 {
				t.Errorf("BYE: got %d, want 200", r.StatusCode)
			}
			waitForRelease(t, h)
		})
	}

	t.Run("re-INVITE", func(t *testing.T) {
		r := startUpdRig(t)
		c := switchCancelRig(r.h, r.h.fs)
		c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
			_ = tx.Respond(responseWithBody(req, 183, "Session Progress", "", sdpWith(r.h.fs.rtpPort, "sendrecv")))
			time.Sleep(300 * time.Millisecond)
			_ = tx.Respond(c.far2xx(req, sdpWith(r.h.fs.rtpPort, "sendrecv")))
		})
		req := r.phoneRequest(sip.INVITE, 2, movingOffer(t))
		call := phoneUAC(t, r.h, r.phone, req)
		var saw183 bool
		var final *sip.Response
		for final == nil {
			res := call.next(t, 3*time.Second)
			switch {
			case res.StatusCode == 100:
			case res.StatusCode == 183:
				saw183 = true
				assertRelayedSDP(t, "183 to re-INVITE", res)
			case res.StatusCode >= 200:
				final = res
			}
		}
		if !saw183 {
			t.Error("never saw 183 Session Progress")
		}
		if final.StatusCode != 200 {
			t.Fatalf("final = %d, want 200", final.StatusCode)
		}
		assertRelayedSDP(t, "200 to re-INVITE", final)
		if n := len(c.got(sip.CANCEL, 2)); n != 0 {
			t.Errorf("the switch saw %d CANCEL(s), want 0", n)
		}
		phoneAck(t, r.h, r.phone, req, final, "")
		waitReceived(t, r.h.fs, sip.ACK, 2)
		r.end(t)
	})
}
