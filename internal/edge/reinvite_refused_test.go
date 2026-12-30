package edge

import (
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Issue #557: a re-INVITE refused over a provisional answer FreeSBC cannot
// anchor is still open at the far end. It is CANCELled there as at the
// backstop: a 2xx that crosses the CANCEL is only ACKed, the offer slot is held
// until the CANCEL has taken effect, and the call goes on as it was.

var refusedRigs = []struct {
	name  string
	start func(t *testing.T) *cancelRig
}{
	{"phone to switch", phoneToSwitchCancelRig},
	{"switch to phone", switchToPhoneCancelRig},
	{"switch to carrier", switchToCarrierCancelRig},
}

// farAnswer is the far end's response to req, with body as its SDP.
func (c *cancelRig) farAnswer(req *sip.Request, code int, reason, body string) *sip.Response {
	res := sip.NewResponseFromRequest(req, code, reason, []byte(body))
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	res.AppendHeader(&sip.ContactHeader{Address: c.contact})
	return res
}

// progressUntilCancelled answers a 183 with an answer that cannot be anchored
// and leaves the final to the CANCEL's 487. The CANCEL must find the offer slot
// taken.
func (c *cancelRig) progressUntilCancelled(t *testing.T, body string) func(*sip.Request, sip.ServerTransaction) {
	return func(req *sip.Request, tx sip.ServerTransaction) {
		done := make(chan struct{})
		tx.OnCancel(func(r *sip.Request) {
			if c.slotFree() {
				t.Error("the offer slot was free before the far end was CANCELled")
			}
			c.mu.Lock()
			c.extra = append(c.extra, r.Clone())
			c.mu.Unlock()
			close(done)
		})
		_ = tx.Respond(c.farAnswer(req, 183, "Session Progress", body))
		select {
		case <-done:
		case <-time.After(8 * time.Second):
		}
	}
}

// sendRefused sends req and checks that the requester gets a 488 and no
// provisional. It returns the re-INVITE as the far end got it.
func (c *cancelRig) sendRefused(t *testing.T, req *sip.Request) (*uacCall, *sip.Request) {
	t.Helper()
	call := startUAC(t, c.cli, req)
	res := call.next(t, 3*time.Second)
	for res.StatusCode == 100 {
		res = call.next(t, 3*time.Second)
	}
	if res.StatusCode != 488 {
		t.Fatalf("the requester got %d, want 488", res.StatusCode)
	}
	fwd := c.got(sip.INVITE, 2)
	if len(fwd) != 1 {
		t.Fatalf("the far end saw %d re-INVITE(s), want 1", len(fwd))
	}
	return call, fwd[0]
}

// checkNoMore checks that nothing followed the requester's 488.
func checkNoMore(t *testing.T, call *uacCall) {
	t.Helper()
	select {
	case res := <-call.resp:
		t.Errorf("the requester got %d after its 488", res.StatusCode)
	default:
	}
}

// The far end answers the CANCEL with a 487.
func TestReInviteRefusedProvisionalCancelsFarEnd(t *testing.T) {
	for _, tc := range refusedRigs {
		for _, bad := range []struct{ name, body string }{{"no common codec", unusableSDP}, {"not SDP", "not SDP"}} {
			t.Run(tc.name+"/"+bad.name, func(t *testing.T) {
				c := tc.start(t)
				c.onFar(c.progressUntilCancelled(t, bad.body))
				before := c.mediaState()
				call, fwd := c.sendRefused(t, c.request(movingOffer(t)))
				c.checkCancel(t, fwd)
				c.checkGoesOn(t, before, 0)
				checkNoMore(t, call)
			})
		}
	}
}

// The far end's 200 crosses the CANCEL: it and its retransmission are ACKed,
// whatever the body, and go no further.
func TestReInviteRefusedProvisionalCrossing2xx(t *testing.T) {
	for _, tc := range refusedRigs {
		for _, kind := range []string{"answer", "unusable answer"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				c := tc.start(t)
				body := sdpWith(freePort(t), "recvonly")
				if kind == "unusable answer" {
					body = unusableSDP
				}
				ok := make(chan *sip.Response, 1)
				c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
					_ = tx.Respond(c.farAnswer(req, 183, "Session Progress", unusableSDP))
					ok <- c.far2xx(req, body)
					// No final on the transaction: the test sends the 200.
				})
				before := c.mediaState()
				call, fwd := c.sendRefused(t, c.request(movingOffer(t)))
				c.checkCancel(t, fwd)
				res := <-ok
				c.farSend(res.Clone())
				waitFor(t, 3*time.Second, "the ACK to the 200", func() bool { return len(c.got(sip.ACK, 2)) > 0 })
				c.farSend(res.Clone())
				waitFor(t, 3*time.Second, "the ACK to the retransmitted 200", func() bool { return len(c.got(sip.ACK, 2)) > 1 })
				c.checkGoesOn(t, before, 2)
				checkNoMore(t, call)
			})
		}
	}
}

// On the requester's own transaction: the slot is held while the 488 goes
// out, and the 488 is the only final.
func TestReInviteRefusedProvisionalOneFinal(t *testing.T) {
	r := startUpdRig(t)
	c := switchCancelRig(r.h, r.h.fs)
	c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
	c.onFar(c.progressUntilCancelled(t, unusableSDP))
	p, conn, req := placedReInvite(t, r, movingOffer(t), func(p *placedTx, _ func()) {
		p.beforeFinal = func() {
			if c.slotFree() {
				t.Error("the offer slot was free when the 488 went out")
			}
		}
	})
	_ = p.Receive(ackOnBranch(r, req))
	if got := conn.finals(); len(got) != 1 || got[0] != 488 {
		t.Errorf("finals at the phone = %v, want one 488", got)
	}
	if n := len(c.got(sip.CANCEL, 2)); n != 1 {
		t.Errorf("the switch saw %d CANCEL(s), want 1", n)
	}
	if !c.slotFree() {
		t.Error("the offer slot is still held after the handler returned")
	}
	r.end(t)
}

// A final with an unusable body leaves nothing to CANCEL: a 2xx is ACKed and
// ends the call on both sides, any other is relayed without its body and only
// refuses the re-INVITE.
func TestReInviteRefusedFinalIsNotCancelled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		reason string
		want   int
	}{{"2xx", 200, "OK", 488}, {"non-2xx", 486, "Busy Here", 486}} {
		t.Run(tc.name, func(t *testing.T) {
			r := startUpdRig(t)
			c := switchCancelRig(r.h, r.h.fs)
			c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
			c.update = func(cseq uint32) int {
				return r.phoneUpdate(t, cseq, sdpWith(udpPort(r.phoneRTP), "sendrecv")).StatusCode
			}
			c.end = func() { r.end(t) }
			c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
				_ = tx.Respond(c.farAnswer(req, tc.code, tc.reason, unusableSDP))
			})
			before := c.mediaState()
			p, conn, req := placedReInvite(t, r, movingOffer(t), func(p *placedTx, _ func()) {
				p.beforeFinal = func() {
					if !c.slotFree() {
						t.Errorf("the offer slot was still held when the %d went out", tc.want)
					}
				}
			})
			_ = p.Receive(ackOnBranch(r, req))
			if got := conn.finals(); len(got) != 1 || got[0] != tc.want {
				t.Errorf("finals at the phone = %v, want one %d", got, tc.want)
			}
			if tc.code == 200 {
				waitReceived(t, r.h.fs, sip.ACK, 2)
				waitReceived(t, r.h.fs, sip.BYE, 1)
				mustInbound(t, r.phone, sip.BYE)
				waitForRelease(t, r.h)
			} else {
				c.checkGoesOn(t, before, 0)
			}
			if n := len(c.got(sip.CANCEL, 0)); n != 0 {
				t.Errorf("%d CANCEL(s) for a re-INVITE already answered", n)
			}
		})
	}
}
