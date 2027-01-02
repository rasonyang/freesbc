package edge

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Issue #521: a requester that CANCELs its own re-INVITE gets 200 and 487
// from sipgo. The far end must be CANCELled too, a 2xx that crosses the CANCEL
// is ACKed and goes no further, the ACK to the 487 stays here, and the call
// goes on with the media and the offer slot it had.

// cancelRig is a confirmed call seen from one direction: the side that sends
// the re-INVITE and CANCELs it, and the far end.
type cancelRig struct {
	h    *harness
	d    *dialog
	cli  *sipgo.Client // the requester's
	leak []string      // addresses the far end may not see; nil for the switch

	// request is a re-INVITE ready to send, with CSeq 2.
	request func(body string) *sip.Request
	// update sends an UPDATE offer from the requester.
	update func(cseq uint32) int
	// onFar handles the re-INVITE at the far end.
	onFar func(hook func(req *sip.Request, tx sip.ServerTransaction))
	// received is what the far end got; farSend sends it one more response.
	received func(m sip.RequestMethod) []*sip.Request
	farSend  func(res *sip.Response)
	contact  sip.Uri // the far end's
	end      func()

	mu    sync.Mutex
	extra []*sip.Request // CANCELs the far end's transaction layer consumed
}

func (c *cancelRig) got(m sip.RequestMethod, cseq uint32) (out []*sip.Request) {
	c.mu.Lock()
	all := append([]*sip.Request(nil), c.extra...)
	c.mu.Unlock()
	for _, r := range append(all, c.received(m)...) {
		if r.Method == m && (cseq == 0 || fsip.CSeqNumber(r) == cseq) {
			out = append(out, r)
		}
	}
	return out
}

func switchCancelRig(h *harness, f *fakeSwitch) *cancelRig {
	return &cancelRig{h: h,
		onFar: func(hook func(*sip.Request, sip.ServerTransaction)) {
			f.setInviteHook(auditTaggedAnswerHook(f, nil, hook))
		},
		received: f.received,
		farSend:  func(res *sip.Response) { _ = f.srv.TransportLayer().WriteMsg(res) },
		contact:  sip.Uri{User: "gw", Host: hostOf(f.addr), Port: portOf(f.addr)},
	}
}

func phoneToSwitchCancelRig(t *testing.T) *cancelRig {
	r := startUpdRig(t)
	c := switchCancelRig(r.h, r.h.fs)
	c.d, c.cli = waitForDialog(t, r.h, fsip.CallID(r.invite)), r.phone.cli
	c.request = func(body string) *sip.Request {
		req := r.phoneRequest(sip.INVITE, 2, body)
		req.SetDestination(r.h.publicUDP)
		return req
	}
	c.update = func(cseq uint32) int {
		return r.phoneUpdate(t, cseq, sdpWith(udpPort(r.phoneRTP), "sendrecv")).StatusCode
	}
	c.end = func() { r.end(t) }
	return c
}

func switchToPhoneCancelRig(t *testing.T) *cancelRig {
	r := startUpdRig(t)
	c := &cancelRig{h: r.h, d: waitForDialog(t, r.h, fsip.CallID(r.invite)), cli: r.h.fs.cli,
		leak: []string{r.h.privateSIP, r.h.fs.addr}, contact: r.phone.contactURI("1001")}
	c.request = func(body string) *sip.Request {
		return auditInDialogRequest(t, r.h.fs, sip.INVITE, r.upInv, r.fsTag, 2, body)
	}
	c.update = func(cseq uint32) int {
		return r.switchUpdate(t, cseq, sdpWith(r.h.fs.rtpPort, "sendrecv")).StatusCode
	}
	c.onFar = func(hook func(*sip.Request, sip.ServerTransaction)) {
		r.phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
			switch {
			case req.Method == sip.INVITE:
				hook(req, tx)
			case req.Method == sip.UPDATE:
				res := sip.NewResponseFromRequest(req, 200, "OK", []byte(phoneOfferSDP(udpPort(r.phoneRTP))))
				res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
				res.AppendHeader(&sip.ContactHeader{Address: r.phone.contactURI("1001")})
				_ = tx.Respond(res)
			default:
				_ = tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
			}
		})
	}
	var seen []*sip.Request
	c.received = func(sip.RequestMethod) []*sip.Request {
		for {
			select {
			case req := <-r.phone.inbound:
				seen = append(seen, req)
			default:
				return seen
			}
		}
	}
	c.farSend = func(res *sip.Response) { _ = r.phone.srv.TransportLayer().WriteMsg(res) }
	c.end = func() { r.end(t) }
	return c
}

// switchToCarrierCancelRig is a call to a carrier, whose leg has identifiers
// of its own (hide.go).
func switchToCarrierCancelRig(t *testing.T) *cancelRig {
	o := startOutboundRig(t)
	answerWithTag(o.carrier)
	res := o.fs.call(t, o.ruri("+442071234567"), o.privateSIP, phoneOfferSDP(o.fs.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	o.fs.sendAckTo2xx(t, res)
	waitReceived(t, o.carrier, sip.ACK, 1)
	c := switchCancelRig(o.harness, o.carrier)
	c.d, c.cli = waitForDialog(t, o.harness, fsip.CallID(res)), o.fs.cli
	c.leak = []string{o.privateSIP, o.fs.addr, o.cs.addr}
	c.request = func(body string) *sip.Request {
		req := switchUpdateFrom(o.fs, res, 2, body)
		req.Method, req.CSeq().MethodName = sip.INVITE, sip.INVITE
		if body == "" {
			req.RemoveHeader("Content-Type")
		}
		req.SetTransport("UDP")
		req.SetDestination(o.fs.inDialogDest(t, req, res))
		req.Laddr = sip.Addr{IP: net.ParseIP(hostOf(o.fs.addr)), Port: portOf(o.fs.addr)}
		return req
	}
	c.update = func(cseq uint32) int {
		up := switchUpdateFrom(o.fs, res, cseq, sdpWith(o.fs.rtpPort, "sendrecv"))
		return switchSend(t, o.fs, up, res).StatusCode
	}
	c.end = func() {
		if bye := o.fs.uacBye(t, res); bye.StatusCode != 200 {
			t.Errorf("BYE: %d", bye.StatusCode)
		}
		waitForRelease(t, o.harness)
	}
	return c
}

// tcpPhoneToSwitchCancelRig is a phone on a TCP connection.
func tcpPhoneToSwitchCancelRig(t *testing.T) *cancelRig {
	h := startStreamHarness(t, streamOpts{tcp: true})
	h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, nil, nil))
	phone := newStreamClient(t, "tcp")
	dest := h.streamAddr("tcp")
	if res := phone.do(t, phone.buildRegister("1001", "example.com", 600, ""), dest); res.StatusCode != 200 {
		t.Fatalf("REGISTER: %d", res.StatusCode)
	}
	rtp := listenRTP(t, freePort(t))
	invite := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(udpPort(rtp)))
	res := phone.do(t, invite, dest)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	sendAck(t, phone, invite, res, dest)
	waitReceived(t, h.fs, sip.ACK, 1)
	c := switchCancelRig(h, h.fs)
	c.d, c.cli = waitForDialog(t, h, fsip.CallID(invite)), phone.cli
	build := func(m sip.RequestMethod, cseq uint32, body string) *sip.Request {
		req := uacRequest(m, invite, res, cseq, "127.0.0.1", 0)
		req.Via().Transport = "TCP"
		req.AppendHeader(&sip.ContactHeader{Address: phone.contactURI("1001")})
		if body != "" {
			req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			req.SetBody([]byte(body))
		}
		req.SetTransport("TCP")
		req.SetDestination(dest)
		return req
	}
	c.request = func(body string) *sip.Request { return build(sip.INVITE, 2, body) }
	c.update = func(cseq uint32) int {
		return phone.do(t, build(sip.UPDATE, cseq, sdpWith(udpPort(rtp), "sendrecv")), dest).StatusCode
	}
	c.end = func() {
		if r := phone.do(t, buildBye(phone, invite, res), dest); r.StatusCode != 200 {
			t.Errorf("BYE: %d", r.StatusCode)
		}
		waitForRelease(t, h)
	}
	return c
}

var cancelRigs = []struct {
	name  string
	start func(t *testing.T) *cancelRig
}{
	{"phone to switch", phoneToSwitchCancelRig},
	{"switch to phone", switchToPhoneCancelRig},
	{"switch to carrier", switchToCarrierCancelRig},
	{"tcp phone to switch", tcpPhoneToSwitchCancelRig},
}

// movingOffer is a re-INVITE body that would put the requester on hold at
// another address if it were applied.
func movingOffer(t *testing.T) string { return sdpWith(freePort(t), "sendonly") }

// far2xx is the far end's 200 to req, with body as its SDP.
func (c *cancelRig) far2xx(req *sip.Request, body string) *sip.Response {
	res := sip.NewResponseFromRequest(req, 200, "OK", []byte(body))
	res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	res.AppendHeader(&sip.ContactHeader{Address: c.contact})
	return res
}

// ringUntilCancelled answers 183 and leaves the final to the CANCEL's 487.
func (c *cancelRig) ringUntilCancelled(req *sip.Request, tx sip.ServerTransaction) {
	done := make(chan struct{})
	tx.OnCancel(func(r *sip.Request) {
		c.mu.Lock()
		c.extra = append(c.extra, r.Clone())
		c.mu.Unlock()
		close(done)
	})
	_ = tx.Respond(sip.NewResponseFromRequest(req, 183, "Session Progress", nil))
	select {
	case <-done:
	case <-time.After(8 * time.Second):
	}
}

// mediaState is where the media goes and who may talk.
func (c *cancelRig) mediaState() string {
	c.d.tab.mu.Lock()
	talk := c.d.talk
	c.d.tab.mu.Unlock()
	sess := c.d.session()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return fmt.Sprint(sess.applied, talk)
}

func (c *cancelRig) slotFree() bool {
	c.d.tab.mu.Lock()
	defer c.d.tab.mu.Unlock()
	return c.d.reInviteOffers == 0 && c.d.owed == nil
}

// sendAndCancel sends req, waits for the 183 and CANCELs it. It returns the
// re-INVITE as the far end got it.
func (c *cancelRig) sendAndCancel(t *testing.T, req *sip.Request) *sip.Request {
	t.Helper()
	call := startUAC(t, c.cli, req)
	call.provisional(t, 183)
	c.sendCancel(t, req)
	for {
		if res := call.next(t, 3*time.Second); res.StatusCode >= 200 {
			if res.StatusCode != 487 {
				t.Fatalf("the requester got %d, want 487", res.StatusCode)
			}
			break
		}
	}
	return c.got(sip.INVITE, 0)[len(c.got(sip.INVITE, 0))-1]
}

func (c *cancelRig) sendCancel(t *testing.T, req *sip.Request) {
	t.Helper()
	cn := buildCancelFor(req)
	cn.SetTransport(req.Transport())
	cn.SetDestination(req.Destination())
	cn.Laddr = req.Laddr
	call := startUAC(t, c.cli, cn)
	if res := call.next(t, 3*time.Second); res.StatusCode != 200 {
		t.Fatalf("CANCEL: got %d, want 200", res.StatusCode)
	}
}

// checkCancel checks the one CANCEL at the far end against the re-INVITE it
// got there.
func (c *cancelRig) checkCancel(t *testing.T, fwd *sip.Request) {
	t.Helper()
	waitFor(t, 3*time.Second, "a CANCEL at the far end", func() bool { return len(c.got(sip.CANCEL, 0)) > 0 })
	cancels := c.got(sip.CANCEL, 0)
	if len(cancels) != 1 {
		t.Fatalf("the far end saw %d CANCELs, want 1", len(cancels))
	}
	cn := cancels[0]
	if got, want := cn.Via().Value(), fwd.Via().Value(); got != want {
		t.Errorf("CANCEL Via %q, want the forwarded re-INVITE's %q", got, want)
	}
	if cn.Recipient.String() != fwd.Recipient.String() {
		t.Errorf("CANCEL Request-URI %s, want %s", cn.Recipient.String(), fwd.Recipient.String())
	}
	for _, name := range []string{"From", "To", "Call-ID"} {
		if got, want := headerValue(cn, name), headerValue(fwd, name); got != want {
			t.Errorf("CANCEL %s %q, want the forwarded re-INVITE's %q", name, got, want)
		}
	}
	if fsip.CSeqNumber(cn) != fsip.CSeqNumber(fwd) {
		t.Errorf("CANCEL CSeq %d, want %d", fsip.CSeqNumber(cn), fsip.CSeqNumber(fwd))
	}
	if a := portLeak(cn.String(), c.leak...); a != "" {
		t.Errorf("the CANCEL shows %s:\n%s", a, cn.String())
	}
}

// checkGoesOn checks that the call is as it was and takes a new offer.
// acks is how many ACKs the re-INVITE has at the far end.
func (c *cancelRig) checkGoesOn(t *testing.T, before string, acks int) {
	t.Helper()
	waitFor(t, 3*time.Second, "the offer slot to be free", c.slotFree)
	time.Sleep(300 * time.Millisecond) // for an ACK or BYE that should not come
	if n := len(c.got(sip.ACK, 2)); n != acks {
		t.Errorf("the far end saw %d ACK(s) to the re-INVITE, want %d", n, acks)
	}
	if n := len(c.got(sip.BYE, 0)); n != 0 {
		t.Errorf("the far end got %d BYE(s), want the call kept", n)
	}
	if after := c.mediaState(); after != before {
		t.Errorf("the cancelled re-INVITE moved the media or the hold: %s, was %s", after, before)
	}
	if code := c.update(3); code != 200 {
		t.Errorf("the next UPDATE offer: got %d, want 200", code)
	}
	c.end()
}

// The far end rings and answers the CANCEL with a 487.
func TestReInviteCancelReachesFarEnd(t *testing.T) {
	for _, tc := range cancelRigs {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.start(t)
			c.onFar(c.ringUntilCancelled)
			before := c.mediaState()
			fwd := c.sendAndCancel(t, c.request(movingOffer(t)))
			c.checkCancel(t, fwd)
			c.checkGoesOn(t, before, 0)
		})
	}
}

// The far end's 200 crosses the CANCEL: it is ACKed once whatever it carries.
func TestReInviteCancelCrossing2xx(t *testing.T) {
	for _, tc := range cancelRigs {
		for _, kind := range []string{"answer", "unusable answer", "offer"} {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				c := tc.start(t)
				offer, body := movingOffer(t), sdpWith(freePort(t), "recvonly")
				switch kind {
				case "unusable answer":
					body = "not SDP"
				case "offer":
					offer = ""
				}
				ok := make(chan *sip.Response, 1)
				c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
					_ = tx.Respond(sip.NewResponseFromRequest(req, 183, "Session Progress", nil))
					ok <- c.far2xx(req, body)
					// No final on the transaction: the test sends the 200.
				})
				before := c.mediaState()
				fwd := c.sendAndCancel(t, c.request(offer))
				c.checkCancel(t, fwd)
				res := <-ok
				c.farSend(res)
				waitFor(t, 3*time.Second, "the ACK to the 200", func() bool { return len(c.got(sip.ACK, 2)) > 0 })
				c.checkGoesOn(t, before, 1)
			})
		}
	}
}

// recConn is the connection of a server transaction a test drives itself.
type recConn struct {
	mu   sync.Mutex
	sent []int
}

func (c *recConn) WriteMsg(m sip.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, m.(*sip.Response).StatusCode)
	return nil
}

func (c *recConn) finals() (out []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, code := range c.sent {
		if code >= 200 {
			out = append(out, code)
		}
	}
	return out
}

func (c *recConn) LocalAddr() net.Addr    { return &net.UDPAddr{} }
func (c *recConn) Ref(int) int            { return 1 }
func (c *recConn) TryClose() (int, error) { return 1, nil }
func (c *recConn) Close() error           { return nil }

// placedTx is sipgo's own server transaction, lock and state machine
// included, with a hook just before a provisional, just before and after a
// final is handed to it, and around the registration of the CANCEL hook.
type placedTx struct {
	*sip.ServerTx
	beforeProvisional, beforeFinal, afterFinal, beforeHook, afterHook func()
}

func call(f func()) {
	if f != nil {
		f()
	}
}

func (p *placedTx) Respond(res *sip.Response) error {
	if res.StatusCode < 200 {
		call(p.beforeProvisional)
		return p.ServerTx.Respond(res)
	}
	call(p.beforeFinal)
	err := p.ServerTx.Respond(res)
	call(p.afterFinal)
	return err
}

func (p *placedTx) OnCancel(f sip.FnTxCancel) bool {
	call(p.beforeHook)
	ok := p.ServerTx.OnCancel(f)
	call(p.afterHook)
	return ok
}

// placedReInvite runs a re-INVITE from the phone of r through guard on a
// placedTx, set up by place, which gets the function that delivers the
// phone's CANCEL. It returns the finals sent, and leaves the ACK of the final
// on the INVITE's branch to the caller.
func placedReInvite(t *testing.T, r *updRig, body string, place func(p *placedTx, cancel func())) (*placedTx, *recConn, *sip.Request) {
	t.Helper()
	req := r.phoneRequest(sip.INVITE, 2, body)
	key, err := sip.ServerTxKeyMake(req)
	if err != nil {
		t.Fatal(err)
	}
	conn := &recConn{}
	p := &placedTx{ServerTx: sip.NewServerTx(key, req, conn, slog.New(slog.DiscardHandler))}
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Terminate)
	place(p, func() { _ = p.Receive(buildCancelFor(req)) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.h.srv.guard(func(req *sip.Request, tx sip.ServerTransaction, _ inbound) {
			r.h.srv.onReInvite(req, tx, false)
		})(req, p)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the re-INVITE handler never returned: the CANCEL hook may be waiting for it")
	}
	return p, conn, req
}

// ackOnBranch is the ACK sipgo matches to the re-INVITE's transaction.
func ackOnBranch(r *updRig, req *sip.Request) *sip.Request {
	ack := r.phoneRequest(sip.ACK, 2, "")
	ack.ReplaceHeader(sip.HeaderClone(req.Via()))
	return ack
}

// The CANCEL takes the transaction after the 2xx has been rebuilt for the
// requester and just before it is sent.
func TestReInviteCancelBeatsRelayedFinal(t *testing.T) {
	for _, kind := range []string{"answer", "unusable answer", "offer"} {
		t.Run(kind, func(t *testing.T) {
			r := startUpdRig(t)
			c := switchCancelRig(r.h, r.h.fs)
			c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
			c.update = func(cseq uint32) int {
				return r.phoneUpdate(t, cseq, sdpWith(udpPort(r.phoneRTP), "sendrecv")).StatusCode
			}
			c.end = func() { r.end(t) }
			offer, body := movingOffer(t), sdpWith(freePort(t), "recvonly")
			switch kind {
			case "unusable answer":
				body = "not SDP"
			case "offer":
				offer = ""
			}
			c.onFar(func(req *sip.Request, tx sip.ServerTransaction) { _ = tx.Respond(c.far2xx(req, body)) })
			before := c.mediaState()
			rejected := r.h.srv.Metrics().Snapshot().ResponsesOut["4xx"]
			p, conn, req := placedReInvite(t, r, offer, func(p *placedTx, cancel func()) { p.beforeFinal = cancel })
			if got := conn.finals(); len(got) != 1 || got[0] != 487 {
				t.Errorf("finals at the phone = %v, want one 487", got)
			}
			if n := r.h.srv.Metrics().Snapshot().ResponsesOut["4xx"]; n != rejected {
				t.Errorf("%d final(s) of FreeSBC's own counted after the CANCEL", n-rejected)
			}
			_ = p.Receive(ackOnBranch(r, req)) // the ACK to the 487
			waitFor(t, 3*time.Second, "the ACK to the 200", func() bool { return len(c.got(sip.ACK, 2)) > 0 })
			if n := len(c.got(sip.CANCEL, 0)); n != 0 {
				t.Errorf("%d CANCEL(s) for a re-INVITE already answered", n)
			}
			c.checkGoesOn(t, before, 1)
		})
	}
}

// The response that loses to the CANCEL must not become the one sipgo resends
// while the ACK to the 487 is missing.
func TestReInviteCancelKeeps487(t *testing.T) {
	early := func(req *sip.Request, body string) *sip.Response {
		res := sip.NewResponseFromRequest(req, 183, "Session Progress", []byte(body))
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		return res
	}
	for _, tc := range []struct {
		name  string
		far   func(c *cancelRig, body string) func(*sip.Request, sip.ServerTransaction)
		place func(p *placedTx, cancel func())
	}{
		{"relayed 2xx", func(c *cancelRig, body string) func(*sip.Request, sip.ServerTransaction) {
			return func(req *sip.Request, tx sip.ServerTransaction) { _ = tx.Respond(c.far2xx(req, body)) }
		}, func(p *placedTx, cancel func()) { p.beforeFinal = cancel }},
		{"relayed 18x", func(c *cancelRig, _ string) func(*sip.Request, sip.ServerTransaction) {
			return c.ringUntilCancelled
		}, func(p *placedTx, cancel func()) { p.beforeProvisional = cancel }},
		{"own 488", func(c *cancelRig, _ string) func(*sip.Request, sip.ServerTransaction) {
			return func(req *sip.Request, tx sip.ServerTransaction) {
				done := make(chan struct{})
				tx.OnCancel(func(*sip.Request) {
					if c.slotFree() {
						t.Error("the offer slot was free before the far end was CANCELled")
					}
					close(done)
				})
				_ = tx.Respond(early(req, "not SDP"))
				select {
				case <-done:
				case <-time.After(8 * time.Second):
					t.Error("the far end was never CANCELled")
				}
			}
		}, func(p *placedTx, cancel func()) { p.beforeFinal = cancel }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startUpdRig(t)
			c := switchCancelRig(r.h, r.h.fs)
			c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
			c.onFar(tc.far(c, sdpWith(freePort(t), "recvonly")))
			p, conn, req := placedReInvite(t, r, movingOffer(t), tc.place)
			waitFor(t, 3*time.Second, "Timer G to resend the final", func() bool { return len(conn.finals()) > 1 })
			_ = p.Receive(req) // the re-INVITE, retransmitted
			conn.mu.Lock()
			sent := append([]int(nil), conn.sent...)
			conn.mu.Unlock()
			if len(sent) > 0 && sent[0] == 100 {
				sent = sent[1:]
			}
			if len(sent) < 3 {
				t.Errorf("sent %v, want the 487, Timer G's and the retransmission's", sent)
			}
			for _, code := range sent {
				if code != 487 {
					t.Errorf("sent %v, want nothing but 487", sent)
					break
				}
			}
			_ = p.Receive(ackOnBranch(r, req))
			waitFor(t, 3*time.Second, "the offer slot to be free", c.slotFree)
			r.end(t)
		})
	}
}

// The CANCEL comes just after the 2xx has gone out: it is too late, the
// exchange stands, and an ACK that reuses the INVITE's branch is forwarded.
func TestReInviteCancelAfterRelayed2xx(t *testing.T) {
	r := startUpdRig(t)
	c := switchCancelRig(r.h, r.h.fs)
	c.d = waitForDialog(t, r.h, fsip.CallID(r.invite))
	phonePort, farPort := freePort(t), freePort(t)
	c.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
		_ = tx.Respond(c.far2xx(req, sdpWith(farPort, "recvonly")))
	})
	p, conn, req := placedReInvite(t, r, sdpWith(phonePort, "sendonly"), func(p *placedTx, cancel func()) { p.afterFinal = cancel })
	if got := conn.finals(); len(got) == 0 || got[0] != 200 {
		t.Fatalf("finals at the phone = %v, want 200", got)
	}
	if n := len(c.got(sip.ACK, 2)); n != 0 {
		t.Errorf("FreeSBC ACKed a 200 it relayed (%d)", n)
	}
	var want [2]netip.AddrPort
	want[planePublic] = netip.AddrPortFrom(mustAddr("127.0.0.1"), uint16(phonePort))
	want[planePrivate] = netip.AddrPortFrom(mustAddr("127.0.0.1"), uint16(farPort))
	if got := c.mediaState(); got != fmt.Sprint(want, talkState{}) {
		t.Errorf("media after the re-INVITE = %s, want %v on hold", got, want)
	}
	_ = p.Receive(ackOnBranch(r, req))
	waitFor(t, 3*time.Second, "the phone's ACK", func() bool { return len(c.got(sip.ACK, 2)) == 1 })
	r.end(t)
}

// The CANCEL wins against the 408 of the backstop: one final, one CANCEL.
func TestReInviteCancelBeatsBackstop(t *testing.T) {
	r := startUpdRig(t)
	c := switchCancelRig(r.h, r.h.fs)
	c.onFar(c.ringUntilCancelled)
	r.h.srv.inviteBackstop.Store(int64(300 * time.Millisecond))
	_, conn, _ := placedReInvite(t, r, movingOffer(t), func(p *placedTx, cancel func()) { p.beforeFinal = cancel })
	if got := conn.finals(); len(got) != 1 || got[0] != 487 {
		t.Errorf("finals at the phone = %v, want one 487", got)
	}
	if n := len(c.got(sip.CANCEL, 0)); n != 1 {
		t.Errorf("the switch saw %d CANCELs, want 1", n)
	}
	r.end(t)
}

// A CANCEL that arrives before the re-INVITE is forwarded: nothing goes out.
func TestReInviteCancelBeforeForward(t *testing.T) {
	for _, tc := range []struct {
		name  string
		place func(p *placedTx, cancel func())
	}{
		{"before the hook is set", func(p *placedTx, cancel func()) { p.beforeHook = cancel }},
		{"after the hook is set", func(p *placedTx, cancel func()) { p.afterHook = cancel }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startUpdRig(t)
			_, conn, _ := placedReInvite(t, r, movingOffer(t), tc.place)
			if got := conn.finals(); len(got) != 1 || got[0] != 487 {
				t.Errorf("finals at the phone = %v, want one 487", got)
			}
			// The switch would see the re-INVITE before this UPDATE.
			if res := r.phoneUpdate(t, 3, sdpWith(udpPort(r.phoneRTP), "sendrecv")); res.StatusCode != 200 {
				t.Errorf("the next UPDATE offer: got %d, want 200", res.StatusCode)
			}
			if n := len(r.h.fs.received(sip.INVITE)); n != 1 {
				t.Errorf("the cancelled re-INVITE reached the switch (%d INVITEs)", n)
			}
			if n := len(r.h.fs.received(sip.CANCEL)); n != 0 {
				t.Errorf("%d CANCEL(s) for a re-INVITE that was never sent", n)
			}
			r.end(t)
		})
	}
}

// Glare: the phone CANCELs its re-INVITE, and the one crossing it from the
// switch is answered and applied.
func TestReInviteCancelLeavesCrossingReInvite(t *testing.T) {
	r := startUpdRig(t)
	c := switchCancelRig(r.h, r.h.fs)
	c.cli = r.phone.cli
	c.onFar(c.ringUntilCancelled)
	phoneMoved, fsMoved := listenRTP(t, freePort(t)), listenRTP(t, freePort(t))
	ringing, answer := make(chan struct{}), make(chan struct{})
	r.phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		if req.Method == sip.INVITE {
			close(ringing)
			select {
			case <-answer:
			case <-time.After(8 * time.Second):
			}
		}
		res := sip.NewResponseFromRequest(req, 200, "OK", []byte(phoneOfferSDP(udpPort(phoneMoved))))
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		res.AppendHeader(&sip.ContactHeader{Address: r.phone.contactURI("1001")})
		_ = tx.Respond(res)
	})
	theirs := startUAC(t, r.h.fs.cli, auditInDialogRequest(t, r.h.fs, sip.INVITE, r.upInv, r.fsTag, 2,
		sdpWith(udpPort(fsMoved), "sendrecv")))
	<-ringing
	mine := r.phoneRequest(sip.INVITE, 2, movingOffer(t))
	mine.SetDestination(r.h.publicUDP)
	c.checkCancel(t, c.sendAndCancel(t, mine))
	close(answer)
	res := theirs.final200(t)
	auditAckInDialog(t, r.h.fs, theirs.req, res)
	if waitInbound(r.phone, sip.ACK, 3*time.Second) == nil {
		t.Error("the phone never got the ACK to its 200")
	}
	if !relayReaches(t, fsMoved, loopback(r.privPort), phoneMoved, rtpPacket(0, 500, 160)) {
		t.Error("switch -> phone audio at the new addresses never arrived")
	}
	r.end(t)
}

// Issue #228 for the re-INVITE: sipgo keeps its CANCEL hook as long as the
// transaction, 32 s after a 2xx, and the hook must not keep the ended call.
func TestEndedDialogNotRetainedByReInviteCancelHook(t *testing.T) {
	r := startUpdRig(t)
	// In its own frame, so no stack slot of the test keeps the record.
	wp := func() weak.Pointer[dialog] {
		re, res := auditPhoneReInvite(t, r.h, r.phone, r.invite, r.res, 2, sdpWith(udpPort(r.phoneRTP), "sendrecv"))
		if res.StatusCode != 200 {
			t.Fatalf("re-INVITE: %d", res.StatusCode)
		}
		sendAck(t, r.phone, re, res, r.h.publicUDP)
		waitReceived(t, r.h.fs, sip.ACK, 2)
		return weak.Make(waitForDialog(t, r.h, fsip.CallID(r.invite)))
	}()
	r.end(t)
	deadline := time.Now().Add(5 * time.Second)
	for wp.Value() != nil && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	if wp.Value() != nil {
		t.Error("the ended dialog is still reachable while the re-INVITE's transaction lingers")
	}
}

// Issue #566: on TCP, sipgo ends the INVITE server transaction as soon as the
// handler returns. A late hop-by-hop ACK to a 487 (CANCEL) or to a local
// refusal (488) arrives with no matching transaction and reaches onAck; it must
// still be absorbed rather than forwarded to the far end.
func TestReInviteLateAckNon2xxTCP(t *testing.T) {
	t.Run("late ACK after CANCEL 487", func(t *testing.T) {
		c := tcpPhoneToSwitchCancelRig(t)
		c.onFar(c.ringUntilCancelled)
		before := c.mediaState()
		re := c.request(movingOffer(t))
		fwd := c.sendAndCancel(t, re)
		c.checkCancel(t, fwd)

		// Wait until the offer slot is free (onReInvite has returned and
		// sipgo has terminated the TCP server transaction).
		waitFor(t, 3*time.Second, "re-INVITE offer slot free", func() bool {
			c.d.tab.mu.Lock()
			defer c.d.tab.mu.Unlock()
			return c.d.reInviteOffers == 0
		})

		// Send a late hop-by-hop ACK carrying the re-INVITE's Via branch.
		ack := sip.NewRequest(sip.ACK, re.Recipient)
		if via := re.Via(); via != nil {
			ack.AppendHeader(via.Clone())
		}
		sip.CopyHeaders("From", re, ack)
		sip.CopyHeaders("To", re, ack)
		sip.CopyHeaders("Call-ID", re, ack)
		ack.AppendHeader(&sip.CSeqHeader{SeqNo: fsip.CSeqNumber(re), MethodName: sip.ACK})
		mf := sip.MaxForwardsHeader(70)
		ack.AppendHeader(&mf)
		ack.SetTransport("TCP")
		ack.SetDestination(re.Destination())
		if err := c.cli.WriteRequest(ack); err != nil {
			t.Fatalf("send late ACK: %v", err)
		}

		// Sync via a subsequent UPDATE so the late ACK has definitely been
		// processed on the TCP connection before checking the switch.
		if code := c.update(3); code != 200 {
			t.Fatalf("UPDATE after late ACK: got %d, want 200", code)
		}
		c.checkGoesOn(t, before, 0)
	})

	t.Run("ACK after local 488 refusal", func(t *testing.T) {
		c := tcpPhoneToSwitchCancelRig(t)
		before := c.mediaState()
		re := c.request("not SDP")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, err := c.cli.TransactionRequest(ctx, re)
		if err != nil {
			t.Fatalf("re-INVITE: %v", err)
		}
		defer tx.Terminate()
		var final *sip.Response
		for res := range tx.Responses() {
			if res.StatusCode >= 200 {
				final = res
				break
			}
		}
		if final == nil || final.StatusCode != 488 {
			t.Fatalf("re-INVITE refusal: got %v, want 488", final)
		}
		// Sync via an UPDATE so the requester's ACK to 488 has been processed.
		if code := c.update(3); code != 200 {
			t.Fatalf("UPDATE after 488: got %d, want 200", code)
		}
		if n := len(c.got(sip.INVITE, 2)); n != 0 {
			t.Errorf("switch saw %d refused re-INVITE(s), want 0", n)
		}
		c.checkGoesOn(t, before, 0)
	})
}
