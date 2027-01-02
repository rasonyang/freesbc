package edge

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/media"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Issue #570: a confirmed call follows its registered client to the source the
// client registers from next.

// followRig is one confirmed call between a registered client and the switch,
// with the switch's ways to send into it.
type followRig struct {
	h      *harness
	phone  *client // the client as the call began
	dest   string  // the listener it registers at
	callID string
	d      *dialog

	// notify, reInvite and bye send the request from the switch and return
	// what it got back; reInvite also ACKs a 2xx.
	notify   func(t *testing.T) *sip.Response
	reInvite func(t *testing.T) *sip.Response
	bye      func(t *testing.T) *sip.Response
	// answer is the client's SDP answer to a re-INVITE.
	answer func(offer []byte) string
	// stray is the 2xx of a call the switch placed, for fsStrayRequest.
	stray *sip.Response
}

// calledRig is a call from the switch to a client registered over transport.
func calledRig(t *testing.T, h *harness, transport string) *followRig {
	t.Helper()
	r := &followRig{h: h}
	if transport == "ws" {
		c, b, call, _ := placeBrowserCall(t, h, "ws", "active", "127.0.0.1")
		r.phone, r.dest, r.stray = c, h.publicWS, call.res
		r.answer = func(offer []byte) string {
			o, err := parseLabSDP(offer)
			if err != nil {
				t.Errorf("re-INVITE offer: %v", err)
				return ""
			}
			return b.answerSDP(o, "127.0.0.1")
		}
	} else {
		r.phone, _, r.stray = strayPhoneCall(t, h)
		r.dest = h.publicUDP
		r.answer = func([]byte) string { return phoneOfferSDP(30402) }
	}
	r.callID = fsip.CallID(r.stray)
	r.notify = func(t *testing.T) *sip.Response {
		return sendFS(t, h.fs, fsNotifyInConfirmed(t, h.fs, r.stray, "hold"))
	}
	r.reInvite = func(t *testing.T) *sip.Response {
		return fsUacReInvite(t, h.fs, r.stray, phoneOfferSDP(h.fs.rtpPort))
	}
	r.bye = func(t *testing.T) *sip.Response { return h.fs.uacBye(t, r.stray) }
	r.ready(t)
	return r
}

// callingRig is a call from a client registered over ws to the switch.
func callingRig(t *testing.T, h *harness) *followRig {
	t.Helper()
	r := &followRig{h: h, phone: newWSClient(t), dest: h.publicWS}
	registerOver(t, h, r.phone, r.dest, "1001")
	tags := make(chan string, 1)
	h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, tags, nil))
	invite := r.phone.buildInvite("1001", "2002", "example.com", browserOfferSDP(51234))
	res := r.phone.do(t, invite, r.dest)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: got %d, want 200", res.StatusCode)
	}
	sendAck(t, r.phone, invite, res, r.dest)
	up := h.fs.waitFor(sip.INVITE, 1, 3*time.Second)
	if len(up) != 1 || len(h.fs.waitFor(sip.ACK, 1, 3*time.Second)) != 1 {
		t.Fatal("the call never reached the switch")
	}
	tag := <-tags
	r.callID = fsip.CallID(invite)
	r.answer = func([]byte) string {
		return strings.Replace(browserOfferSDP(51234), "a=setup:actpass", "a=setup:active", 1)
	}
	r.notify = func(t *testing.T) *sip.Response {
		req := auditInDialogRequest(t, h.fs, sip.NOTIFY, up[0], tag, 2, "")
		req.AppendHeader(sip.NewHeader("Event", "hold"))
		req.AppendHeader(sip.NewHeader("Subscription-State", "active"))
		return sendFS(t, h.fs, req)
	}
	r.reInvite = func(t *testing.T) *sip.Response {
		req := auditInDialogRequest(t, h.fs, sip.INVITE, up[0], tag, 3, phoneOfferSDP(h.fs.rtpPort))
		res := sendFS(t, h.fs, req)
		if res.StatusCode/100 == 2 {
			auditAckInDialog(t, h.fs, req, res)
		}
		return res
	}
	r.bye = func(t *testing.T) *sip.Response {
		return sendFS(t, h.fs, auditInDialogRequest(t, h.fs, sip.BYE, up[0], tag, 4, ""))
	}
	r.ready(t)
	return r
}

func (r *followRig) ready(t *testing.T) {
	t.Helper()
	r.d = waitForDialog(t, r.h, r.callID)
	r.serve(r.phone)
	// The ACK of the initial INVITE may still be on its way to a called client.
	if r.d.callerPlane == planePrivate {
		waitInbound(r.phone, sip.ACK, time.Second)
	}
	drain(r.phone.inbound)
}

// serve makes c answer as the call's client, marking each NOTIFY answer.
func (r *followRig) serve(c *client) {
	c.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		switch req.Method {
		case sip.NOTIFY:
			answerNotify(req, tx)
		case sip.INVITE:
			res := sip.NewResponseFromRequest(req, 200, "OK", []byte(r.answer(req.Body())))
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.AppendHeader(&sip.ContactHeader{Address: c.contactURI("1001")})
			_ = tx.Respond(res)
		default:
			_ = tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
		}
	})
}

func (r *followRig) another(t *testing.T) *client {
	t.Helper()
	if r.phone.transport == "udp" {
		return newUDPClient(t)
	}
	return newWSClient(t)
}

// register registers c as user 1001, under callID when it is not empty.
func (r *followRig) register(t *testing.T, c *client, callID string) {
	t.Helper()
	req := c.buildRegister("1001", "example.com", 600, "")
	if callID != "" {
		*req.CallID() = sip.CallIDHeader(callID)
	}
	if res := c.do(t, req, r.dest); res.StatusCode != 200 {
		t.Fatalf("REGISTER: got %d", res.StatusCode)
	}
}

// drop closes the connection of c and waits until FreeSBC has seen it.
func (r *followRig) drop(t *testing.T, c *client) {
	t.Helper()
	before := r.h.srv.streams.open()
	c.cancel()
	waitFor(t, 5*time.Second, "the connection to close", func() bool { return r.h.srv.streams.open() == before-1 })
}

// comeBack registers the phone again over a new connection or from a new port,
// with the Call-ID it had.
func (r *followRig) comeBack(t *testing.T) *client {
	t.Helper()
	fresh := r.another(t)
	r.serve(fresh)
	r.register(t, fresh, "")
	return fresh
}

// expectInbound checks that one m arrived at c.
func expectInbound(t *testing.T, c *client, m sip.RequestMethod) *sip.Request {
	t.Helper()
	got := waitInbound(c, m, 3*time.Second)
	if got == nil {
		t.Errorf("the %s never arrived where the client registers from now", m)
	}
	return got
}

func TestCallFollowsClientToNewConnection(t *testing.T) {
	rigs := map[string]func(*testing.T, *harness) *followRig{
		"client called": func(t *testing.T, h *harness) *followRig { return calledRig(t, h, "ws") },
		"client caller": callingRig,
	}
	for role, rig := range rigs {
		for _, closedFirst := range []bool{true, false} {
			order := "registers before the old connection closes"
			if closedFirst {
				order = "registers after the old connection closed"
			}
			t.Run(role+" "+order, func(t *testing.T) {
				h := startHarness(t, true)
				r := rig(t, h)
				oldSource := r.d.routeSnapshot().publicRemote
				if closedFirst {
					r.drop(t, r.phone)
				}
				fresh := r.comeBack(t)

				b, ok := h.binding("1001@example.com")
				if !ok || b.Source.String() == oldSource {
					t.Fatalf("binding = %+v ok=%v, want one on a new source", b, ok)
				}
				if !h.srv.dialogs.usesRemote("ws", b.Source.String()) {
					t.Error("the new connection does not count as used by the call")
				}
				if h.srv.dialogs.usesRemote("ws", oldSource) {
					t.Error("the old connection still counts as used by the call")
				}

				if res := r.notify(t); res.StatusCode == 200 {
					assertClientAnswered(t, res)
				} else {
					t.Errorf("NOTIFY: the switch got %d, want the client's 200", res.StatusCode)
				}
				if got := expectInbound(t, fresh, sip.NOTIFY); got != nil {
					assertClientNotify(t, got, "hold", h)
				}

				sess := r.d.session()
				public, private := sess.addrs()
				pubBefore, privBefore := poolUsage(h)
				if res := r.reInvite(t); res.StatusCode != 200 || len(res.Body()) == 0 {
					t.Errorf("re-INVITE: the switch got %d with %d body bytes, want the client's answer", res.StatusCode, len(res.Body()))
				}
				if got := expectInbound(t, fresh, sip.INVITE); got != nil {
					if offer, err := parseLabSDP(got.Body()); err != nil || offer.Audio.Port != public.port {
						t.Errorf("re-offer = %+v (%v), want public port %d", offer, err, public.port)
					}
				}
				expectInbound(t, fresh, sip.ACK)
				if r.d.session() != sess {
					t.Error("the media session was replaced")
				}
				if pub, priv := sess.addrs(); pub.port != public.port || priv.port != private.port {
					t.Errorf("media ports moved: %d/%d, want %d/%d", pub.port, priv.port, public.port, private.port)
				}
				if pub, priv := poolUsage(h); pub != pubBefore || priv != privBefore {
					t.Errorf("port reservations moved: %d/%d, want %d/%d", pub, priv, pubBefore, privBefore)
				}

				if res := r.bye(t); res.StatusCode != 200 {
					t.Errorf("BYE: the switch got %d", res.StatusCode)
				}
				expectInbound(t, fresh, sip.BYE)
				waitForRelease(t, h)
				h.srv.dialogs.mu.Lock()
				if n := len(h.srv.dialogs.byClient); n != 0 {
					t.Errorf("%d clients still have calls on record", n)
				}
				h.srv.dialogs.mu.Unlock()
				if len(r.phone.inbound) != 0 {
					t.Errorf("the old connection still got a %s", (<-r.phone.inbound).Method)
				}
			})
		}
	}
}

// The switch's NOTIFY whose tags match no dialog (relaxedNotifyDirection) goes
// where the call has moved to.
func TestStrayNotifyFollowsClient(t *testing.T) {
	h := startHarness(t, true)
	r := calledRig(t, h, "ws")
	r.drop(t, r.phone)
	fresh := r.comeBack(t)

	assertClientAnswered(t, sendFS(t, h.fs, fsStrayRequest(t, h, sip.NOTIFY, r.stray)))
	assertClientNotify(t, expectInbound(t, fresh, sip.NOTIFY), "talk", h)
	if !r.d.relaxedNotified() {
		t.Error("the NOTIFY was not routed by Call-ID")
	}
}

// So does the BYE FreeSBC sends itself.
func TestMiddleByeFollowsClient(t *testing.T) {
	h := startHarness(t, true)
	r := calledRig(t, h, "ws")
	r.drop(t, r.phone)
	fresh := r.comeBack(t)

	if r.d.end(endRTPSilence) {
		h.srv.byeBothEnds(r.d, endRTPSilence)
	}
	expectInbound(t, fresh, sip.BYE)
	if got := h.fs.waitFor(sip.BYE, 1, 3*time.Second); len(got) != 1 {
		t.Errorf("the switch saw %d BYEs, want 1", len(got))
	}
	waitForRelease(t, h)
}

func TestCallFollowsClientOverUDP(t *testing.T) {
	h := startHarness(t, false)
	r := calledRig(t, h, "udp")
	fresh := r.comeBack(t)
	if res := r.bye(t); res.StatusCode != 200 {
		t.Errorf("BYE: the switch got %d", res.StatusCode)
	}
	expectInbound(t, fresh, sip.BYE)
	assertNotDelivered(t, r.phone, sip.BYE)
	waitForRelease(t, h)
}

// Two phones of one account that send the same Contact, as two phones with the
// same LAN address behind different NATs do. Only the one on the call gets its
// requests, whether it is there, gone, or back.
func TestCallDoesNotFollowSecondPhone(t *testing.T) {
	h := startHarness(t, true)
	r := calledRig(t, h, "ws")
	second := r.another(t)
	r.serve(second)
	if a, b := second.contactURI("1001"), r.phone.contactURI("1001"); a.String() != b.String() {
		t.Fatal("the two phones must share a Contact")
	}

	r.register(t, second, "second-phone")
	assertClientAnswered(t, r.notify(t))
	expectInbound(t, r.phone, sip.NOTIFY)

	r.drop(t, r.phone)
	r.register(t, second, "second-phone")
	if got, want := r.d.routeSnapshot().publicRemote, mustBinding(t, h, "second-phone").Source.String(); got == want {
		t.Fatal("the call moved to the second phone")
	}

	fresh := r.comeBack(t)
	assertClientAnswered(t, r.notify(t))
	expectInbound(t, fresh, sip.NOTIFY)
	if res := r.bye(t); res.StatusCode != 200 {
		t.Errorf("BYE: the switch got %d", res.StatusCode)
	}
	expectInbound(t, fresh, sip.BYE)
	if len(second.inbound) != 0 {
		t.Errorf("the second phone got a %s of the other phone's call", (<-second.inbound).Method)
	}
	waitForRelease(t, h)
}

func mustBinding(t *testing.T, h *harness, callID string) Binding {
	t.Helper()
	for _, b := range h.srv.loc.ByAOR("1001@example.com") {
		if b.CallID == callID {
			return b
		}
	}
	t.Fatalf("no binding with Call-ID %q", callID)
	return Binding{}
}

// Without a new registration nothing moves: an in-dialog request from a new
// connection does not move the call, the BYE is lost as before, and the stale
// address is not dialed.
func TestCallStaysWithoutRegistration(t *testing.T) {
	h := startHarness(t, true)
	r := callingRig(t, h)
	source := r.d.routeSnapshot().publicRemote
	r.drop(t, r.phone)

	fresh := r.another(t)
	invite := h.fs.received(sip.INVITE)[0]
	info := sip.NewRequest(sip.INFO, sip.Uri{User: "2002", Host: "example.com"})
	info.AppendHeader(sip.HeaderClone(invite.From()))
	to := sip.HeaderClone(invite.To()).(*sip.ToHeader)
	_, calleeTag := r.d.tags()
	to.Params.Add("tag", calleeTag)
	info.AppendHeader(to)
	cid := sip.CallIDHeader(r.callID)
	info.AppendHeader(&cid)
	info.AppendHeader(&sip.CSeqHeader{SeqNo: 9, MethodName: sip.INFO})
	mf := sip.MaxForwardsHeader(70)
	info.AppendHeader(&mf)
	via := &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "WS", Host: "127.0.0.1", Params: sip.NewParams()}
	via.Params.Add("branch", sip.GenerateBranchN(16))
	info.PrependHeader(via)
	if res := fresh.do(t, info, r.dest); res.StatusCode != 200 {
		t.Fatalf("INFO from the new connection: got %d", res.StatusCode)
	}
	if got := r.d.routeSnapshot().publicRemote; got != source {
		t.Errorf("an in-dialog request moved the call to %s", got)
	}

	// Put a listener behind the call's stale address. Linux does not let it
	// bind the client's own old port, so the call is pointed at the listener.
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		if c, err := trap.Accept(); err == nil {
			_ = c.Close()
			dialed <- struct{}{}
		}
	}()
	h.srv.dialogs.mu.Lock()
	r.d.route.publicRemote = trap.Addr().String()
	h.srv.dialogs.mu.Unlock()

	if res := r.bye(t); res.StatusCode != 200 {
		t.Errorf("BYE: the switch got %d, want FreeSBC's own 200", res.StatusCode)
	}
	assertNotDelivered(t, fresh, sip.BYE)
	select {
	case <-dialed:
		t.Error("FreeSBC dialed the client's old address")
	default:
	}
	waitForRelease(t, h)
}

// A call with a carrier at its public end stays, also when a client registers
// from the carrier's very address and then moves.
func TestCarrierCallDoesNotFollowRegistration(t *testing.T) {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	_, res, _ := auditPhoneCall(t, h, phone) // not registered: a carrier source
	d := waitForDialog(t, h, fsip.CallID(res))
	if d.carrierName() == "" {
		t.Fatal("the call is not a carrier call")
	}
	before := d.routeSnapshot().publicRemote
	auditRegisterPhone(t, h, phone, "1001")
	moved := newUDPClient(t)
	auditRegisterPhone(t, h, moved, "1001")
	if got := d.routeSnapshot().publicRemote; got != before {
		t.Errorf("the carrier call moved from %s to %s", before, got)
	}
}

// A registration over another transport does not move the call.
func TestCallDoesNotFollowToAnotherTransport(t *testing.T) {
	h := startHarness(t, true)
	r := calledRig(t, h, "ws")
	before := r.d.routeSnapshot()
	other := newUDPClient(t)
	req := other.buildRegister("1001", "example.com", 600, "")
	*req.CallID() = sip.CallIDHeader(mustBinding(t, h, "reg-1001-ws").CallID)
	if res := other.do(t, req, h.publicUDP); res.StatusCode != 200 {
		t.Fatalf("REGISTER over udp: %d", res.StatusCode)
	}
	if b, ok := h.binding("1001@example.com"); !ok || b.Transport != "udp" {
		t.Fatalf("binding = %+v ok=%v, want it moved to udp", b, ok)
	}
	if got := r.d.routeSnapshot().publicRemote; got != before.publicRemote {
		t.Errorf("the call moved from %s to %s", before.publicRemote, got)
	}
	assertClientAnswered(t, r.notify(t))
	expectInbound(t, r.phone, sip.NOTIFY)
}

// A client that registers from a new source while its phone rings: the ringing
// call stays as it is, and the call is at the new source once it is answered.
func TestRingingCallMovesWhenAnswered(t *testing.T) {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	ruri := auditRegisterPhone(t, h, phone, "1001")
	ringing, answer := make(chan struct{}), make(chan struct{})
	phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, 200, "OK", nil)
		if req.Method == sip.INVITE {
			_ = tx.Respond(sip.NewResponseFromRequest(req, 180, "Ringing", nil))
			close(ringing)
			<-answer
			res = sip.NewResponseFromRequest(req, 200, "OK", []byte(phoneOfferSDP(30403)))
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.AppendHeader(&sip.ContactHeader{Address: phone.contactURI("1001")})
		}
		_ = tx.Respond(res)
	})
	_, final := h.fs.callAsync(t, ruri, h.privateSIP, phoneOfferSDP(h.fs.rtpPort))
	<-ringing
	old := mustBinding(t, h, "reg-1001-udp").Source
	waitFor(t, 3*time.Second, "the ringing call to be routed", func() bool {
		return h.srv.dialogs.usesRemote("udp", old.String())
	})

	moved := newUDPClient(t)
	auditRegisterPhone(t, h, moved, "1001")
	now := mustBinding(t, h, "reg-1001-udp").Source
	if now == old {
		t.Fatal("the binding did not move")
	}
	if !h.srv.dialogs.usesRemote("udp", old.String()) || h.srv.dialogs.usesRemote("udp", now.String()) {
		t.Error("the ringing call moved")
	}
	close(answer)
	res := <-final
	if res == nil || res.StatusCode != 200 {
		t.Fatalf("INVITE: %v, want 200", res)
	}
	h.fs.sendAckTo2xx(t, res)
	expectInbound(t, moved, sip.ACK)
	if r := h.fs.uacBye(t, res); r.StatusCode != 200 {
		t.Errorf("BYE: the switch got %d", r.StatusCode)
	}
	expectInbound(t, moved, sip.BYE)
	waitForRelease(t, h)
}

// Issue #590: the media of a call follows its client to another public IP. The
// client is at 127.0.0.1 when the call begins and moves to movedIP; strangerIP
// is a third address.
const movedIP, strangerIP = "127.0.0.2", "127.0.0.3"

// mediaRig is a call to a registered udp phone with the media sockets open.
type mediaRig struct {
	*followRig
	fsRTP, oldRTP *net.UDPConn // the switch's, and the phone's first
	public        *net.UDPAddr // FreeSBC's RTP port toward the phone
	private       *net.UDPAddr // and toward the switch
}

// startMediaRig calls a phone whose SDP names sdpIP. meanwhile, when not nil,
// runs while the phone rings.
func startMediaRig(t *testing.T, sdpIP string, meanwhile func(r *mediaRig)) *mediaRig {
	t.Helper()
	requireLoopbackAlias(t, movedIP)
	h := startHarnessStrict(t, false, false)
	r := &mediaRig{followRig: &followRig{h: h, phone: newUDPClient(t), dest: h.publicUDP}}
	ruri := auditRegisterPhone(t, h, r.phone, "1001")
	r.fsRTP, r.oldRTP = listenRTP(t, h.fs.rtpPort), listenRTP(t, freePort(t))
	// The first phone answers with body, not r.answer: a test may replace that
	// for the phone that moved.
	body := natOfferSDP(udpPort(r.oldRTP), sdpIP)
	r.answer = func([]byte) string { return body }
	ringing, answer := make(chan struct{}), make(chan struct{})
	auditPhoneAnswers(r.phone, 0, func(*sip.Request) string {
		close(ringing)
		<-answer
		return body
	})
	_, final := h.fs.callAsync(t, ruri, h.privateSIP, phoneOfferSDP(h.fs.rtpPort))
	<-ringing
	if meanwhile != nil {
		meanwhile(r)
	}
	close(answer)
	if r.stray = <-final; r.stray == nil || r.stray.StatusCode != 200 {
		t.Fatalf("INVITE: %v, want 200", r.stray)
	}
	h.fs.sendAckTo2xx(t, r.stray)
	r.d = waitForDialog(t, h, fsip.CallID(r.stray))
	public, private := r.d.session().addrs()
	r.public, r.private = loopback(public.port), loopback(private.port)
	return r
}

// move registers the phone again from movedIP.
func (r *mediaRig) move(t *testing.T) *client {
	t.Helper()
	fresh := newUDPClientOn(t, movedIP)
	waitFor(t, 3*time.Second, "the phone to listen", func() bool {
		_, err := fresh.srv.TransportLayer().GetConnection("udp", fresh.local)
		return err == nil
	})
	fresh.laddr = sip.Addr{IP: net.ParseIP(movedIP), Port: portOf(fresh.local)}
	r.serve(fresh)
	r.register(t, fresh, "")
	if b, ok := r.h.binding("1001@example.com"); !ok || b.Source.String() != fresh.local {
		t.Errorf("binding = %+v ok=%v, want it at %s", b, ok, fresh.local)
	}
	return fresh
}

func (r *mediaRig) hangUp(t *testing.T) {
	t.Helper()
	if res := r.h.fs.uacBye(t, r.stray); res.StatusCode != 200 {
		t.Errorf("BYE: the switch got %d", res.StatusCode)
	}
	waitForRelease(t, r.h)
}

func addrOf(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

// Without a re-INVITE: the registration leaves the latched stream alone, a
// third IP cannot take it, and the phone's RTP from the new IP does.
func TestMediaFollowsClientToNewIP(t *testing.T) {
	requireLoopbackAlias(t, strangerIP)
	for name, sdpIP := range map[string]string{"private SDP": "10.77.0.10", "old public IP in the SDP": "127.0.0.1"} {
		t.Run(name, func(t *testing.T) {
			r := startMediaRig(t, sdpIP, nil)
			if !relayReaches(t, r.oldRTP, r.public, r.fsRTP, rtpPacket(0, 500, 160)) {
				t.Fatal("no audio from the phone before the move")
			}
			awaitTarget(t, r.d, addrOf(r.oldRTP))

			r.move(t)
			if got := r.d.session().rtp.SendTarget(media.SideA); got != addrOf(r.oldRTP) {
				t.Errorf("the registration alone sends the audio to %v, want %v", got, addrOf(r.oldRTP))
			}
			if !relayReaches(t, r.oldRTP, r.public, r.fsRTP, rtpPacket(0, 501, 160)) {
				t.Error("the registration alone dropped the latched stream")
			}

			time.Sleep(media.LatchFallback) // the old source goes silent
			stranger := listenRTPOn(t, strangerIP, 0)
			if !relayBlocked(stranger, r.public, r.fsRTP, 600) {
				t.Error("a third IP took the stream after the move")
			}
			newRTP := listenRTPOn(t, movedIP, 0)
			if !relayReaches(t, newRTP, r.public, r.fsRTP, rtpPacket(0, 502, 160)) {
				t.Fatal("no audio from the phone at its new IP")
			}
			if got := r.d.session().rtp.SendTarget(media.SideA); got != addrOf(newRTP) {
				t.Errorf("the audio goes to %v, want %v", got, addrOf(newRTP))
			}
			if !relayReaches(t, r.fsRTP, r.private, newRTP, rtpPacket(0, 503, 160)) {
				t.Error("no audio to the phone at its new IP")
			}
			if !relayBlocked(stranger, r.public, r.fsRTP, 610) {
				t.Error("a third IP took the stream from the new IP")
			}
			r.hangUp(t)
		})
	}
}

// A phone that only receives gets its audio at the new IP at once: after the
// registration when nothing was latched, and after the switch's re-INVITE, which
// it answers with a new media address, when something was.
func TestMediaReachesSilentClientAtNewIP(t *testing.T) {
	for _, latched := range []bool{false, true} {
		t.Run(fmt.Sprintf("latched before=%v", latched), func(t *testing.T) {
			r := startMediaRig(t, "10.77.0.10", nil)
			if latched && !relayReaches(t, r.oldRTP, r.public, r.fsRTP, rtpPacket(0, 510, 160)) {
				t.Fatal("no audio from the phone before the move")
			}
			newRTP := listenRTPOn(t, movedIP, udpPort(r.oldRTP))
			fresh := r.move(t)
			if latched {
				newRTP = listenRTPOn(t, movedIP, 0)
				r.answer = func([]byte) string { return natOfferSDP(udpPort(newRTP), "10.88.0.10") }
				r.serve(fresh)
				if res := fsUacReInvite(t, r.h.fs, r.stray, phoneOfferSDP(r.h.fs.rtpPort)); res.StatusCode != 200 {
					t.Fatalf("re-INVITE: the switch got %d", res.StatusCode)
				}
			}
			awaitTarget(t, r.d, addrOf(newRTP))
			if !relayReaches(t, r.fsRTP, r.private, newRTP, rtpPacket(0, 511, 160)) {
				t.Error("no audio to the phone at its new IP")
			}
			r.hangUp(t)
		})
	}
}

// A phone that registers from another IP while it rings: its media is there from
// the answer on, although the INVITE went to the old IP.
func TestMediaOfRingingCallMovesWhenAnswered(t *testing.T) {
	r := startMediaRig(t, "10.77.0.10", func(r *mediaRig) { r.move(t) })
	newRTP := listenRTPOn(t, movedIP, udpPort(r.oldRTP))
	awaitTarget(t, r.d, addrOf(newRTP))
	if !relayReaches(t, r.fsRTP, r.private, newRTP, rtpPacket(0, 520, 160)) {
		t.Error("no audio to the phone at its new IP")
	}
	r.hangUp(t)
}

func TestLocationSourceOf(t *testing.T) {
	l := NewLocation()
	src := netip.MustParseAddrPort("198.51.100.5:5060")
	put := func(callID string, expires time.Duration) {
		if _, err := l.Put(Binding{AOR: "a@x", Transport: "ws", Source: src, CallID: callID,
			ExpiresAt: time.Now().Add(expires)}); err != nil {
			t.Fatal(err)
		}
	}
	put("live", time.Hour)
	put("lapsed", -time.Second)
	for k, want := range map[clientKey]bool{
		{"a@x", "live", "ws"}:   true,
		{"a@x", "live", "udp"}:  false,
		{"a@x", "other", "ws"}:  false,
		{"b@x", "live", "ws"}:   false,
		{"a@x", "lapsed", "ws"}: false,
		{}:                      false,
	} {
		if got, ok := l.SourceOf(k); ok != want || (ok && got != src) {
			t.Errorf("SourceOf(%v) = %v, %v, want %v", k, got, ok, want)
		}
	}
}

// A source can hold several live udp bindings: one that a phone left behind
// stays until it expires. The call belongs to the client that registered there
// last, not to the one that left.
func TestCallFollowsLatestClientAtSource(t *testing.T) {
	type reg struct{ user, callID string }
	register := func(t *testing.T, h *harness, c *client, r reg) {
		t.Helper()
		req := c.buildRegister(r.user, "example.com", 600, "")
		*req.CallID() = sip.CallIDHeader(r.callID)
		if res := c.do(t, req, h.publicUDP); res.StatusCode != 200 {
			t.Fatalf("REGISTER %v: got %d", r, res.StatusCode)
		}
	}
	for _, tc := range []struct {
		name         string
		stale, owner reg
		from         string
		moves        reg // registers from a new source during the call
		follows      bool
	}{
		{"another phone had the address", reg{"1001", "phone-A"}, reg{"1002", "phone-B"}, "anonymous", reg{"1001", "phone-A"}, false},
		{"the phone restarted", reg{"1001", "boot-1"}, reg{"1001", "boot-2"}, "1001", reg{"1001", "boot-2"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, false)
			h.fs.mu.Lock()
			h.fs.challenge = false
			h.fs.mu.Unlock()
			tags := make(chan string, 1)
			h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, tags, nil))
			phone := newUDPClient(t)
			register(t, h, phone, tc.stale)
			register(t, h, phone, tc.owner)
			invite := phone.buildInvite(tc.from, "2002", "example.com", phoneOfferSDP(30404))
			res := phone.do(t, invite, h.publicUDP)
			if res.StatusCode != 200 {
				t.Fatalf("INVITE: got %d, want 200", res.StatusCode)
			}
			sendAck(t, phone, invite, res, h.publicUDP)
			waitForDialog(t, h, fsip.CallID(invite))

			other := newUDPClient(t)
			register(t, h, other, tc.moves)
			want, not := phone, other
			if tc.follows {
				want, not = other, phone
			}
			up := h.fs.received(sip.INVITE)[0]
			if r := sendFS(t, h.fs, auditInDialogRequest(t, h.fs, sip.BYE, up, <-tags, 2, "")); r.StatusCode != 200 {
				t.Errorf("BYE: the switch got %d", r.StatusCode)
			}
			if waitInbound(want, sip.BYE, 3*time.Second) == nil {
				t.Error("the BYE did not reach the client of the call")
			}
			if waitInbound(not, sip.BYE, 300*time.Millisecond) != nil {
				t.Error("the BYE went to the wrong address")
			}
			waitForRelease(t, h)
		})
	}
}
