package edge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Issue #531: the switch's OPTIONS to a udp, tcp or tls phone reaches the
// phone, and the switch gets the phone's own answer or a 408.

// optionsPhone is a phone registered over one of the forwarded transports.
type optionsPhone struct {
	*client
	tr   string
	ruri sip.Uri // the contact the switch stored
}

// startOptionsRig registers one phone each over udp, tcp and tls.
func startOptionsRig(t *testing.T) (*harness, []optionsPhone) {
	t.Helper()
	h := startStreamHarness(t, streamOpts{tcp: true, tls: true})
	var phones []optionsPhone
	for i, tr := range []string{"udp", "tcp", "tls"} {
		c, dest := newUDPClient(t), h.publicUDP
		if tr != "udp" {
			c, dest = newStreamClient(t, tr), h.streamAddr(tr)
		}
		phones = append(phones, optionsPhone{c, tr, registerOver(t, h, c, dest, fmt.Sprintf("100%d", i+1))})
	}
	return h, phones
}

// optionsRequest is the OPTIONS the switch sends to ruri, with no body.
func optionsRequest(h *harness, ruri sip.Uri, extra ...sip.Header) *sip.Request {
	req := h.fs.callRequest(ruri, h.privateSIP, "", extra...)
	req.Method = sip.OPTIONS
	req.CSeq().MethodName = sip.OPTIONS
	req.RemoveHeader("Content-Type")
	return req
}

// assertInviteReaches checks that the binding is there and that a call from
// the switch still goes to the phone.
func (p optionsPhone) assertInviteReaches(t *testing.T, h *harness) {
	t.Helper()
	tok, _ := tokenOf(p.ruri)
	if _, ok := h.srv.loc.ByToken(tok); !ok {
		t.Errorf("%s: the binding is gone", p.tr)
	}
	p.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 486, "Busy Here", nil))
	})
	if res := h.fs.call(t, p.ruri, h.privateSIP, phoneOfferSDP(h.fs.rtpPort)); res.StatusCode != 486 {
		t.Errorf("%s: INVITE after the OPTIONS: %d, want the phone's 486", p.tr, res.StatusCode)
	}
	if waitInbound(p.client, sip.INVITE, 3*time.Second) == nil {
		t.Errorf("%s: the INVITE after the OPTIONS never reached the phone", p.tr)
	}
}

// Every final status of the phone is relayed as it is, draining or not, and
// no SDP of the phone's reaches the switch.
func TestSwitchOptionsRelaysPhoneStatus(t *testing.T) {
	h, phones := startOptionsRig(t)
	for _, p := range phones {
		t.Run(p.tr, func(t *testing.T) {
			for _, c := range []struct {
				code     int
				draining bool
			}{{200, false}, {405, false}, {486, false}, {302, false}, {503, false}, {200, true}, {486, true}} {
				h.srv.SetDraining(c.draining)
				p.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
					res := sip.NewResponseFromRequest(req, c.code, "Phone Says", []byte(phoneOfferSDP(30311)))
					res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
					res.AppendHeader(sip.NewHeader("Allow", "INVITE, BYE"))
					res.AppendHeader(&sip.ContactHeader{Address: p.contactURI("phone")})
					_ = tx.Respond(res)
				})
				res := sendFromSwitch(t, h.fs, optionsRequest(h, p.ruri))
				if res.StatusCode != c.code || res.Reason != "Phone Says" {
					t.Errorf("draining=%v: the switch got %d %s, want the phone's %d", c.draining, res.StatusCode, res.Reason, c.code)
				}
				if a := res.GetHeader("Allow"); a == nil || a.Value() != "INVITE, BYE" {
					t.Errorf("Allow = %v, want the phone's", a)
				}
				if len(res.Body()) != 0 || res.GetHeader("Content-Type") != nil {
					t.Errorf("the phone's SDP reached the switch: %q", res.Body())
				}
				if u, ok := fsip.ContactURI(res); !ok || u.Port != portOf(h.privateSIP) {
					t.Errorf("Contact at the switch = %s, want FreeSBC's private address", u.String())
				}

				got := waitInbound(p.client, sip.OPTIONS, 3*time.Second)
				if got == nil {
					t.Fatal("the phone never received the OPTIONS")
				}
				if _, ok := tokenOf(got.Recipient); ok || got.Recipient.User != p.ruri.User || got.Recipient.Port == portOf(h.privateSIP) {
					t.Errorf("Request-URI at the phone = %s, want its own", got.Recipient.String())
				}
				if v := got.Via(); v == nil || !strings.EqualFold(v.Transport, p.tr) {
					t.Errorf("Via at the phone = %v, want %s", v, p.tr)
				}
			}
			h.srv.SetDraining(false)
			p.assertInviteReaches(t, h)
		})
	}
}

// A phone that does not answer gives 408 after clientOptionsTimeout, its late
// answer is not relayed, and the binding stays.
func TestSwitchOptionsSilentPhoneIs408(t *testing.T) {
	h, phones := startOptionsRig(t)
	type result struct {
		code int
		took time.Duration
		err  error
	}
	release := make(chan struct{})
	answered := make(chan error, len(phones))
	results := make([]chan result, len(phones))
	callIDs := make([]string, len(phones))
	for i, p := range phones {
		p.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
			<-release
			answered <- tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
		})
		req := optionsRequest(h, p.ruri)
		callIDs[i] = fsip.CallID(req)
		results[i] = make(chan result, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*clientOptionsTimeout)
			defer cancel()
			start := time.Now()
			tx, err := h.fs.cli.TransactionRequest(ctx, req)
			if err != nil {
				results[i] <- result{err: err}
				return
			}
			defer tx.Terminate()
			for {
				select {
				case res := <-tx.Responses():
					if res.StatusCode >= 200 {
						results[i] <- result{code: res.StatusCode, took: time.Since(start)}
						return
					}
				case <-tx.Done():
					results[i] <- result{err: errors.Join(errors.New("transaction ended"), tx.Err())}
					return
				case <-ctx.Done():
					results[i] <- result{err: ctx.Err()}
					return
				}
			}
		}()
	}
	for i, p := range phones {
		r := <-results[i]
		if r.err != nil || r.code != 408 {
			t.Errorf("%s: got %d (%v), want 408", p.tr, r.code, r.err)
		}
		if r.took < clientOptionsTimeout-time.Second || r.took > clientOptionsTimeout+5*time.Second {
			t.Errorf("%s: answered after %s, want about %s", p.tr, r.took, clientOptionsTimeout)
		}
	}
	close(release)
	for range phones {
		select {
		case err := <-answered:
			if err != nil {
				t.Errorf("the late answer never left the phone: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a phone never received the OPTIONS")
		}
	}
	time.Sleep(500 * time.Millisecond) // an absence: the late answers had time to cross
	for i, p := range phones {
		for _, code := range h.fs.responseCodes(callIDs[i]) {
			if code != 408 && code != 100 {
				t.Errorf("%s: the switch also got %d", p.tr, code)
			}
		}
		p.assertInviteReaches(t, h)
	}
}

// The phone sees nothing of the switch: its address is in the Contact, the
// From and To, identity headers and an SDP body of what the switch sent.
func TestClientLegHidesOptions(t *testing.T) {
	r := startHideRig(t)
	for _, ctype := range []string{"application/sdp", "multipart/mixed;boundary=b", "text/plain"} {
		req := optionsRequest(r.h, r.ruri, r.switchHeaders()...)
		req.From().Address = r.origFrom
		req.To().Address = r.origTo
		req.AppendHeader(sip.NewHeader("Content-Type", ctype))
		req.SetBody([]byte(fmt.Sprintf("o=FreeSWITCH 1 1 IN IP4 127.0.0.1\r\na=rtcp:%d\r\n", r.swPort)))
		if c := req.Contact(); c == nil || c.Address.Port != r.swPort {
			t.Fatalf("the switch's Contact %v does not name it", c)
		}
		res := sendFromSwitch(t, r.h.fs, req)
		if res.StatusCode != 200 {
			t.Fatalf("OPTIONS: %d", res.StatusCode)
		}
		got := waitInbound(r.phone, sip.OPTIONS, 3*time.Second)
		r.assertClientRequest("OPTIONS", got)
		if len(got.Body()) != 0 || got.GetHeader("Content-Type") != nil {
			t.Errorf("a %s body reached the phone: %q", ctype, got.Body())
		}
		if c := got.Contact(); c == nil || c.Address.Port != r.pubPort {
			t.Errorf("Contact at the phone = %v, want FreeSBC's public address", c)
		}
		if h := got.GetHeader("P-Asserted-Identity"); h == nil || h.Value() != "<sip:1000@127.0.0.1>" {
			t.Errorf("P-Asserted-Identity at the phone = %v, want it masked", h)
		}
		r.assertSwitchView("200 to OPTIONS", req, res)
	}
}

// plantBinding adds a binding that no connection stands behind.
func plantBinding(t *testing.T, h *harness, tr string, src netip.AddrPort) sip.Uri {
	t.Helper()
	b, err := h.srv.loc.Put(Binding{AOR: "1001@example.com", User: "1001", Transport: tr, Source: src,
		CallID: "planted-" + tr, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	u := sip.Uri{User: "1001", Host: "127.0.0.1", Port: portOf(h.privateSIP), UriParams: sip.NewParams()}
	u.UriParams.Add(contactTokenParam, b.Token)
	return u
}

// A tcp or tls phone whose connection is gone gives 404 and is not dialed; a
// transport FreeSBC no longer listens on gives 480.
func TestSwitchOptionsNoConnection(t *testing.T) {
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	dialed := make(chan struct{}, 8)
	go func() {
		for {
			c, err := trap.Accept()
			if err != nil {
				return
			}
			dialed <- struct{}{}
			_ = c.Close()
		}
	}()
	src := netip.MustParseAddrPort(trap.Addr().String())

	h := startStreamHarness(t, streamOpts{tcp: true, tls: true})
	for _, tr := range streamTransportsUnderTest {
		if res := sendFromSwitch(t, h.fs, optionsRequest(h, plantBinding(t, h, tr, src))); res.StatusCode != 404 {
			t.Errorf("%s: OPTIONS with no connection: %d, want 404", tr, res.StatusCode)
		}
	}
	noTLS := startStreamHarness(t, streamOpts{tcp: true})
	if res := sendFromSwitch(t, noTLS.fs, optionsRequest(noTLS, plantBinding(t, noTLS, "tls", src))); res.StatusCode != 480 {
		t.Errorf("OPTIONS with no tls listener: %d, want 480", res.StatusCode)
	}
	select {
	case <-dialed:
		t.Error("FreeSBC dialed the phone's registered address")
	case <-time.After(500 * time.Millisecond):
	}
}

// A ws or wss client gets no OPTIONS: FreeSBC pings that connection itself and
// answers the switch 200.
func TestSwitchOptionsWebSocketAnsweredLocally(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, wss: true})
	for i, tr := range []string{"ws", "wss"} {
		c := newWSClient(t)
		if tr == "wss" {
			c = newWSSClient(t)
		}
		ruri := registerOver(t, h, c, h.streamAddr(tr), fmt.Sprintf("100%d", i+1))
		c.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
			_ = tx.Respond(sip.NewResponseFromRequest(req, 486, "Busy Here", nil))
		})
		res := sendFromSwitch(t, h.fs, optionsRequest(h, ruri))
		if res.StatusCode != 200 || res.GetHeader("Allow") == nil {
			t.Errorf("%s: OPTIONS: %d, want FreeSBC's 200 with Allow", tr, res.StatusCode)
		}
		if got := waitInbound(c, sip.OPTIONS, 300*time.Millisecond); got != nil {
			t.Errorf("%s: the client received an OPTIONS", tr)
		}
	}
}
