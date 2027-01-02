package edge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/gobwas/ws"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Issue #530: an INVITE to a ws or wss client ends with the connection it went
// out over, and causes the ping that finds a vanished client.
//
// The client is a wsPeer, never a sipgo UAS, which would send a 100 by itself
// after 200 ms.

// invitePingTune leaves the INVITE as the only cause of a ping.
func invitePingTune(pong time.Duration) func(*streamLimits) {
	return func(l *streamLimits) { l.ping, l.pong = time.Hour, pong }
}

// noPingLimit is a pong deadline no test reaches.
const noPingLimit = time.Minute

var wsRegisterSeq atomic.Int64

// registerAs registers user over p and returns the URI the switch calls it at.
func (p *wsPeer) registerAs(t *testing.T, h *harness, tr, user string) sip.Uri {
	t.Helper()
	// A branch and a Call-ID of its own: sipgo would answer a reused branch
	// from the transaction it has.
	n := wsRegisterSeq.Add(1)
	msg := strings.NewReplacer("1001", user, "z9hG4bK-rawreg", fmt.Sprintf("z9hG4bK-rawreg-%d", n),
		"raw-register-1", fmt.Sprintf("raw-register-%d", n)).Replace(rawRegister(tr))
	if st := p.request(t, ws.OpText, msg); !strings.Contains(st, "200") {
		t.Fatalf("REGISTER: %q", st)
	}
	src := netip.MustParseAddrPort(p.c.LocalAddr().String())
	var b Binding
	waitFor(t, 3*time.Second, "the binding", func() bool {
		var ok bool
		b, ok = h.srv.loc.SourceBinding(tr, src, user)
		return ok
	})
	uri := sip.Uri{User: user, Host: hostOf(h.privateSIP), Port: portOf(h.privateSIP), UriParams: sip.NewParams()}
	uri.UriParams.Add(contactTokenParam, b.Token)
	return uri
}

// nextInvite returns the next INVITE p receives. The ACK of an earlier refusal
// may come first.
func (p *wsPeer) nextInvite(t *testing.T) *sip.Request {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case m := <-p.msgs:
			if strings.HasPrefix(m, "ACK ") {
				continue
			}
			msg, err := sip.NewParser().ParseSIP([]byte(m))
			if err != nil {
				t.Fatalf("parse %q: %v", m, err)
			}
			req, ok := msg.(*sip.Request)
			if !ok || req.Method != sip.INVITE {
				t.Fatalf("the client received %q, want an INVITE", m)
			}
			return req
		case <-timeout:
			t.Fatal("the client received no INVITE")
		}
	}
}

func (p *wsPeer) respond(t *testing.T, req *sip.Request, code int, reason string) {
	t.Helper()
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	if code > 100 {
		res.To().Params.Add("tag", "wspeer")
	}
	if err := p.send(ws.OpText, []byte(res.String())); err != nil {
		t.Fatalf("send %d: %v", code, err)
	}
}

func (h *harness) callWS(t *testing.T, to sip.Uri) (*sip.Request, chan *sip.Response) {
	t.Helper()
	return h.fs.callAsync(t, to, h.privateSIP, phoneOfferSDP(h.fs.rtpPort))
}

// expectFinal waits for the switch's final and returns how long it took.
func expectFinal(t *testing.T, final chan *sip.Response, code int, within time.Duration) time.Duration {
	t.Helper()
	begin := time.Now()
	select {
	case res := <-final:
		if res == nil || res.StatusCode != code {
			t.Fatalf("final = %v, want %d", res, code)
		}
	case <-time.After(within):
		t.Fatalf("no final within %v, want %d", within, code)
	}
	return time.Since(begin)
}

// sendSwitchCancel cancels req from the switch and returns the status.
func sendSwitchCancel(h *harness, req *sip.Request) (int, error) {
	cancel := buildCancelFor(req)
	cancel.SetTransport("UDP")
	cancel.SetDestination(h.privateSIP)
	cancel.Laddr = req.Laddr
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	tx, err := h.fs.cli.TransactionRequest(ctx, cancel)
	if err != nil {
		return 0, err
	}
	defer tx.Terminate()
	select {
	case res := <-tx.Responses():
		return res.StatusCode, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// finals counts, by code, the final responses the switch saw for a call that
// failed, leaving out the 200 or 481 its CANCEL got. A retransmission repeats a
// code.
func finals(h *harness, req *sip.Request) map[int]int {
	n := map[int]int{}
	for _, c := range h.fs.responseCodes(fsip.CallID(req)) {
		if c >= 300 && c != 481 {
			n[c]++
		}
	}
	return n
}

// assertNothingHeld checks that nothing of the calls or of the closed
// connections is left: media ports, records, keep-alives, lingering or
// recorded INVITEs.
func assertNothingHeld(t *testing.T, h *harness) {
	t.Helper()
	waitForRelease(t, h)
	waitFor(t, 2*time.Second, "the keep-alives, lingers and INVITE records to end", func() bool {
		h.srv.prov.mu.Lock()
		recs := len(h.srv.prov.recs)
		h.srv.prov.mu.Unlock()
		return h.srv.streams.pinging.Load() == int64(h.srv.streams.open()) &&
			h.srv.cancelLingers.Load() == 0 && recs == 0
	})
}

// A client that closes its connection before any response gives the switch a
// 404 at once, however it closes.
func TestWSCloseEndsInvite(t *testing.T) {
	overWSAndWSS(t, streamOpts{tune: invitePingTune(noPingLimit)}, func(t *testing.T, h *harness, tr string) {
		for name, hangUp := range map[string]func(p *wsPeer){
			"socket closed": func(p *wsPeer) { _ = p.c.Close() },
			"close frame":   func(p *wsPeer) { _ = p.send(ws.OpClose, nil) },
			"close frame with a status": func(p *wsPeer) {
				_ = p.send(ws.OpClose, ws.NewCloseFrameBody(ws.StatusGoingAway, "bye"))
			},
		} {
			p := dialWSPeerOver(t, h, tr)
			uri := p.registerAs(t, h, tr, "1001")
			req, final := h.callWS(t, uri)
			p.nextInvite(t)
			hangUp(p)
			if took := expectFinal(t, final, 404, 3*time.Second); took > time.Second {
				t.Errorf("%s: the 404 took %v, want it at once", name, took)
			}
			assertNothingHeld(t, h)
			if got := finals(h, req); len(got) != 1 {
				t.Errorf("%s: finals = %v, want one 404", name, got)
			}
		}
	})
}

// A client that has vanished with its socket open is pinged when the INVITE
// goes out and found within the pong deadline, not at the next tick.
func TestWSVanishedClientEndsInvite(t *testing.T) {
	const pong = 600 * time.Millisecond
	overWSAndWSS(t, streamOpts{tune: invitePingTune(pong)}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		uri := p.registerAs(t, h, tr, "1001")
		p.answer.Store(false)
		_, final := h.callWS(t, uri)
		p.nextInvite(t)
		if took := expectFinal(t, final, 404, pong+3*time.Second); took < pong/2 || took > pong+time.Second {
			t.Errorf("404 after %v, want it about %v after the INVITE", took, pong)
		}
		if n := p.pings.Load(); n != 1 {
			t.Errorf("%d pings, want 1", n)
		}
		if n := h.srv.metrics.Snapshot().StreamClosed["no_pong"]; n != 1 {
			t.Errorf("no_pong closes = %d, want 1", n)
		}
		assertNothingHeld(t, h)
	})
}

// A client that answers the ping but not the INVITE is left alone.
func TestWSAnsweredPingLeavesInvite(t *testing.T) {
	const pong = 200 * time.Millisecond
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(pong)})
	p := dialWSPeer(t, h)
	uri := p.registerAs(t, h, "ws", "1001")
	_, final := h.callWS(t, uri)
	p.nextInvite(t)
	select {
	case res := <-final:
		t.Fatalf("the call ended with %v", res)
	case <-time.After(5 * pong):
	}
	if n := p.pings.Load(); n != 1 {
		t.Errorf("%d pings, want 1", n)
	}
	_ = p.c.Close()
	expectFinal(t, final, 404, 3*time.Second)
	assertNothingHeld(t, h)
}

// An INVITE that has drawn a provisional, a 100 included, outlives the
// connection: the switch ends it. Its CANCEL leaves nothing waiting for a
// final that cannot come.
func TestWSCloseSparesProceedingInvite(t *testing.T) {
	for code, reason := range map[int]string{100: "Trying", 180: "Ringing"} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit)})
			p := dialWSPeer(t, h)
			uri := p.registerAs(t, h, "ws", "1001")
			req, final := h.callWS(t, uri)
			p.respond(t, p.nextInvite(t), code, reason)
			_ = p.c.Close() // right behind the response
			waitFor(t, 3*time.Second, "the connection to end", func() bool { return h.srv.streams.open() == 0 })
			select {
			case res := <-final:
				t.Fatalf("the call ended with %v", res)
			case <-time.After(700 * time.Millisecond):
			}
			if code == 180 {
				waitFor(t, time.Second, "the 180 at the switch", func() bool {
					for _, c := range h.fs.responseCodes(fsip.CallID(req)) {
						if c == 180 {
							return true
						}
					}
					return false
				})
			}
			if st, err := sendSwitchCancel(h, req); err != nil || st != 200 {
				t.Fatalf("CANCEL: %d, %v", st, err)
			}
			expectFinal(t, final, 487, 3*time.Second)
			assertNothingHeld(t, h)
		})
	}
}

// A final sent right before the close is the one the switch gets.
func TestWSFinalBeforeCloseIsRelayed(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit)})
	for range 20 {
		p := dialWSPeer(t, h)
		uri := p.registerAs(t, h, "ws", "1001")
		_, final := h.callWS(t, uri)
		p.respond(t, p.nextInvite(t), 486, "Busy Here")
		_ = p.c.Close()
		expectFinal(t, final, 486, 3*time.Second)
	}
	assertNothingHeld(t, h)
}

// The switch's CANCEL and the close race: the switch gets one final, whichever
// wins.
func TestWSCloseRacesCancel(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit)})
	won := map[int]int{}
	for i := range 30 {
		p := dialWSPeer(t, h)
		uri := p.registerAs(t, h, "ws", "1001")
		req, final := h.callWS(t, uri)
		p.nextInvite(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			if st, err := sendSwitchCancel(h, req); err != nil || st != 200 && st != 481 {
				t.Errorf("CANCEL: %d, %v", st, err)
			}
		})
		wg.Go(func() {
			<-start
			time.Sleep(time.Duration(i%10) * 50 * time.Microsecond)
			_ = p.c.Close()
		})
		close(start)
		var code int
		select {
		case res := <-final:
			if res == nil || res.StatusCode != 404 && res.StatusCode != 487 {
				t.Fatalf("final = %v, want 404 or 487", res)
			}
			code = res.StatusCode
		case <-time.After(3 * time.Second):
			t.Fatal("no final")
		}
		wg.Wait()
		time.Sleep(20 * time.Millisecond) // for a second final to show
		if got := finals(h, req); len(got) != 1 || got[code] == 0 {
			t.Fatalf("finals = %v, want only %d", got, code)
		}
		won[code]++
	}
	t.Logf("finals: %v", won)
	assertNothingHeld(t, h)
}

// atSend is a log handler that holds inviteToClient when it has looked the
// binding up and is about to send: it signals reached and waits for resume.
type atSend struct {
	slog.Handler
	reached, resume chan struct{}
}

func (a atSend) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "proxying INVITE to client" {
		a.reached <- struct{}{}
		<-a.resume
	}
	return a.Handler.Handle(ctx, r)
}

func (a atSend) WithAttrs(as []slog.Attr) slog.Handler {
	a.Handler = a.Handler.WithAttrs(as)
	return a
}

// A connection that closes between the lookup of the binding and the send
// gives the 404 of one that closes later, and the INVITE does not go to another
// connection that has taken the IP and port since.
func TestWSCloseBeforeSend(t *testing.T) {
	for _, reused := range []bool{false, true} {
		t.Run(fmt.Sprintf("port reused %v", reused), func(t *testing.T) {
			hold := atSend{newLogRecorder(), make(chan struct{}, 1), make(chan struct{})}
			h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit), log: hold})
			var once sync.Once
			resume := func() { once.Do(func() { close(hold.resume) }) }
			t.Cleanup(resume)
			from := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: freeTCPPort(t)}
			p := dialWSPeerFrom(t, h, from)
			uri := p.registerAs(t, h, "ws", "1001")
			_, sc := serverConn(t, h, "ws", p)
			_, final := h.callWS(t, uri)
			select {
			case <-hold.reached:
			case <-time.After(3 * time.Second):
				t.Fatal("the INVITE never reached the send")
			}
			var second *wsPeer
			if reused {
				// A reset leaves no TIME_WAIT on the port.
				_ = p.c.Conn.(*net.TCPConn).SetLinger(0)
				_ = p.c.Close()
				waitFor(t, 3*time.Second, "the connection to end", func() bool { return h.srv.streams.open() == 0 })
				second = dialWSPeerFrom(t, h, from)
				waitFor(t, 3*time.Second, "the second connection in the pool", func() bool {
					c, err := h.srv.srv.TransportLayer().GetConnection("ws", from.String())
					if err != nil {
						return false
					}
					_, _ = c.TryClose()
					return wsStream(c) != sc
				})
			} else {
				_ = sc.Close()
			}
			resume()
			expectFinal(t, final, 404, 3*time.Second)
			if second != nil {
				select {
				case m := <-second.msgs:
					t.Fatalf("the later connection received %.60q", m)
				case <-time.After(200 * time.Millisecond):
				}
			}
			assertNothingHeld(t, h)
		})
	}
}

// dialWSPeerFrom is dialWSPeer from a local address of the test's choice. The
// system may hold the port for a moment after its last connection.
func dialWSPeerFrom(t *testing.T, h *harness, from *net.TCPAddr) *wsPeer {
	t.Helper()
	d := net.Dialer{LocalAddr: from, Timeout: 3 * time.Second}
	var c net.Conn
	var err error
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err = d.Dial("tcp", h.publicWS); err == nil {
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			t.Fatalf("dial from %v: %v", from, err)
		}
	}
	t.Cleanup(func() {
		_ = c.(*net.TCPConn).SetLinger(0) // no TIME_WAIT for the next user of the port
		_ = c.Close()
	})
	return newWSPeer(t, &rawConn{Conn: c, br: bufio.NewReader(c)})
}

// Only the INVITEs of the connection that closed end.
func TestWSCloseSparesOtherConnections(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit)})
	a, b := dialWSPeer(t, h), dialWSPeer(t, h)
	uriA, uriB := a.registerAs(t, h, "ws", "1001"), b.registerAs(t, h, "ws", "1002")
	_, a1 := h.callWS(t, uriA)
	a.nextInvite(t)
	_, a2 := h.callWS(t, uriA)
	a.nextInvite(t)
	_, other := h.callWS(t, uriB)
	inv := b.nextInvite(t)
	_ = a.c.Close()
	expectFinal(t, a1, 404, 3*time.Second)
	expectFinal(t, a2, 404, 3*time.Second)
	select {
	case res := <-other:
		t.Fatalf("the other client's call ended with %v", res)
	case <-time.After(300 * time.Millisecond):
	}
	b.respond(t, inv, 486, "Busy Here")
	expectFinal(t, other, 486, 3*time.Second)
	assertNothingHeld(t, h)
}

// A ping whose pong has come does not hold back the next one, though its
// deadline still runs.
func TestWSInviteAfterAnsweredPing(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(noPingLimit)})
	p := dialWSPeer(t, h)
	uri := p.registerAs(t, h, "ws", "1001")
	_, sc := serverConn(t, h, "ws", p)
	for n := int64(1); n <= 3; n++ {
		_, final := h.callWS(t, uri)
		inv := p.nextInvite(t)
		waitFor(t, 2*time.Second, "the ping for the INVITE", func() bool { return p.pings.Load() == n })
		waitFor(t, 2*time.Second, "its pong", func() bool { return sc.out.pongs.Load() == uint64(n) })
		p.respond(t, inv, 486, "Busy Here")
		expectFinal(t, final, 486, 3*time.Second)
	}
}

// INVITEs that go out at once, or while a ping is unanswered, cause one ping,
// and its deadline ends them all.
func TestWSInvitesShareUnansweredPing(t *testing.T) {
	const pong = time.Second
	h := startStreamHarness(t, streamOpts{ws: true, tune: invitePingTune(pong)})
	p := dialWSPeer(t, h)
	uri := p.registerAs(t, h, "ws", "1001")
	p.answer.Store(false)
	begin := time.Now()
	_, f1 := h.callWS(t, uri)
	_, f2 := h.callWS(t, uri)
	p.nextInvite(t)
	p.nextInvite(t)
	waitFor(t, time.Second, "the ping", func() bool { return p.pings.Load() == 1 })
	time.Sleep(pong / 2)
	_, f3 := h.callWS(t, uri)
	p.nextInvite(t)
	for _, f := range []chan *sip.Response{f1, f2, f3} {
		expectFinal(t, f, 404, pong+2*time.Second)
	}
	if took := time.Since(begin); took < pong || took > pong+pong/3 {
		t.Errorf("the calls ended after %v, want the first ping's deadline, %v", took, pong)
	}
	if n := p.pings.Load(); n != 1 {
		t.Errorf("%d pings, want 1", n)
	}
	assertNothingHeld(t, h)
}

// sipgo never dials the client when its connection is gone at the send.
func TestInviteOverNeverDials(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, wss: true})
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	for _, tr := range []string{"ws", "wss"} {
		req := h.fs.callRequest(sip.Uri{User: "1001", Host: "127.0.0.1"}, trap.Addr().String(), "")
		req.Laddr = sip.Addr{}
		req.SetTransport(strings.ToUpper(tr))
		if _, err := h.srv.inviteOver(&streamConn{out: newWSOut()}, req); !errors.Is(err, errNoFlow) {
			t.Errorf("%s: inviteOver = %v, want errNoFlow", tr, err)
		}
	}
	_ = trap.(*net.TCPListener).SetDeadline(time.Now().Add(300 * time.Millisecond))
	if c, err := trap.Accept(); err == nil {
		_ = c.Close()
		t.Error("the client's address was dialed")
	}
}

// awaitReader waits for a message handed to sipgo before the close, and none is
// handed out after it.
func TestWSAwaitReader(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	c, cli := pipeWSConn(t, h, h.srv.streamLim)
	const upgrade = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	go func() {
		_, _ = cli.Write([]byte(upgrade))
		_, _ = cli.Write(bytes.Repeat(clientFrame(ws.OpText, true, "SIP/2.0 180 Ringing\r\n\r\n"), 2))
	}()
	buf := make([]byte, 4096)
	for n := 0; n < len(upgrade); {
		m, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	wsc := &sip.WSConnection{Conn: c}
	if _, err := wsc.Read(buf); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	passed := make(chan struct{})
	go func() { c.out.awaitReader(); close(passed) }()
	select {
	case <-passed:
		t.Fatal("awaitReader returned while the message was being handled")
	case <-time.After(100 * time.Millisecond):
	}
	if n, err := wsc.Read(buf); err == nil {
		t.Fatalf("read %q after the close", buf[:n])
	}
	select {
	case <-passed:
	case <-time.After(3 * time.Second):
		t.Fatal("awaitReader still waits after the last read")
	}
}
