package edge

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/config"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// This file tests the hot reload of edge.switch and edge.switch_carrier_port
// (issue #425) through the production path, as carrierreload_test.go does
// for the carriers: the config is a file under config.Watch, and the edge's
// PrepareReload is its pre-publish hook.
//
// Timing-based over real UDP loopback: re-run once before treating a flake as
// failure.

var switchLine = regexp.MustCompile(`(?m)^  switch: \[.*\]$`)

// withSwitches is yaml with edge.switch set to nodes.
func withSwitches(t *testing.T, yaml string, nodes ...string) string {
	t.Helper()
	if !switchLine.MatchString(yaml) {
		t.Fatal("the config has no edge.switch line")
	}
	return switchLine.ReplaceAllLiteralString(yaml, "  switch: ["+strings.Join(nodes, ", ")+"]")
}

// privateOptions sends, from conn, an OPTIONS naming FreeSBC's private side
// to h's private socket and returns the answer, if one comes within wait.
// The switch's keep-alive is answered 200 there; any other source gets
// nothing.
func privateOptions(t *testing.T, h *harness, conn *net.UDPConn, wait time.Duration) (string, bool) {
	t.Helper()
	ap := conn.LocalAddr().(*net.UDPAddr)
	if _, err := conn.WriteToUDP(sharedOptions(h.privateSIP, ap.IP.String(), ap.Port), mustUDP(h.privateSIP)); err != nil {
		t.Fatal(err)
	}
	return readDatagram(conn, wait)
}

// nodeNames is the address of every node SwitchNodes reports, a retiring
// one suffixed with " (retiring)".
func nodeNames(s *Server) []string {
	var out []string
	for _, n := range s.SwitchNodes() {
		name := n.Address
		if n.Retiring {
			name += " (retiring)"
		}
		out = append(out, name)
	}
	return out
}

// The pool a reload makes: a removed node retires from the time it left and
// keeps that time across later reloads, a re-added one is live again, and
// the trusted IPs are those of every node, live or retiring.
func TestSwitchPoolReplace(t *testing.T) {
	a, b, c := "10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.3:5060"
	nodes := func(names ...string) map[string]endpoint {
		cfg := clampConfig(t, "{ip: 203.0.113.7}", "10.77.0.2", strings.Join(names, ", "))
		return switchEndpoints(cfg)
	}
	t0, t1 := time.Unix(1000, 0), time.Unix(2000, 0)
	p := newSwitchPool(nodes(a, b), nil).replace(nodes(a), t0)
	if !equalStrings(p.names, []string{a}) || len(p.retiring) != 1 || !p.retiring[b].since.Equal(t0) {
		t.Fatalf("after removing b: names %v, retiring %v", p.names, p.retiring)
	}
	if !p.fromUpstream(netip.MustParseAddr("10.0.0.2")) {
		t.Error("a retiring node's IP is not trusted")
	}
	if order := p.upstreamDialOrder("1001", func(string) bool { return true }); !equalStrings(order, []string{a}) {
		t.Errorf("dial order %v names a retiring node", order)
	}
	if p.retiring[b].host != b {
		t.Errorf("retiring[%s] = %+v, want its endpoint", b, p.retiring[b])
	}

	q := p.replace(nodes(c), t1)
	if !equalStrings(q.retiringNames(), []string{a, b}) || !q.retiring[b].since.Equal(t0) || !q.retiring[a].since.Equal(t1) {
		t.Errorf("after replacing a with c: retiring %v", q.retiring)
	}
	r := q.replace(nodes(b, c), t1)
	if !equalStrings(r.names, []string{b, c}) || !equalStrings(r.retiringNames(), []string{a}) {
		t.Errorf("after re-adding b: names %v, retiring %v", r.names, r.retiringNames())
	}
	if w := r.without([]string{a}); len(w.retiring) != 0 || w.fromUpstream(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("a dropped retiring node stays: retiring %v", w.retiring)
	}
}

// sweepServer is a Server with just what sweepRetiring and carrierRURI read.
func sweepServer(pool *switchPool) *Server {
	m := NewMetrics()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Server{log: log, dialogs: newDialogTable(m, log), subs: newSubTable(m),
		carrierRegs: newCarrierRegTable(), upstreamCooldown: newCooldownTable()}
	s.pool.Store(pool)
	return s
}

// A retiring node is not dropped before the grace, nor before it has been
// unused for cancelLinger; a live carrier registration it made does not hold
// it. Once dropped its cooldown is forgotten.
func TestSwitchSweepRetiring(t *testing.T) {
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	cfg := clampConfig(t, "{ip: 203.0.113.7}", "10.77.0.2", a+", "+b)
	all := switchEndpoints(cfg)
	live := map[string]endpoint{a: all[a]}
	now := time.Now()
	s := sweepServer(newSwitchPool(all, nil).replace(live, now))
	s.upstreamCooldown.Penalize(b, time.Hour)
	s.carrierRegs.put(carrierBinding{token: "t1", carrier: "alpha", node: b, expires: now.Add(time.Hour)})

	s.sweepRetiring(now.Add(switchRetireGrace - time.Second))
	if _, ok := s.switches().retiring[b]; !ok {
		t.Fatal("a retiring node was dropped before the grace")
	}
	unused := now.Add(switchRetireGrace)
	s.sweepRetiring(unused)
	if _, ok := s.switches().retiring[b]; !ok {
		t.Fatal("a retiring node was dropped at the first sweep that found it unused")
	}
	s.sweepRetiring(unused.Add(cancelLinger - time.Second))
	if _, ok := s.switches().retiring[b]; !ok {
		t.Fatal("a retiring node was dropped before cancelLinger unused")
	}
	s.sweepRetiring(unused.Add(cancelLinger))
	if _, ok := s.switches().retiring[b]; ok {
		t.Fatal("a retiring node nothing refers to was kept")
	}
	if n := s.upstreamCooldown.snapshot([]string{b}, now)[0]; n.State != NodeHealthy || !n.LastFailure.IsZero() {
		t.Errorf("the dropped node's cooldown state stays: %+v", n)
	}
	if !equalStrings(s.switches().names, []string{a}) {
		t.Errorf("the sweep changed the live nodes: %v", s.switches().names)
	}
}

// An early (ringing) dialog and a subscription each hold the node at their
// private end past the grace, by its IP, and a use found between two sweeps
// starts its disuse again.
func TestSwitchSweepHeldByEarlyDialogAndSubscription(t *testing.T) {
	a, b := "10.0.0.1:5060", "10.0.0.2:5060"
	cfg := clampConfig(t, "{ip: 203.0.113.7}", "10.77.0.2", a+", "+b)
	all := switchEndpoints(cfg)
	now := time.Now()
	s := sweepServer(newSwitchPool(all, nil).replace(map[string]endpoint{a: all[a]}, now))
	retiring := func() bool { _, ok := s.switches().retiring[b]; return ok }
	t0 := now.Add(switchRetireGrace)
	s.sweepRetiring(t0) // unused from here

	// The public ends are on another IP: only the private end, b, holds it.
	d, res := s.dialogs.begin(unitInvite("ringing"), planePublic, 0)
	if res != beginOK {
		t.Fatal(res)
	}
	d.setEarlyRemote("198.51.100.9:5060", "udp", b)
	s.sweepRetiring(t0.Add(cancelLinger))
	if !retiring() {
		t.Fatal("a node an early dialog refers to was dropped")
	}
	d.end(endShutdown)
	s.sweepRetiring(t0.Add(2 * cancelLinger)) // unused again from here

	route := dialogRoute{transport: "udp", publicRemote: "198.51.100.9:5062", privateRemote: b}
	sub, sres := s.subs.begin("sub", "st", "tok", planePublic, route, sip.Uri{}, sip.Uri{}, now)
	if sres != subBeginOK {
		t.Fatal(sres)
	}
	s.sweepRetiring(t0.Add(3 * cancelLinger))
	if !retiring() {
		t.Fatal("a node a subscription refers to was dropped")
	}
	s.subs.end(sub)
	s.sweepRetiring(t0.Add(4 * cancelLinger))
	if !retiring() {
		t.Fatal("a node was dropped at the first sweep after its last use")
	}
	s.sweepRetiring(t0.Add(5 * cancelLinger))
	if retiring() {
		t.Fatal("a node unused for cancelLinger was kept")
	}
}

// pumpInvite records the switch node as the private end of a ringing call
// (dialog.earlyPrivate), the address sweepRetiring holds the node by.
func TestSwitchEarlyDialogNamesNode(t *testing.T) {
	h := startHarness(t, false)
	h.fs.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		_ = tx.Respond(sip.NewResponseFromRequest(req, 180, "Ringing", nil))
		return true // never answer: wait to be cancelled
	})
	phone := newUDPClient(t)
	invite := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(freePort(t)))
	invite.SetTransport("UDP")
	invite.SetDestination(h.publicUDP)
	callID, tag := fsip.CallID(invite), fsip.FromTag(invite)
	cancelReq := buildCancelFor(invite) // before the send mutates invite
	go func() {
		ctx, cancel := timeoutCtx(10 * time.Second)
		defer cancel()
		if tx, err := phone.cli.TransactionRequest(ctx, invite); err == nil {
			defer tx.Terminate()
			select {
			case <-tx.Done():
			case <-ctx.Done():
			}
		}
	}()
	var private string
	waitFor(t, 3*time.Second, "the ringing call to name its private end", func() bool {
		d, ok := h.srv.dialogs.early(callID, tag, fsip.CSeqNumber(invite))
		if !ok {
			return false
		}
		h.srv.dialogs.mu.Lock()
		defer h.srv.dialogs.mu.Unlock()
		private = d.earlyPrivate
		return private != ""
	})
	if private != h.upstream {
		t.Errorf("the ringing call's private end is %q, want the switch node %s", private, h.upstream)
	}
	if res := phone.do(t, cancelReq, h.publicUDP); res.StatusCode != 200 {
		t.Fatalf("CANCEL: got %d", res.StatusCode)
	}
	waitForRelease(t, h)
}

// A series' dial order names live nodes of the pool it took, so each
// resolves there whatever a reload swaps in after it. A carrier registration
// pins its calls to its node only while that node is live in the pool the
// call took (carrierRURI): once a reload removed it, the call is hashed.
func TestSwitchDialOrderSurvivesSwap(t *testing.T) {
	a, b, c, d := "10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.3:5060", "10.0.0.4:5060"
	nodes := func(names ...string) map[string]endpoint {
		return switchEndpoints(clampConfig(t, "{ip: 203.0.113.7}", "10.77.0.2", strings.Join(names, ", ")))
	}
	p := newSwitchPool(nodes(a, b, c), nil)
	order := p.upstreamDialOrder("1001", func(string) bool { return true })
	if len(order) != 3 {
		t.Fatalf("dial order %v, want all three nodes", order)
	}
	for _, name := range order {
		if e, ok := p.nodes[name]; !ok || !e.addr.IsValid() || e.host != name {
			t.Errorf("nodes[%s] in the pool the order came from = %+v, %v", name, e, ok)
		}
	}

	now := time.Now()
	s := sweepServer(p.replace(nodes(d), now))
	s.carrierRegs.put(carrierBinding{token: "t1", carrier: "alpha", node: order[0], expires: now.Add(time.Hour)})
	req := sip.NewRequest(sip.INVITE, sip.Uri{User: "2002", Host: "203.0.113.7", UriParams: sip.NewParams()})
	req.Recipient.UriParams.Add(contactTokenParam, "t1")
	if bnd, ok := s.carrierRURI(p, req, "alpha"); !ok || bnd.node != order[0] {
		t.Errorf("carrierRURI in the pool it was live in = %+v, %v; want the registration on %s", bnd, ok, order[0])
	}
	if bnd, ok := s.carrierRURI(s.switches(), req, "alpha"); ok {
		t.Errorf("carrierRURI = %+v; want no pin to the retiring node %s", bnd, order[0])
	}
}

// A node added by a reload takes the users its hash now names, for
// registrations and calls, and its requests are trusted on the private
// socket, where they were dropped before. A node that stays keeps its
// cooldown.
func TestSwitchReloadAddsNode(t *testing.T) {
	// Two unreachable nodes, so no switch node is on 127.0.0.1 before the
	// reload (see startHarnessSwitches).
	const deadA, deadB = "10.255.255.1:5060", "10.255.255.2:5060"
	h, _ := startHarnessSwitches(t, []string{deadA, deadB})
	w := watchConfig(t, h, h.yaml)
	h.srv.upstreamCooldown.Penalize(deadA, time.Hour)

	sw := auditUDP(t) // the new node's IP, 127.0.0.1
	if got, ok := privateOptions(t, h, sw, 700*time.Millisecond); ok {
		t.Fatalf("OPTIONS from a host that is no switch node was answered: %q", got)
	}

	added := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	fs := startFakeSwitch(t, added)
	h.upstreams[added] = fs
	w.mustReload(t, withSwitches(t, h.yaml, deadA, deadB, added))

	pool := h.srv.switches()
	if !equalStrings(pool.names, []string{deadA, deadB, added}) || len(pool.retiring) != 0 {
		t.Fatalf("pool after the reload: %v, retiring %v", pool.names, pool.retiringNames())
	}
	if got, ok := privateOptions(t, h, sw, 3*time.Second); !ok || !strings.HasPrefix(got, "SIP/2.0 200") {
		t.Fatalf("OPTIONS from the added node: got %q (ok=%v), want 200", got, ok)
	}
	if h.srv.upstreamCooldown.Available(deadA) {
		t.Error("a node the reload kept lost its cooldown")
	}

	user := userForNode(t, pool, nodeIndex(t, pool, added))
	phone := newUDPClient(t)
	registerUser(t, phone, user, h.publicUDP)
	if got := len(fs.waitFor(sip.REGISTER, 2, 3*time.Second)); got != 2 {
		t.Fatalf("the added node saw %d REGISTERs, want 2", got)
	}
	invite := phone.buildInvite(user, "2002", "example.com", phoneOfferSDP(freePort(t)))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: got %d, want 200", res.StatusCode)
	}
	if requestByCallID(fs.waitFor(sip.INVITE, 1, 3*time.Second), invite.CallID().Value()) == nil {
		t.Fatal("the added node never saw the INVITE")
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	if bye := phone.do(t, buildBye(phone, invite, res), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}
	waitForRelease(t, h)
}

// placeCall is a call from phone (a carrier source) hashed to user, which
// node's fake switch fs answers with a To tag. It returns the INVITE phone
// sent, the 200, the INVITE fs received and fs's tag.
func placeCall(t *testing.T, h *harness, phone *client, fs *fakeSwitch, tags chan string, user string) (*sip.Request, *sip.Response, *sip.Request, string) {
	t.Helper()
	invite := phone.buildInvite(user, user, "example.com", phoneOfferSDP(4000))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE for %s: got %d, want 200", user, res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	waitForDialog(t, h, invite.CallID().Value())
	got := requestByCallID(fs.waitFor(sip.INVITE, 1, 3*time.Second), invite.CallID().Value())
	if got == nil {
		t.Fatalf("the node never saw %s's INVITE", user)
	}
	select {
	case tag := <-tags:
		return invite, res, got, tag
	case <-time.After(3 * time.Second):
		t.Fatal("the node's To tag never came")
	}
	return nil, nil, nil, ""
}

// removeNodeWithCalls is the removal test on either layout. Two calls ride
// node gone (fake switch fs); a reload leaves stays alone. Both calls keep
// working both ways, in-dialog requests and BYE (in the single-IP layout
// with no admission drop or shield record for gone); a new call no longer
// reaches gone, and a new call from gone is refused 503 while one from stays
// goes through; gone is listed as retiring until the second call ends, the
// grace is over and it has been unused for cancelLinger, then dropped with
// its cooldown. src is a socket on gone's IP: its OPTIONS on the private
// socket is answered while gone retires. staysFS is the fake switch at
// stays, nil when stays is unreachable.
func removeNodeWithCalls(t *testing.T, h *harness, w *watchedConfig, stays, gone string, staysFS, fs *fakeSwitch, src *net.UDPConn) {
	t.Helper()
	pool := h.srv.switches()
	u1 := userForNode(t, pool, nodeIndex(t, pool, gone))
	u2 := userForNode(t, pool, nodeIndex(t, pool, gone), u1)
	tags := make(chan string, 1)
	fs.setInviteHook(auditTaggedAnswerHook(fs, tags, nil))
	phone := newUDPClient(t)
	inv1, res1, got1, tag1 := placeCall(t, h, phone, fs, tags, u1)
	_, _, got2, tag2 := placeCall(t, h, phone, fs, tags, u2)
	// A registered client, for calls the switch places.
	callee := newUDPClient(t)
	registerUser(t, callee, u1, h.publicUDP)
	contacts := fs.contacts()
	var ruri sip.Uri
	if err := sip.ParseUri(contacts[len(contacts)-1], &ruri); err != nil {
		t.Fatal(err)
	}
	drops := totalAdmissionDrops(h)

	w.mustReload(t, withSwitches(t, h.yaml, stays))
	if got, want := nodeNames(h.srv), []string{stays, gone + " (retiring)"}; !equalStrings(got, want) {
		t.Errorf("SwitchNodes = %v, want %v", got, want)
	}
	h.srv.upstreamCooldown.Penalize(gone, time.Hour)

	// The removed node starts no new call; the node that stays does.
	if res := fs.call(t, ruri, h.privateSIP, phoneOfferSDP(fs.rtpPort)); res.StatusCode != 503 {
		t.Fatalf("a new call from the removed node: got %d, want 503", res.StatusCode)
	}
	if n := h.srv.dialogs.sessionCount(); n != 2 {
		t.Fatalf("%d dialogs after the removed node's new call, want its 2 calls", n)
	}
	if staysFS != nil {
		auditPhoneAnswers(callee, auditUDPPort(auditUDP(t)), nil)
		res := staysFS.call(t, ruri, h.privateSIP, phoneOfferSDP(staysFS.rtpPort))
		if res.StatusCode != 200 {
			t.Fatalf("a new call from the node that stays: got %d, want 200", res.StatusCode)
		}
		staysFS.sendAckTo2xx(t, res)
		if r := staysFS.uacBye(t, res); r.StatusCode != 200 {
			t.Fatalf("BYE from the node that stays: got %d, want 200", r.StatusCode)
		}
	}

	// The first call, both ways: a re-INVITE from the phone, an INFO from
	// the removed node, the phone's BYE.
	if _, re := auditPhoneReInvite(t, h, phone, inv1, res1, 2, phoneOfferSDP(4000)); re.StatusCode != 200 {
		t.Fatalf("re-INVITE on the removed node's call: got %d, want 200", re.StatusCode)
	}
	drain(phone.inbound)
	if r := fs.inDialog(t, sip.INFO, got1, tag1); r.StatusCode != 200 {
		t.Fatalf("INFO from the removed node: got %d, want 200", r.StatusCode)
	}
	select {
	case req := <-phone.inbound:
		if req.Method != sip.INFO {
			t.Fatalf("the phone received %s, want INFO", req.Method)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the removed node's INFO never reached the phone")
	}
	if bye := phone.do(t, buildBye(phone, inv1, res1), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE to the removed node: got %d, want 200", bye.StatusCode)
	}
	if fs.waitForCallBye(inv1.CallID().Value()) == nil {
		t.Fatal("the removed node never saw the phone's BYE")
	}

	// The second call holds the node past the grace.
	h.srv.sweepRetiring(time.Now().Add(switchRetireGrace))
	if _, ok := h.srv.switches().retiring[gone]; !ok {
		t.Fatal("the node was dropped under a live call")
	}
	drain(phone.inbound)
	if r := fs.inDialog(t, sip.BYE, got2, tag2); r.StatusCode != 200 {
		t.Fatalf("BYE from the removed node: got %d, want 200", r.StatusCode)
	}
	select {
	case req := <-phone.inbound:
		if req.Method != sip.BYE {
			t.Fatalf("the phone received %s, want BYE", req.Method)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the removed node's BYE never reached the phone")
	}

	// A new call for the same user no longer reaches the removed node.
	next := phone.buildInvite(u1, u1, "example.com", phoneOfferSDP(4000))
	nres := phone.do(t, next, h.publicUDP)
	if staysFS != nil {
		if nres.StatusCode != 200 || requestByCallID(staysFS.waitFor(sip.INVITE, 1, 3*time.Second), next.CallID().Value()) == nil {
			t.Fatalf("a new call after the reload: got %d, want 200 from the node that stays", nres.StatusCode)
		}
		sendAck(t, phone, next, nres, h.publicUDP)
		if bye := phone.do(t, buildBye(phone, next, nres), h.publicUDP); bye.StatusCode != 200 {
			t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
		}
	}
	if requestByCallID(fs.received(sip.INVITE), next.CallID().Value()) != nil {
		t.Error("a new call reached the removed node")
	}
	waitForRelease(t, h)

	// Only the shared socket has a public path the node's datagrams could
	// take; the private socket's reads never reach admission or the shield.
	if h.srv.shared {
		if n := totalAdmissionDrops(h); n != drops {
			t.Errorf("admission drops went from %d to %d: the removed node's requests took the public path", drops, n)
		}
		top, _ := h.srv.currentShield().Offenders(10)
		for _, o := range top {
			if o.Source == hostOf(gone) {
				t.Errorf("the removed node is in the offender table: %+v", o)
			}
		}
	}

	// Still within the grace: kept, and trusted.
	h.srv.sweepRetiring(time.Now())
	if got, ok := privateOptions(t, h, src, 3*time.Second); !ok || !strings.HasPrefix(got, "SIP/2.0 200") {
		t.Fatalf("OPTIONS from the retiring node: got %q (ok=%v), want 200", got, ok)
	}
	// Past it, with nothing referring to the node: kept for cancelLinger
	// more, then dropped.
	past := time.Now().Add(switchRetireGrace)
	h.srv.sweepRetiring(past)
	if got := nodeNames(h.srv); len(got) != 2 {
		t.Fatalf("SwitchNodes at the first sweep that found the node unused = %v, want it still retiring", got)
	}
	h.srv.sweepRetiring(past.Add(cancelLinger))
	if got := nodeNames(h.srv); !equalStrings(got, []string{stays}) {
		t.Fatalf("SwitchNodes after the sweep = %v, want [%s]", got, stays)
	}
	if n := h.srv.upstreamCooldown.snapshot([]string{gone}, time.Now())[0]; n.State != NodeHealthy || !n.LastFailure.IsZero() {
		t.Errorf("the dropped node's cooldown state stays: %+v", n)
	}
	if got, ok := privateOptions(t, h, src, 700*time.Millisecond); ok {
		t.Errorf("OPTIONS from the dropped node was answered: %q", got)
	}
}

// waitForCallBye waits for the BYE of the call callID.
func (f *fakeSwitch) waitForCallBye(callID string) *sip.Request {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r := requestByCallID(f.received(sip.BYE), callID); r != nil {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

// A node removed while it carries calls, in the two-address layout. The
// node that stays is unreachable, so that the removed one, on 127.0.0.1,
// has an IP of its own.
func TestSwitchReloadRemovesNodeWithCall(t *testing.T) {
	const stays = "10.255.255.1:5060"
	gone := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	h, switches := startHarnessSwitches(t, []string{stays, gone})
	w := watchConfig(t, h, h.yaml)
	removeNodeWithCalls(t, h, w, stays, gone, nil, switches[gone], auditUDP(t))
}

// The same in the single-IP layout, where the switch is trusted by source IP
// on the shared socket: the removed node's requests keep the private path
// (no admission drop, no strike) while it retires, and once it is dropped
// its OPTIONS takes the public path and is admission dropped.
func TestSharedSocketSwitchReloadRemovesNode(t *testing.T) {
	requireLoopbackAlias(t, sharedSwitchIP)
	requireLoopbackAlias(t, "127.0.0.3")
	pubUDP := freePort(t)
	stays := fmt.Sprintf("%s:%d", sharedSwitchIP, freePort(t))
	gone := fmt.Sprintf("127.0.0.3:%d", freePort(t))
	h := newHarnessShared(t, []string{stays, gone}, pubUDP, harnessCarrierSources)
	staysFS, goneFS := startFakeSwitch(t, stays), startFakeSwitch(t, gone)
	h.upstreams[stays], h.upstreams[gone] = staysFS, goneFS
	h.run()
	w := watchConfig(t, h, h.yaml)
	src := listenRTPOn(t, "127.0.0.3", 0)
	removeNodeWithCalls(t, h, w, stays, gone, staysFS, goneFS, src)
	waitFor(t, 3*time.Second, "the dropped node's OPTIONS to count as an admission drop", func() bool {
		return admissionDrops(h, dropOptions) >= 1
	})
}

// Reloads that add and remove switch nodes run while calls are placed: no
// call is left without a destination (each is answered 200 by a node of the
// pool it took), and -race watches the swaps against the requests.
func TestSwitchReloadDuringInvites(t *testing.T) {
	a := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	b := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	c := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	h, _ := startHarnessSwitches(t, []string{a, b, c})
	w := watchConfig(t, h, h.yaml)
	configs := []string{
		withSwitches(t, h.yaml, a, b),
		withSwitches(t, h.yaml, a, c),
		withSwitches(t, h.yaml, b),
		withSwitches(t, h.yaml, a, b, c),
	}
	var reloads atomic.Int32
	var failed atomic.Bool
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if !w.reload(t, configs[i%len(configs)]) {
				t.Errorf("reload %d failed: %s", i, h.store.ReloadStatus().LastError)
				failed.Store(true)
				return
			}
			reloads.Add(1)
		}
	}()
	t.Cleanup(func() { close(stop); <-done })

	phone := newUDPClient(t)
	for i := 0; reloads.Load() < 6; i++ {
		if failed.Load() {
			t.FailNow()
		}
		user := fmt.Sprintf("user%d", i)
		invite := phone.buildInvite(user, user, "example.com", phoneOfferSDP(4000))
		res := phone.do(t, invite, h.publicUDP)
		if res.StatusCode != 200 {
			t.Fatalf("INVITE %d during reloads: got %d, want 200", i, res.StatusCode)
		}
		sendAck(t, phone, invite, res, h.publicUDP)
		if bye := phone.do(t, buildBye(phone, invite, res), h.publicUDP); bye.StatusCode != 200 {
			t.Fatalf("BYE %d during reloads: got %d, want 200", i, bye.StatusCode)
		}
	}
	waitForRelease(t, h)
}

// A changed edge.switch_carrier_port sends new carrier calls to the new
// port; a call up before the reload keeps the address it has.
func TestSwitchReloadCarrierPort(t *testing.T) {
	h := startHarness(t, false) // 127.0.0.1 is a carrier source
	w := watchConfig(t, h, h.yaml)
	phone := newUDPClient(t)
	offer := phoneOfferSDP(4000)
	live := phone.buildInvite("+442071234567", "+15551230000", "example.com", offer)
	res := phone.do(t, live, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("carrier INVITE: got %d, want 200", res.StatusCode)
	}
	sendAck(t, phone, live, res, h.publicUDP)
	waitForDialog(t, h, live.CallID().Value())

	cp := freePort(t)
	cs := startFakeSwitch(t, fmt.Sprintf("127.0.0.1:%d", cp))
	h.upstreams["carrier-port"] = cs
	w.mustReload(t, strings.Replace(h.yaml, "edge:\n", fmt.Sprintf("edge:\n  switch_carrier_port: %d\n", cp), 1))

	next := phone.buildInvite("+442071234567", "+15551230000", "example.com", offer)
	nres := phone.do(t, next, h.publicUDP)
	if nres.StatusCode != 200 {
		t.Fatalf("carrier INVITE after the reload: got %d, want 200", nres.StatusCode)
	}
	if requestByCallID(cs.waitFor(sip.INVITE, 1, 3*time.Second), next.CallID().Value()) == nil {
		t.Fatal("the new carrier call did not reach the new carrier port")
	}
	sendAck(t, phone, next, nres, h.publicUDP)

	if _, re := auditPhoneReInvite(t, h, phone, live, res, 2, offer); re.StatusCode != 200 {
		t.Fatalf("re-INVITE on the live call: got %d, want 200", re.StatusCode)
	}
	if bye := phone.do(t, buildBye(phone, live, res), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE on the live call: got %d, want 200", bye.StatusCode)
	}
	if h.fs.waitForCallBye(live.CallID().Value()) == nil {
		t.Fatal("the live call's BYE did not reach the old port")
	}
	var n int
	for _, r := range h.fs.received(sip.INVITE) {
		if r.CallID().Value() == live.CallID().Value() {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the old port saw %d INVITEs of the live call, want 2 (the call and its re-INVITE)", n)
	}
	for _, r := range cs.received(sip.INVITE) {
		if r.CallID().Value() == live.CallID().Value() {
			t.Error("the live call's re-INVITE went to the new port")
		}
	}
	if bye := phone.do(t, buildBye(phone, next, nres), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE on the new call: got %d, want 200", bye.StatusCode)
	}
	if cs.waitForCallBye(next.CallID().Value()) == nil {
		t.Fatal("the new call's BYE did not reach the new port")
	}
	waitForRelease(t, h)
}

// A carrier's cached DNS answer that a reload makes a switch node's address
// is refused at the swap: no carrier destination, no carrier source.
func TestSwitchReloadReclampsCarrierDNS(t *testing.T) {
	const src = `
public: {ip: 203.0.113.7, bind: 198.51.100.4}
private: {ip: 10.77.0.2}
rtp: "10000-19999"
edge:
  switch: [%s]
  listen: {udp: 5060}
  carriers: {gw: "gw.carrier.test:5060"}
`
	parse := func(switches string) *config.Config {
		cfg, err := config.Parse([]byte(fmt.Sprintf(src, switches)))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	srv, err := New(config.NewStore(parse("10.77.0.10:5060")), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stub := &dnsStub{ips: map[string][]string{"gw.carrier.test": {"198.51.100.20"}}}
	srv.carriers.lookupSRV, srv.carriers.lookupIP = stub.lookupSRV, stub.lookupIP
	srv.carriers.refresh(context.Background())
	if dest, ok := srv.carriers.snapshot().carrierDest("gw"); !ok || dest != "198.51.100.20:5060" {
		t.Fatalf("carrierDest = %q, %v before the reload", dest, ok)
	}

	apply, err := srv.PrepareReload(parse("10.77.0.10:5060, 198.51.100.20:5060"), false)
	if err != nil || apply == nil {
		t.Fatalf("PrepareReload = %v, %v", apply != nil, err)
	}
	apply()
	assertRefused(t, srv.carriers, "gw", "198.51.100.20", clampSwitch)
}

// A reload that lands between a carrier lookup's clamp, which runs outside
// the directory's lock, and the storing of its answer still keeps the new
// node's address out: apply clamps the answer again under the lock.
func TestSwitchReloadDuringCarrierLookup(t *testing.T) {
	const src = `
public: {ip: 203.0.113.7, bind: 198.51.100.4}
private: {ip: 10.77.0.2}
rtp: "10000-19999"
edge:
  switch: [%s]
  listen: {udp: 5060}
  carriers: {gw: "gw.carrier.test:5060"}
`
	parse := func(switches string) *config.Config {
		cfg, err := config.Parse([]byte(fmt.Sprintf(src, switches)))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	srv, err := New(config.NewStore(parse("10.77.0.10:5060")), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stub := &dnsStub{ips: map[string][]string{"gw.carrier.test": {"198.51.100.20"}}}
	srv.carriers.lookupSRV, srv.carriers.lookupIP = stub.lookupSRV, stub.lookupIP
	var reloaded atomic.Bool
	srv.carriers.policy.isSwitch = func(ip netip.Addr) bool {
		isSwitch := srv.isSwitchIP(ip)
		if reloaded.CompareAndSwap(false, true) {
			// The lookup's own clamp has asked: the reload lands now.
			apply, err := srv.PrepareReload(parse("10.77.0.10:5060, 198.51.100.20:5060"), false)
			if err != nil || apply == nil {
				t.Fatalf("PrepareReload = %v, %v", apply != nil, err)
			}
			apply()
		}
		return isSwitch
	}
	srv.carriers.refresh(context.Background())
	if !reloaded.Load() {
		t.Fatal("the lookup never reached the clamp")
	}
	assertRefused(t, srv.carriers, "gw", "198.51.100.20", clampSwitch)
}

// A candidate node at the private socket the process started with fails the
// reload in the pre-publish hook (config.ValidateReload), even when the
// candidate moves private.ip so that it validates on its own: the previous
// snapshot stays published and the pool is unchanged.
func TestSwitchReloadRejectsPrivateSocket(t *testing.T) {
	h := startHarness(t, false)
	w := watchConfig(t, h, h.yaml)
	running, pool := h.store.Current(), h.srv.switches()
	moved := strings.Replace(h.yaml, "private: {ip: "+harnessPrivatePlaceholder+"}", "private: {ip: 192.0.2.251}", 1)
	if moved == h.yaml {
		t.Fatal("the harness config has no private.ip line")
	}
	if w.reload(t, withSwitches(t, moved, h.upstream, running.PrivateAddr().String())) {
		t.Fatal("a node at FreeSBC's own private socket was published")
	}
	e := h.store.ReloadStatus().LastError
	if !strings.Contains(e, "do not fit the settings this process started with") || !strings.Contains(e, "is FreeSBC's own private socket") {
		t.Errorf("reload error = %q, want the hook to name the private socket", e)
	}
	if h.store.Current() != running {
		t.Error("the store replaced its snapshot after a failed reload")
	}
	if h.srv.switches() != pool {
		t.Error("the edge swapped its switch pool after a failed reload")
	}
}

// subDeadline is the deadline of the one subscription record of callID.
func subDeadline(t *testing.T, h *harness, callID string) time.Time {
	t.Helper()
	h.srv.subs.mu.Lock()
	defer h.srv.subs.mu.Unlock()
	subs := h.srv.subs.byCallID[callID]
	if len(subs) != 1 {
		t.Fatalf("%d subscription records for %s, want 1", len(subs), callID)
	}
	return subs[0].deadline
}

// A subscription on a node a reload removed is never extended, whichever end
// holds it: a refresh is answered 481 and not relayed, the node's NOTIFY is
// relayed but does not push the record's deadline, and an unsubscribe still
// goes through. Once the records have expired the node is dropped.
func TestSwitchReloadSubscriptionNotExtended(t *testing.T) {
	const stays = "10.255.255.1:5060"
	gone := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	h, switches := startHarnessSwitches(t, []string{stays, gone})
	fs := switches[gone]
	subscribeAccepted(fs, "notifier-tag")
	w := watchConfig(t, h, h.yaml)
	pool := h.srv.switches()
	user := userForNode(t, pool, nodeIndex(t, pool, gone))
	phone := newUDPClient(t)
	registerUser(t, phone, user, h.publicUDP)
	contacts := fs.contacts()
	var ruri sip.Uri
	if err := sip.ParseUri(contacts[len(contacts)-1], &ruri); err != nil {
		t.Fatal(err)
	}
	phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, 200, "OK", nil)
		if req.Method == sip.SUBSCRIBE {
			res.To().Params.Remove("tag")
			res.To().Params.Add("tag", "phone-tag")
			res.AppendHeader(sip.NewHeader("Expires", "600"))
			res.AppendHeader(&sip.ContactHeader{Address: phone.contactURI(user)})
		}
		_ = tx.Respond(res)
	})

	// The phone subscribes to the node, and the node to the phone.
	up := establish(t, phone, fs, h.publicUDP, user, "dialog", 600)
	down := fs.callRequest(ruri, h.privateSIP, "")
	down.Method = sip.SUBSCRIBE
	down.CSeq().MethodName = sip.SUBSCRIBE
	down.RemoveHeader("Content-Type")
	down.AppendHeader(sip.NewHeader("Event", "presence"))
	down.AppendHeader(sip.NewHeader("Expires", "600"))
	downRes := sendFS(t, fs, down)
	if downRes.StatusCode != 200 {
		t.Fatalf("SUBSCRIBE from the node: got %d, want 200", downRes.StatusCode)
	}
	waitSubs(t, h, 2)

	w.mustReload(t, withSwitches(t, h.yaml, stays))
	deadline := subDeadline(t, h, fsip.CallID(up.sub))
	drain(phone.inbound)

	// A refresh from either end: 481, and nothing relayed.
	refresh := inDialogRequest(phone, sip.SUBSCRIBE, 2, up.sub, up.res)
	refresh.AppendHeader(sip.NewHeader("Event", "dialog"))
	refresh.AppendHeader(sip.NewHeader("Expires", "600"))
	if r := phone.do(t, refresh, h.publicUDP); r.StatusCode != 481 {
		t.Fatalf("the phone's refresh: got %d, want 481", r.StatusCode)
	}
	nodeRefresh := uacRequestFrom(sip.SUBSCRIBE, downRes, 2, fs)
	nodeRefresh.AppendHeader(sip.NewHeader("Event", "presence"))
	nodeRefresh.AppendHeader(sip.NewHeader("Expires", "600"))
	if r := sendFS(t, fs, nodeRefresh); r.StatusCode != 481 {
		t.Fatalf("the node's refresh: got %d, want 481", r.StatusCode)
	}
	if n := len(fs.received(sip.SUBSCRIBE)); n != 1 {
		t.Errorf("the node saw %d SUBSCRIBEs, want only the first", n)
	}
	if got := waitInbound(phone, sip.SUBSCRIBE, 500*time.Millisecond); got != nil {
		t.Error("the node's refresh reached the phone")
	}

	// The node's NOTIFY is relayed but does not push the deadline.
	if r := sendFS(t, fs, fsSubNotify(t, fs, up.seen, up.tag, 1, "dialog", "active;expires=3600", "", "")); r.StatusCode != 200 {
		t.Fatalf("the node's NOTIFY: got %d, want the phone's 200", r.StatusCode)
	}
	if got := subDeadline(t, h, fsip.CallID(up.sub)); got.After(deadline) {
		t.Errorf("the node's NOTIFY moved the deadline from %v to %v", deadline, got)
	}

	// An unsubscribe still goes through.
	unsub := inDialogRequest(phone, sip.SUBSCRIBE, 3, up.sub, up.res)
	unsub.AppendHeader(sip.NewHeader("Event", "dialog"))
	unsub.AppendHeader(sip.NewHeader("Expires", "0"))
	if r := phone.do(t, unsub, h.publicUDP); r.StatusCode != 200 {
		t.Fatalf("the phone's unsubscribe: got %d, want the node's 200", r.StatusCode)
	}
	if n := len(fs.waitFor(sip.SUBSCRIBE, 2, 3*time.Second)); n != 2 {
		t.Errorf("the node saw %d SUBSCRIBEs, want the unsubscribe as the second", n)
	}

	// The records hold the node until they expire; then it is dropped once
	// it has been unused for cancelLinger.
	later := time.Now().Add(switchRetireGrace + 10*time.Minute) // past both deadlines
	h.srv.sweepRetiring(later)
	if _, ok := h.srv.switches().retiring[gone]; !ok {
		t.Fatal("the node was dropped under its subscriptions")
	}
	if n := h.srv.subs.prune(later); n != 2 {
		t.Fatalf("pruned %d records at their expiry, want 2", n)
	}
	h.srv.sweepRetiring(later)
	h.srv.sweepRetiring(later.Add(cancelLinger))
	if got := nodeNames(h.srv); !equalStrings(got, []string{stays}) {
		t.Errorf("SwitchNodes after the records expired = %v, want [%s]", got, stays)
	}
}

// A save that moves the private socket (here private.ip) and changes the
// switch nodes fails as a whole: the new nodes would be reached from the old
// socket until a restart. The store and the pool keep what they had and a
// new call still reaches the running node; the move alone publishes, with
// its restart-only warning.
func TestSwitchReloadRefusesPrivateMove(t *testing.T) {
	h := startHarness(t, false) // 127.0.0.1 is a carrier source
	w := watchConfig(t, h, h.yaml)
	running, pool := h.store.Current(), h.srv.switches()
	moved := strings.Replace(h.yaml, "private: {ip: "+harnessPrivatePlaceholder+"}", "private: {ip: 192.0.2.251}", 1)
	if moved == h.yaml {
		t.Fatal("the harness config has no private.ip line")
	}
	if w.reload(t, withSwitches(t, moved, h.upstream, fmt.Sprintf("127.0.0.1:%d", freePort(t)))) {
		t.Fatal("new switch nodes and a moved private.ip were published together")
	}
	if e := h.store.ReloadStatus().LastError; !strings.Contains(e, "cannot change while private differs") {
		t.Errorf("reload error = %q, want the private.ip move named", e)
	}
	if h.store.Current() != running || h.srv.switches() != pool {
		t.Fatal("a failed reload replaced the snapshot or the pool")
	}
	phone := newUDPClient(t)
	invite := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(freePort(t)))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 || requestByCallID(h.fs.waitFor(sip.INVITE, 1, 3*time.Second), invite.CallID().Value()) == nil {
		t.Fatalf("a new call after the failed reload: got %d, want 200 from the running node", res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	if bye := phone.do(t, buildBye(phone, invite, res), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}
	waitForRelease(t, h)

	w.mustReload(t, moved)
	if got := h.store.ReloadStatus().RestartRequired; !equalStrings(got, []string{"private"}) {
		t.Errorf("restart required = %v, want [private]", got)
	}
	if h.srv.switches() != pool {
		t.Error("a reload that kept the switch nodes swapped the pool")
	}
}

// retiringRefusal is the whole error of a reload refused because of the
// carrier entries keys, one line each, in order. removedNow is set when the
// refused reload is the one that removes the nodes.
func retiringRefusal(removedNow bool, keys ...string) string {
	why := " a switch node that a reload removed and that is still trusted by its source IP while it retires; the reload passes once /api/switch-nodes no longer lists any such node"
	if removedNow {
		why = " a switch node that this same reload removes; save the removal without this entry first, then add it once /api/switch-nodes no longer lists the node"
	}
	var lines []string
	for _, key := range keys {
		covers := "is at the address of"
		if strings.HasPrefix(key, "edge.carrier_sources[") {
			covers = "covers"
		}
		lines = append(lines, key+": "+covers+why)
	}
	return strings.Join(lines, "\n")
}

// In the single-IP layout a literal carrier or a carrier source may not cover
// the IP of a retiring node, which is still trusted as the switch's: not in
// the save that removes the node, nor in a later one while it retires. The
// same candidate passes once the node is dropped. The error names each entry
// at fault once, whatever number of nodes it covers, and shows no address,
// written literally or as ${VAR}, also when the nodes are in no config any
// more.
func TestSharedSocketSwitchReloadRetiringCarrier(t *testing.T) {
	requireLoopbackAlias(t, sharedSwitchIP)
	requireLoopbackAlias(t, "127.0.0.3")
	for _, tc := range []struct {
		name string
		env  bool // the addresses are ${VAR}s
		late bool // the removed nodes came with a reload, not at startup
	}{
		{"literal", false, false},
		{"env", true, false},
		{"literal, node in no config", false, true},
		{"env, node in no config", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pubUDP := freePort(t)
			stays := fmt.Sprintf("%s:%d", sharedSwitchIP, freePort(t))
			gone := []string{fmt.Sprintf("127.0.0.3:%d", freePort(t)), fmt.Sprintf("127.0.0.3:%d", freePort(t))}
			// written is v as the file has it.
			written := func(name, v string) string {
				if !tc.env {
					return `"` + v + `"`
				}
				t.Setenv(name, v)
				return `"${` + name + `}"`
			}
			all := []string{stays, written("FREESBC_TEST_GONE_0", gone[0]), written("FREESBC_TEST_GONE_1", gone[1])}
			startup := all
			if tc.late {
				startup = all[:1]
			}
			h := newHarnessShared(t, startup, pubUDP, harnessCarrierSources)
			for _, node := range append([]string{stays}, gone...) {
				h.upstreams[node] = startFakeSwitch(t, node)
			}
			h.run()
			w := watchConfig(t, h, h.yaml)
			if tc.late {
				w.mustReload(t, withSwitches(t, h.yaml, all...))
			}

			source := written("FREESBC_TEST_SOURCE", "127.0.0.3")
			carrier := written("FREESBC_TEST_CARRIER", "127.0.0.3:5060")
			addSource := func(yaml string) string {
				return strings.Replace(yaml, "carrier_sources: [127.0.0.1]", "carrier_sources: [127.0.0.1, "+source+"]", 1)
			}
			addCarrier := func(yaml string) string {
				return strings.Replace(yaml, "  switch: [", "  carriers: {gw: "+carrier+"}\n  switch: [", 1)
			}
			removed := withSwitches(t, h.yaml, stays)
			withSource, withCarrier := addSource(removed), addCarrier(removed)
			if withSource == removed || withCarrier == removed {
				t.Fatal("the harness config changed shape")
			}
			failed := func(yaml string, removedNow bool, keys ...string) {
				t.Helper()
				running, pool := h.store.Current(), h.srv.switches()
				if w.reload(t, yaml) {
					t.Fatalf("a carrier at a retiring node's IP was published (%v)", keys)
				}
				st := h.store.ReloadStatus()
				if want := retiringRefusal(removedNow, keys...); st.LastError != want {
					t.Errorf("reload error = %q, want %q", st.LastError, want)
				}
				if e := fmt.Sprint(st.LastError, st.Problems); strings.Contains(e, "127.0.0.") {
					t.Errorf("the reload status shows an address: %q", e)
				}
				if h.store.Current() != running || h.srv.switches() != pool {
					t.Error("a failed reload replaced the snapshot or the pool")
				}
			}

			// In the save that removes the nodes: refused, so the nodes stay live.
			failed(withSource, true, "edge.carrier_sources[1]")
			failed(withCarrier, true, "edge.carriers.gw")
			// In a later save, while the nodes retire.
			w.mustReload(t, removed)
			failed(withSource, false, "edge.carrier_sources[1]")
			failed(withCarrier, false, "edge.carriers.gw")
			failed(addCarrier(withSource), false, "edge.carrier_sources[1]", "edge.carriers.gw")

			// Once the nodes are dropped, the same candidates pass.
			past := time.Now().Add(switchRetireGrace)
			h.srv.sweepRetiring(past)
			h.srv.sweepRetiring(past.Add(cancelLinger))
			if got := nodeNames(h.srv); !equalStrings(got, []string{stays}) {
				t.Fatalf("SwitchNodes after the sweep = %v, want [%s]", got, stays)
			}
			w.mustReload(t, withSource)
			w.mustReload(t, withCarrier)
		})
	}
}

// removeRegistrar registers a gateway at the carrier from the node the hash
// does not pick for its user, then reloads edge.switch without that node. It
// returns that node, the live one, the Contact the carrier was given and the
// switch's original one.
func removeRegistrar(t *testing.T, r *twoNodeRig) (registrar, live string, given, orig sip.Uri) {
	t.Helper()
	live = r.hashedNode("gw")
	registrar = r.otherNode(live)
	w := watchConfig(t, r.harness, r.yaml)
	given, orig = r.register(t, registrar)
	w.mustReload(t, withSwitches(t, r.yaml, live))
	if got, want := nodeNames(r.srv), []string{live, registrar + " (retiring)"}; !equalStrings(got, want) {
		t.Fatalf("SwitchNodes = %v, want %v", got, want)
	}
	return registrar, live, given, orig
}

// A carrier registration made through a node a reload removes pins nothing
// from the reload on: the carrier's next call to its Contact is hashed over
// the live nodes at once, Request-URI unchanged. Nor does it hold the node,
// which is dropped after the grace and its disuse though the binding has not
// expired.
func TestSwitchReloadCarrierRegistrationUnpinned(t *testing.T) {
	r := startTwoNodeRig(t)
	registrar, live, given, _ := removeRegistrar(t, r)
	left := time.Now()

	r.carrierCall(t, given)
	if g := r.sw[live].waitFor(sip.INVITE, 1, 3*time.Second); len(g) != 1 || g[0].Recipient.String() != given.String() {
		t.Errorf("live node INVITEs = %v, want one with the Request-URI unchanged", g)
	}
	if n := len(r.sw[registrar].received(sip.INVITE)); n != 0 {
		t.Errorf("the removed node saw %d INVITEs, want 0", n)
	}
	waitForRelease(t, r.harness)

	at := left.Add(switchRetireGrace)
	r.srv.sweepRetiring(at)
	r.srv.sweepRetiring(at.Add(cancelLinger))
	if got := nodeNames(r.srv); !equalStrings(got, []string{live}) {
		t.Errorf("SwitchNodes after the grace and the disuse = %v, want the removed node dropped", got)
	}
	if regs := r.srv.CarrierRegistrations(); len(regs) != 1 || regs[0].Node != registrar {
		t.Errorf("CarrierRegistrations = %+v, want the removed node's binding still there", regs)
	}
}

// A node a reload removed refreshes no carrier registration: its REGISTER is
// answered 503 and the binding keeps its expiry. Its un-REGISTER passes, so
// the carrier stops sending to its Contact: relayed with the binding's own
// Contact, answered 2xx, and the binding is gone, though the carrier's 2xx
// still lists the Contact with a nonzero expiry.
func TestSwitchReloadRetiringCarrierRegister(t *testing.T) {
	r := startTwoNodeRig(t)
	registrar, _, given, orig := removeRegistrar(t, r)
	tok, _ := tokenOf(given)
	before, _ := r.srv.carrierRegs.lookup(tok)
	sw := r.sw[registrar]
	ruri := sip.Uri{Host: "127.0.0.1", Port: portOf(r.carrier.local)}
	drain(r.carrier.inbound)

	if res := sendFromSwitch(t, sw, carrierRegister(sw, r.privateSIP, ruri, orig, 600, "reg-"+registrar, 2, "")); res.StatusCode != 503 {
		t.Errorf("refresh from the removed node: got %d, want 503", res.StatusCode)
	}
	if b, found := r.srv.carrierRegs.lookup(tok); !found || !b.expires.Equal(before.expires) {
		t.Errorf("binding after the refresh = %+v, %v; want it unchanged, expiring %v", b, found, before.expires)
	}

	if res := sendFromSwitch(t, sw, carrierRegister(sw, r.privateSIP, ruri, orig, 0, "reg-"+registrar, 3, "")); res.StatusCode != 200 {
		t.Fatalf("un-REGISTER from the removed node: got %d, want 200", res.StatusCode)
	}
	select {
	case req := <-r.carrier.inbound:
		c, _ := fsip.ContactURI(req)
		if v, _ := req.Contact().Params.Get("expires"); c.String() != given.String() || v != "0" {
			t.Errorf("the carrier saw Contact %s expires=%s, want the binding's %s expires=0", c.String(), v, given.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the carrier never saw the un-REGISTER")
	}
	if regs := r.srv.CarrierRegistrations(); len(regs) != 0 {
		t.Errorf("CarrierRegistrations = %+v after the un-REGISTER, want none", regs)
	}
}

// withDrain is yaml with edge.switch_drain set to nodes.
func withDrain(yaml string, nodes ...string) string {
	return strings.Replace(yaml, "edge:\n", "edge:\n  switch_drain: ["+strings.Join(nodes, ", ")+"]\n", 1)
}

// drainingNames is the address of every node SwitchNodes marks as draining.
func drainingNames(s *Server) []string {
	var out []string
	for _, n := range s.SwitchNodes() {
		if n.Draining {
			out = append(out, n.Address)
		}
	}
	return out
}

// A drained node comes after every undrained one, cooling or not, and is a
// live node in every other respect. Within the undrained and the drained
// nodes the order is the one without a drain: available nodes before cooling
// ones, each in hash order. Each node has an IP of its own, so nothing passes
// because a neighbour has the same one.
func TestSwitchPoolDrain(t *testing.T) {
	a, b, c := "10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.3:5060"
	pool := func(nodes []string, drain ...string) *switchPool {
		return newSwitchPool(switchEndpoints(clampConfig(t, "{ip: 203.0.113.7}", "10.77.0.2",
			strings.Join(nodes, ", ")+"]\n  switch_drain: ["+strings.Join(drain, ", "))), nil)
	}
	without := func(names ...string) func(string) bool {
		return func(name string) bool { return !slices.Contains(names, name) }
	}
	all := []string{a, b, c}
	var subsets [][]string
	for mask := range 1 << len(all) {
		var s []string
		for i, name := range all {
			if mask&(1<<i) != 0 {
				s = append(s, name)
			}
		}
		subsets = append(subsets, s)
	}
	// want is the order the rule gives: hash is the user's order with every
	// node available, split into the undrained and the drained nodes, and
	// each part ordered by orderByAvailability as a pool without a drain is.
	want := func(hash, drain []string, available func(string) bool) []string {
		var order []string
		for _, drained := range []bool{false, true} {
			var group []string
			for _, name := range hash {
				if slices.Contains(drain, name) == drained {
					group = append(group, name)
				}
			}
			avail, cooled := orderByAvailability(group, available)
			order = append(append(order, avail...), cooled...)
		}
		return order
	}
	full := pool(all)
	for i := range 200 {
		user := fmt.Sprintf("user%d", i)
		hash := full.upstreamDialOrder(user, without())
		for _, drain := range [][]string{nil, {b}, {b, c}} {
			p := pool(all, drain...)
			for _, cooling := range subsets {
				got := p.upstreamDialOrder(user, without(cooling...))
				if w := want(hash, drain, without(cooling...)); !equalStrings(got, w) {
					t.Fatalf("%s, %v drained, %v cooling: order %v, want %v", user, drain, cooling, got, w)
				}
				if len(drain) == 0 {
					avail, cooled := orderByAvailability(hash, without(cooling...))
					if w := append(slices.Clone(avail), cooled...); !equalStrings(got, w) {
						t.Fatalf("%s with %v cooling and no drain: order %v, want %v", user, cooling, got, w)
					}
				}
				if len(drain) == 1 && got[2] != b {
					t.Fatalf("%s with %v cooling: order %v, want the drained node last", user, cooling, got)
				}
				if len(drain) == 2 && slices.Contains(cooling, b) != slices.Contains(cooling, c) {
					if first := got[1]; slices.Contains(cooling, first) {
						t.Fatalf("%s with %v cooling: order %v, want the drained node that is not cooling first of the two", user, cooling, got)
					}
				}
			}
		}
		if got := pool([]string{a, b}, b).upstreamDialOrder(user, without(a)); !equalStrings(got, []string{a, b}) {
			t.Fatalf("%s with a cooling and b drained: order %v, want [a b]", user, got)
		}
	}
	p := pool(all, b)
	ip := netip.MustParseAddr("10.0.0.2")
	if !p.liveIP(ip) || !p.fromUpstream(ip) || len(p.retiring) != 0 {
		t.Error("the drained node is not a live, trusted node")
	}
	if name, ok := p.switchNodeFor(netip.MustParseAddrPort(b), false); !ok || name != b {
		t.Errorf("switchNodeFor(b) = %q, %v; want its carrier REGISTER accepted", name, ok)
	}
	if got := sweepServer(p).SwitchNodes(); len(got) != 3 || got[0].Draining || !got[1].Draining || got[2].Draining {
		t.Errorf("SwitchNodes = %+v, want b alone draining", got)
	}
}

// PrepareReload takes a change of the drain list alone, also while a move of
// the private socket waits for a restart, and a process that started with a
// drained node takes the reload that removes it from both lists.
func TestSwitchDrainPrepareReload(t *testing.T) {
	const a, b, c = "10.77.0.10:5060", "10.77.0.11:5060", "10.77.0.12:5060"
	parse := func(private, switches, drain string) *config.Config {
		cfg, err := config.Parse(fmt.Appendf(nil, `
public: {ip: 203.0.113.7}
private: {ip: %s}
edge:
  switch: [%s]
  switch_drain: [%s]
  listen: {udp: 5060}
`, private, switches, drain))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	srv, err := New(config.NewStore(parse("10.77.0.2", a+", "+b, b)), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	reload := func(next *config.Config) {
		t.Helper()
		apply, err := srv.PrepareReload(next, false)
		if err != nil || apply == nil {
			t.Fatalf("PrepareReload = %v, %v; want a change to apply", apply != nil, err)
		}
		apply()
	}
	if got := drainingNames(srv); !equalStrings(got, []string{b}) {
		t.Fatalf("draining at startup = %v", got)
	}
	if apply, err := srv.PrepareReload(parse("10.77.0.2", b+", "+a, b), false); apply != nil || err != nil {
		t.Errorf("the same nodes and drain: %v, %v; want nothing to apply", apply != nil, err)
	}
	reload(parse("10.77.0.9", a+", "+b, a)) // private.ip moves too
	if got := drainingNames(srv); !equalStrings(got, []string{a}) {
		t.Errorf("draining after the move = %v, want a", got)
	}
	if _, err := srv.PrepareReload(parse("10.77.0.9", a+", "+c, a), false); err == nil || !strings.Contains(err.Error(), "cannot change while private differs") {
		t.Errorf("new nodes with a moved private.ip: %v", err)
	}
	reload(parse("10.77.0.2", a+", "+b, b))
	reload(parse("10.77.0.2", a, ""))
	if got := nodeNames(srv); !equalStrings(got, []string{a, b + " (retiring)"}) || len(drainingNames(srv)) != 0 {
		t.Errorf("after removing the drained node: %v, draining %v", got, drainingNames(srv))
	}
}

// One of three nodes is drained by saving the file, under a call, a client's
// registration and a carrier registration it holds. Nothing new from a public
// party goes to it; everything it starts or already has goes on; and the next
// request follows the save that undrains it. In the first case the nodes share
// an IP. In the second each has its own, which shows that the drained one is
// itself trusted and masked.
func TestSwitchDrainedNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  [3]string
	}{
		{"shared IP", [3]string{"127.0.0.1", "127.0.0.1", "127.0.0.1"}},
		{"own IP", [3]string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var nodes []string
			for _, ip := range tc.ips {
				requireLoopbackAlias(t, ip)
				nodes = append(nodes, fmt.Sprintf("%s:%d", ip, freePort(t)))
			}
			drainNodeInUse(t, startNodeRig(t, nodes...), nodes[2])
		})
	}
}

func drainNodeInUse(t *testing.T, r *twoNodeRig, node string) {
	h, fs := r.harness, r.sw[node]
	for _, sw := range r.sw {
		sw.setNoRouteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
			res := subscribeResponse(sw, req, "notifier-tag")
			if req.Method == sip.REFER {
				res.StatusCode, res.Reason = 202, "Accepted"
			}
			_ = tx.Respond(res)
			return true
		})
	}
	r.carrier.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, 200, "OK", nil)
		switch req.Method {
		case sip.REGISTER:
			if c, ok := fsip.ContactURI(req); ok {
				echo := &sip.ContactHeader{Address: c, Params: sip.NewParams()}
				echo.Params.Add("expires", "120")
				res.AppendHeader(echo)
			}
		case sip.INVITE:
			res = sip.NewResponseFromRequest(req, 200, "OK", []byte(phoneOfferSDP(4000)))
			res.To().Params.Add("tag", "carrier-tag")
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.AppendHeader(&sip.ContactHeader{Address: r.carrier.contactURI("gw")})
		}
		_ = tx.Respond(res)
	})

	pool := h.srv.switches()
	user := userForNode(t, pool, nodeIndex(t, pool, node))
	target := userForNode(t, pool, nodeIndex(t, pool, node), user)
	phone, callee := newUDPClient(t), newUDPClient(t)
	registerUser(t, phone, user, h.publicUDP)
	registerUser(t, callee, target, h.publicUDP)
	contacts := fs.contacts()
	var calleeURI sip.Uri
	if err := sip.ParseUri(contacts[len(contacts)-1], &calleeURI); err != nil {
		t.Fatal(err)
	}
	callee.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		body := ""
		if req.Method == sip.INVITE {
			body = phoneOfferSDP(4000)
		}
		res := sip.NewResponseFromRequest(req, 200, "OK", []byte(body))
		if fsip.ToTag(req) == "" {
			res.To().Params.Remove("tag")
			res.To().Params.Add("tag", "callee-tag")
		}
		if body != "" {
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		}
		res.AppendHeader(&sip.ContactHeader{Address: callee.contactURI(target)})
		_ = tx.Respond(res)
	})
	tags := make(chan string, 1)
	fs.setInviteHook(auditTaggedAnswerHook(fs, tags, nil))
	inv, res, seen, tag := placeCall(t, h, phone, fs, tags, user)
	given, orig := r.register(t, node)

	w := watchConfig(t, h, h.yaml)
	w.mustReload(t, withDrain(h.yaml, node))
	if got := drainingNames(h.srv); !equalStrings(got, []string{node}) {
		t.Fatalf("draining = %v, want %s", got, node)
	}

	// Nothing new from a public party reaches the drained node.
	methods := []sip.RequestMethod{sip.REGISTER, sip.INVITE, sip.SUBSCRIBE, sip.MESSAGE}
	before := map[sip.RequestMethod]int{}
	for _, m := range methods {
		before[m] = len(fs.received(m))
	}
	registerUser(t, phone, user, h.publicUDP)
	next := phone.buildInvite(user, user, "example.com", phoneOfferSDP(4000))
	nres := phone.do(t, next, h.publicUDP)
	if nres.StatusCode != 200 {
		t.Fatalf("a new call: got %d, want 200 from another node", nres.StatusCode)
	}
	sendAck(t, phone, next, nres, h.publicUDP)
	if bye := phone.do(t, buildBye(phone, next, nres), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}
	if s := phone.do(t, phone.buildSubscribe(user, "dialog", 600), h.publicUDP); s.StatusCode != 200 {
		t.Fatalf("a new SUBSCRIBE: got %d, want 200", s.StatusCode)
	}
	if m := phone.do(t, phone.buildMessage(user, user, "hi"), h.publicUDP); m.StatusCode != 200 {
		t.Fatalf("a new MESSAGE: got %d, want 200", m.StatusCode)
	}
	// A carrier's call to a DID that hashed to it.
	r.carrierCall(t, sip.Uri{User: user, Host: "127.0.0.1", Port: portOf(h.publicUDP)})
	for _, m := range methods {
		if got := len(fs.received(m)); got != before[m] {
			t.Errorf("the drained node got %d new %s", got-before[m], m)
		}
	}

	// A public party sees no address of the drained node, which names itself
	// in From.
	hidden := func(what string, req *sip.Request) {
		t.Helper()
		if req == nil {
			t.Fatalf("%s never arrived", what)
		}
		if a := portLeak(req.String(), h.privateSIP, node); a != "" {
			t.Errorf("%s shows %s:\n%s", what, a, req)
		}
		if ip := hostOf(node); ip != "127.0.0.1" && strings.Contains(req.String(), ip) {
			t.Errorf("%s shows the node's IP:\n%s", what, req)
		}
	}
	start := func(method sip.RequestMethod, ruri sip.Uri, body string) *sip.Response {
		t.Helper()
		req := fs.callRequest(ruri, h.privateSIP, body)
		req.Method, req.CSeq().MethodName = method, method
		req.From().Address.Host, req.From().Address.Port = hostOf(node), portOf(node)
		switch method {
		case sip.SUBSCRIBE:
			req.RemoveHeader("Content-Type")
			req.AppendHeader(sip.NewHeader("Event", "presence"))
			req.AppendHeader(sip.NewHeader("Expires", "600"))
		case sip.MESSAGE:
			req.ReplaceHeader(sip.NewHeader("Content-Type", "text/plain"))
		}
		res := sendFS(t, fs, req)
		if res.StatusCode != 200 {
			t.Fatalf("a new %s from the drained node: got %d, want 200", method, res.StatusCode)
		}
		return res
	}
	hangUp := func(res *sip.Response) {
		t.Helper()
		fs.sendAckTo2xx(t, res)
		if bye := fs.uacBye(t, res); bye.StatusCode != 200 {
			t.Fatalf("the drained node's BYE: got %d, want 200", bye.StatusCode)
		}
	}

	// A blind transfer of the call it had: the phone's REFER, the node's new
	// call to the target, its report to the phone and its BYE.
	refer := inDialogRequest(phone, sip.REFER, 2, inv, res)
	refer.AppendHeader(sip.NewHeader("Refer-To", "<sip:"+target+"@example.com>"))
	if got := phone.do(t, refer, h.publicUDP); got.StatusCode != 202 || len(fs.received(sip.REFER)) != 1 {
		t.Fatalf("REFER on the drained node's call: got %d, want its 202", got.StatusCode)
	}
	drain(callee.inbound)
	transfer := start(sip.INVITE, calleeURI, phoneOfferSDP(fs.rtpPort))
	hidden("the INVITE at the transfer target", waitInbound(callee, sip.INVITE, 3*time.Second))
	drain(phone.inbound)
	if got := sendFS(t, fs, fsReferNotify(t, fs, seen, tag, "SIP/2.0 200 OK\r\n")); got.StatusCode != 200 {
		t.Fatalf("the refer NOTIFY: got %d, want the phone's 200", got.StatusCode)
	}
	hidden("the refer NOTIFY", waitInbound(phone, sip.NOTIFY, 3*time.Second))
	if bye := fs.inDialog(t, sip.BYE, seen, tag); bye.StatusCode != 200 {
		t.Fatalf("BYE from the drained node: got %d, want 200", bye.StatusCode)
	}
	hidden("the BYE", waitInbound(phone, sip.BYE, 3*time.Second))
	hangUp(transfer)

	start(sip.SUBSCRIBE, calleeURI, "")
	hidden("the SUBSCRIBE", waitInbound(callee, sip.SUBSCRIBE, 3*time.Second))
	start(sip.MESSAGE, calleeURI, "hi")
	hidden("the MESSAGE", waitInbound(callee, sip.MESSAGE, 3*time.Second))

	// A call to a carrier, the refresh of the registration there, and a
	// carrier's call to that registration.
	drain(r.carrier.inbound)
	out := start(sip.INVITE, sip.Uri{User: "+15551230000", Host: "127.0.0.1", Port: portOf(r.carrier.local)}, phoneOfferSDP(fs.rtpPort))
	hidden("the INVITE at the carrier", waitInbound(r.carrier, sip.INVITE, 3*time.Second))
	hangUp(out)
	if again, _ := r.register(t, node); again.String() != given.String() {
		t.Errorf("the refresh gave the carrier %s, want %s", again.String(), given.String())
	}
	n := len(fs.received(sip.INVITE))
	r.carrierCall(t, given)
	if got := fs.waitFor(sip.INVITE, n+1, 3*time.Second); len(got) != n+1 || got[n].Recipient.String() != orig.String() {
		t.Errorf("the carrier's call to the registration did not reach the drained node")
	}
	waitForRelease(t, h)

	// Undrained: the next request is hashed to it again.
	n = len(fs.received(sip.REGISTER))
	w.mustReload(t, h.yaml)
	registerUser(t, phone, user, h.publicUDP)
	if got := len(fs.received(sip.REGISTER)); got != n+2 {
		t.Errorf("the undrained node got %d REGISTERs, want 2", got-n)
	}
}

// With no other node answering, a request is tried on the drained node, and
// its final response does not undrain it. A reload that drains every node, or
// a node that is not in the pool, changes nothing. The other nodes are
// unreachable (startHarnessSwitches), so the drained one has an IP of its own.
func TestSwitchDrainedNodeIsLastResort(t *testing.T) {
	const deadA, deadB = "10.255.255.1:5060", "10.255.255.2:5060"
	node := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	h, switches := startHarnessSwitches(t, []string{deadA, deadB, node})
	fs := switches[node]
	w := watchConfig(t, h, h.yaml)
	w.mustReload(t, withDrain(h.yaml, node))
	pool := h.srv.switches()

	phone := newUDPClient(t)
	call := func(user string) {
		t.Helper()
		invite := phone.buildInvite(user, user, "example.com", phoneOfferSDP(4000))
		res := phone.do(t, invite, h.publicUDP)
		if res.StatusCode != 200 || requestByCallID(fs.waitFor(sip.INVITE, 1, 3*time.Second), invite.CallID().Value()) == nil {
			t.Fatalf("INVITE: got %d, want 200 from the drained node", res.StatusCode)
		}
		sendAck(t, phone, invite, res, h.publicUDP)
		if bye := phone.do(t, buildBye(phone, invite, res), h.publicUDP); bye.StatusCode != 200 {
			t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
		}
	}
	call("user1") // the others fail over to it
	if h.srv.upstreamCooldown.Available(deadA) || h.srv.upstreamCooldown.Available(deadB) {
		t.Fatal("an unreachable node was not tried first")
	}
	call("user2") // the others are cooling
	registerUser(t, phone, "user3", h.publicUDP)

	for _, name := range pool.names {
		h.srv.upstreamCooldown.Recover(name)
	}
	if got := drainingNames(h.srv); !equalStrings(got, []string{node}) {
		t.Errorf("draining after its final responses = %v, want %s", got, node)
	}
	for i := range 50 {
		if order := h.srv.upstreamOrder(h.srv.switches(), fmt.Sprintf("user%d", i)); order[2] != node {
			t.Fatalf("dial order %v, want the drained node last", order)
		}
	}
	if h.srv.fromRetiringNode(netip.MustParseAddrPort(node)) || !h.srv.isSwitchIP(netip.MustParseAddr("127.0.0.1")) {
		t.Error("the drained node is not trusted as a live one")
	}

	for _, bad := range []string{withDrain(h.yaml, deadA, deadB, node), withDrain(h.yaml, "10.255.255.3:5060")} {
		before := h.store.ReloadStatus().LastErrorAt
		if err := os.WriteFile(w.path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, "the reload to fail", func() bool { return h.store.ReloadStatus().LastErrorAt.After(before) })
		if e := h.store.ReloadStatus().LastError; !strings.Contains(e, "edge.switch_drain") {
			t.Errorf("reload error = %q", e)
		}
		if h.srv.switches() != pool {
			t.Error("a failed reload swapped the pool")
		}
	}
}

// With the only undrained node cooling but answering and the drained node
// silent, a user that hashes to the drained node is answered by the undrained
// one. Tried first, the silent node would hold an INVITE until Timer B, take
// the only try of a SUBSCRIBE or MESSAGE, and spend a REGISTER's whole budget.
// The drained node is a bare socket that reads and never answers.
func TestSwitchCoolingNodeBeforeDrainedOne(t *testing.T) {
	a, b := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	silent, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(b)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	var datagrams atomic.Int64
	go func() {
		buf := make([]byte, 65535)
		for {
			if _, _, err := silent.ReadFromUDP(buf); err != nil {
				return
			}
			datagrams.Add(1)
		}
	}()
	h := newHarness(t, harnessYAML(t, []string{a, b}, freePort(t), freeTCPPort(t), 0, nextMediaBase(t), harnessCarrierSources), freePort(t))
	fs := startFakeSwitch(t, a)
	h.upstreams[a] = fs
	subscribeAccepted(fs, "notifier-tag")
	h.run()

	pool := h.srv.switches()
	user := userForNode(t, pool, nodeIndex(t, pool, b))
	watchConfig(t, h, h.yaml).mustReload(t, withDrain(h.yaml, b))
	if got := drainingNames(h.srv); !equalStrings(got, []string{b}) {
		t.Fatalf("draining = %v, want %s", got, b)
	}
	phone := newUDPClient(t)
	registerUser(t, phone, user, h.publicUDP) // a is available, so it comes first in any order
	cool := func() {
		t.Helper()
		h.srv.upstreamCooldown.Penalize(a, switchCooldown)
		if h.srv.upstreamCooldown.Available(a) {
			t.Fatal("the undrained node is not cooling")
		}
	}

	cool()
	invite := phone.buildInvite(user, user, "example.com", phoneOfferSDP(4000))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 || requestByCallID(fs.received(sip.INVITE), invite.CallID().Value()) == nil {
		t.Fatalf("INVITE: got %d, want 200 from the cooling node", res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	if bye := phone.do(t, buildBye(phone, invite, res), h.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}

	cool()
	if res := phone.do(t, phone.buildSubscribe(user, "dialog", 600), h.publicUDP); res.StatusCode != 200 || len(fs.received(sip.SUBSCRIBE)) != 1 {
		t.Fatalf("SUBSCRIBE: got %d, want 200 from the cooling node", res.StatusCode)
	}

	cool()
	if res := phone.do(t, phone.buildMessage(user, user, "hi"), h.publicUDP); res.StatusCode != 200 || len(fs.received(sip.MESSAGE)) != 1 {
		t.Fatalf("MESSAGE: got %d, want 200 from the cooling node", res.StatusCode)
	}

	cool()
	n := len(fs.received(sip.REGISTER))
	if res := phone.do(t, phone.buildRegister(user, "example.com", 600, authHeader(user)), h.publicUDP); res.StatusCode != 200 || len(fs.received(sip.REGISTER)) != n+1 {
		t.Fatalf("REGISTER: got %d, want 200 from the cooling node", res.StatusCode)
	}

	waitForRelease(t, h)
	if got := datagrams.Load(); got != 0 {
		t.Errorf("the drained node got %d datagrams, want none", got)
	}
}
