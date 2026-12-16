package edge

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// waitWebRTCEstablished waits for the browser leg to finish ICE/DTLS on
// FreeSBC's side. placeBrowserCall's waitReady only proves the browser's
// half completed; a test that makes the browser disappear must wait until
// FreeSBC's leg is established, or the failure would be classified as an
// establishment failure instead of an established-pair ICE failure.
func waitWebRTCEstablished(t *testing.T, h *harness, callID string) {
	t.Helper()
	d := waitForDialog(t, h, callID)
	if d.session().webrtc == nil {
		t.Fatal("browser call has no WebRTC session")
	}
	if err := d.session().webrtc.Leg().Err(); err != nil {
		t.Fatalf("webrtc leg did not establish: %v", err)
	}
}

// disappearBrowserICE closes only the browser's ICE agent: no SIP BYE and no
// DTLS close_notify. fakeBrowser.close cannot be used because it closes the
// DTLS connection first, which sends close_notify.
func disappearBrowserICE(b *fakeBrowser) {
	_ = b.agent.Close()
}

// streamSwitchRTP sends plain RTP from FreeSWITCH to FreeSBC continuously
// until the returned stop function is called, keeping the private-side
// silence watchdog fed for the whole test.
func streamSwitchRTP(t *testing.T, fsRTP *net.UDPConn, sbc *net.UDPAddr) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		seq := uint16(1)
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				_, _ = fsRTP.WriteToUDP(rtpPacket(0, seq, 160), sbc)
				seq++
			}
		}
	}()
	return func() { close(done) }
}

// waitBrowserByes waits up to d for the browser's signalling side to see
// its first BYE, then gives any duplicate a short window to arrive and
// returns the count.
func waitBrowserByes(t *testing.T, c *client, d time.Duration) int {
	t.Helper()
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	count := 0
	var settle *time.Timer
	var settleC <-chan time.Time
	for {
		select {
		case r := <-c.inbound:
			if r.Method != sip.BYE {
				continue
			}
			count++
			if count == 1 {
				settle = time.NewTimer(300 * time.Millisecond)
				settleC = settle.C
			}
		case <-settleC:
			return count
		case <-deadline.C:
			return count
		}
	}
}

// waitCallEndedFor waits for the confirmed call to disappear from the
// dialog table.
func waitCallEndedFor(t *testing.T, h *harness, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if h.srv.ActiveCalls() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("call did not end within %v after the browser stopped answering ICE checks (active calls=%d)", limit, h.srv.ActiveCalls())
}

// assertICEFailedCallEnded checks the observable outcome of an established
// browser call whose ICE agent failed: one BYE on each side, the
// ice_failed/proxy end reason and counter, and every port and session
// released.
func assertICEFailedCallEnded(t *testing.T, h *harness, rec *logRecorder, c *client, callID string) {
	t.Helper()
	if got := h.fs.waitFor(sip.BYE, 1, 3*time.Second); len(got) != 1 {
		t.Errorf("FreeSWITCH saw %d BYEs, want 1", len(got))
	}
	if got := waitBrowserByes(t, c, 3*time.Second); got != 1 {
		t.Errorf("browser saw %d BYEs, want 1", got)
	}
	line := callEndedLine(t, rec, callID)
	if got := line.attrs["reason"]; got != "ice_failed" {
		t.Errorf("call ended reason = %q, want ice_failed", got)
	}
	if got := line.attrs["terminated_by"]; got != "proxy" {
		t.Errorf("call ended terminated_by = %q, want proxy", got)
	}
	snap := h.srv.metrics.Snapshot()
	if snap.WebRTCICEFailures != 0 || snap.WebRTCDTLSFailures != 0 {
		t.Errorf("establishment failure counters moved for an established leg: ice=%d dtls=%d",
			snap.WebRTCICEFailures, snap.WebRTCDTLSFailures)
	}
	if got := snap.CallsEnded["ice_failed"]; got != 1 {
		t.Errorf("calls_ended{reason=\"ice_failed\"} = %d, want 1", got)
	}
	total := uint64(0)
	for _, n := range snap.CallsEnded {
		total += n
	}
	if total != 1 {
		t.Errorf("calls_ended total = %d, want 1", total)
	}
	lines := 0
	for _, r := range rec.snapshot() {
		if r.msg == "call ended" && r.attrs["sip_call_id"] == callID {
			lines++
		}
	}
	if lines != 1 {
		t.Errorf("call ended logged %d times, want 1", lines)
	}
	waitForRelease(t, h)
	waitWebRTCSessions(t, h, 0)
}

// Test A: a browser disappears mid-call; FreeSBC must end the call through
// ICE Failed well before the 5-minute silence watchdog, tell both ends,
// record ice_failed by the proxy, and release everything.
func TestICEFailedEndsInboundBrowserCall(t *testing.T) {
	const disconnected = 2500 * time.Millisecond
	const failed = 1000 * time.Millisecond
	const total = disconnected + failed

	h, rec := startHarnessRecorded(t, true)
	h.srv.setICETimeout(disconnected, failed)
	c, b, call, fsRTP := placeBrowserCall(t, h, "ws", "active", "127.0.0.1")
	waitWebRTCEstablished(t, h, fsip.CallID(call.res))
	waitWebRTCSessions(t, h, 1)

	ans := assertUpstreamPlain(t, h, call.res.Body(), b)
	sbcPriv := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ans.Audio.Port}
	stopRTP := streamSwitchRTP(t, fsRTP, sbcPriv)
	defer stopRTP()

	disappearBrowserICE(b)
	waitCallEndedFor(t, h, total+3*time.Second)
	assertICEFailedCallEnded(t, h, rec, c, fsip.CallID(call.res))
}

// browserOfferForTest builds the SDP offer of a fakeBrowser calling out
// through FreeSBC: DTLS-SRTP, ICE with the browser's real credentials, its
// certificate fingerprint, a=rtcp-mux and Opus/PCMU/PCMA/telephone-event.
func browserOfferForTest(b *fakeBrowser) string {
	return fmt.Sprintf("v=0\r\no=- 7000 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"+
		"m=audio 9 UDP/TLS/RTP/SAVPF 111 0 8 110\r\nc=IN IP4 127.0.0.1\r\n"+
		"a=ice-ufrag:%s\r\na=ice-pwd:%s\r\n"+
		"a=fingerprint:sha-256 %s\r\na=setup:%s\r\na=mid:0\r\na=rtcp-mux\r\n"+
		"a=candidate:1 1 UDP 2130706431 127.0.0.1 9 typ host\r\n"+
		"a=rtpmap:111 opus/48000/2\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"+
		"a=rtpmap:110 telephone-event/48000\r\na=fmtp:110 0-15\r\na=sendrecv\r\n",
		b.ufrag, b.pwd, b.fingerprint(), b.setup)
}

type outboundBrowserCall struct {
	client  *client
	browser *fakeBrowser
	invite  *sip.Request
	res     *sip.Response
	fsRTP   *net.UDPConn
	sbcPriv *net.UDPAddr
}

// placeOutboundBrowserCall places a real ICE/DTLS call FROM a browser to the
// fake switch. rewriteAnswer, when set, may transform FreeSBC's SDP answer
// before the browser starts ICE (the Disconnected test uses it to point the
// browser at a controllable UDP relay).
func placeOutboundBrowserCall(t *testing.T, h *harness, setup string, rewriteAnswer func([]byte) []byte) *outboundBrowserCall {
	t.Helper()
	c := newWSClient(t)
	registerOver(t, h, c, h.publicWS, "1001")
	b := newFakeBrowser(t, setup)
	fsRTP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: h.fs.rtpPort})
	if err != nil {
		t.Fatalf("bind FreeSWITCH's RTP port: %v", err)
	}
	t.Cleanup(func() { _ = fsRTP.Close() })

	invite := c.buildInvite("1001", "2002", "example.com", browserOfferForTest(b))
	res := c.do(t, invite, h.publicWS)
	if res.StatusCode != 200 {
		t.Fatalf("browser -> switch INVITE: got %d, want 200\n%s", res.StatusCode, res.String())
	}
	sendAck(t, c, invite, res, h.publicWS)
	invs := h.fs.waitFor(sip.INVITE, 1, 3*time.Second)
	if len(invs) != 1 {
		t.Fatalf("FreeSWITCH saw %d INVITEs, want 1", len(invs))
	}
	upstream, err := parseLabSDP(invs[0].Body())
	if err != nil {
		t.Fatalf("upstream offer unparseable: %v", err)
	}
	answer := res.Body()
	if rewriteAnswer != nil {
		answer = rewriteAnswer(append([]byte(nil), answer...))
	}
	go b.connect(answer)
	b.waitReady(t)
	return &outboundBrowserCall{
		client:  c,
		browser: b,
		invite:  invite,
		res:     res,
		fsRTP:   fsRTP,
		sbcPriv: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: upstream.Audio.Port},
	}
}

// Test B (browser-originated direction): same as test A, with the browser as
// the caller and FreeSWITCH as the callee.
func TestICEFailedEndsOutboundBrowserCall(t *testing.T) {
	const disconnected = 2500 * time.Millisecond
	const failed = 1000 * time.Millisecond
	const total = disconnected + failed

	h, rec := startHarnessRecorded(t, true)
	h.srv.setICETimeout(disconnected, failed)
	call := placeOutboundBrowserCall(t, h, "active", nil)
	callID := fsip.CallID(call.invite)
	waitWebRTCEstablished(t, h, callID)
	waitWebRTCSessions(t, h, 1)
	stopRTP := streamSwitchRTP(t, call.fsRTP, call.sbcPriv)
	defer stopRTP()

	disappearBrowserICE(call.browser)
	waitCallEndedFor(t, h, total+3*time.Second)
	assertICEFailedCallEnded(t, h, rec, call.client, callID)
}

// Test C: a held call whose browser sends no RTP/RTCP but keeps answering
// ICE checks must stay up for at least three times the total ICE timeout.
// The timeouts stay above pion's 2 s keepalive interval, or a healthy call
// would time out between consecutive checks.
func TestICEFailedHeldCallStaysUp(t *testing.T) {
	const disconnected = 2500 * time.Millisecond
	const failed = 2500 * time.Millisecond
	const total = disconnected + failed

	h, rec := startHarnessRecorded(t, true)
	h.srv.setICETimeout(disconnected, failed)
	call := placeOutboundBrowserCall(t, h, "active", nil)
	callID := fsip.CallID(call.invite)
	waitWebRTCEstablished(t, h, callID)
	waitWebRTCSessions(t, h, 1)

	time.Sleep(3 * total)
	if h.srv.ActiveCalls() != 1 {
		t.Fatalf("held call ended after %v without any media (active calls=%d)", 3*total, h.srv.ActiveCalls())
	}
	waitWebRTCSessions(t, h, 1)
	for reason, n := range h.srv.metrics.Snapshot().CallsEnded {
		if n != 0 {
			t.Errorf("calls_ended{reason=%q} = %d, want 0 for a held call", reason, n)
		}
	}
	if byes := h.fs.received(sip.BYE); len(byes) != 0 {
		t.Errorf("FreeSWITCH saw %d BYEs on a held call", len(byes))
	}
	for _, r := range rec.snapshot() {
		if r.msg == "call ended" && r.attrs["sip_call_id"] == callID {
			t.Errorf("held call logged call ended: %v", r.attrs)
		}
	}
}

// candidateAddrFromSDP returns the address:port of FreeSBC's single host
// candidate in an SDP body.
func candidateAddrFromSDP(t *testing.T, body []byte) *net.UDPAddr {
	t.Helper()
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		idx := strings.Index(line, "a=candidate:")
		if idx < 0 {
			continue
		}
		fields := strings.Fields(line[idx+len("a=candidate:"):])
		if len(fields) < 6 {
			t.Fatalf("malformed candidate line %q", line)
		}
		ip := net.ParseIP(fields[4])
		port, err := strconv.Atoi(fields[5])
		if ip == nil || err != nil {
			t.Fatalf("malformed candidate line %q", line)
		}
		return &net.UDPAddr{IP: ip, Port: port}
	}
	t.Fatal("SDP has no candidate line")
	return nil
}

// rewriteCandidateAddr replaces the candidate address and port in an SDP
// body, preserving everything else.
func rewriteCandidateAddr(t *testing.T, body []byte, addr *net.UDPAddr) []byte {
	t.Helper()
	lines := strings.Split(string(body), "\n")
	replaced := 0
	for i, raw := range lines {
		cr := ""
		line := raw
		if strings.HasSuffix(line, "\r") {
			cr = "\r"
			line = strings.TrimSuffix(line, "\r")
		}
		idx := strings.Index(line, "a=candidate:")
		if idx < 0 {
			continue
		}
		fields := strings.Fields(line[idx+len("a=candidate:"):])
		if len(fields) < 6 {
			t.Fatalf("malformed candidate line %q", raw)
		}
		fields[4] = addr.IP.String()
		fields[5] = strconv.Itoa(addr.Port)
		lines[i] = line[:idx] + "a=candidate:" + strings.Join(fields, " ") + cr
		replaced++
	}
	if replaced != 1 {
		t.Fatalf("rewrote %d candidate lines, want 1", replaced)
	}
	return []byte(strings.Join(lines, "\n"))
}

// udpRelay forwards one browser's loopback UDP traffic to FreeSBC and back,
// with a switch that drops both directions to simulate a network blackout.
type udpRelay struct {
	conn      *net.UDPConn
	drop      atomic.Bool
	mu        sync.Mutex
	target    *net.UDPAddr
	browser   *net.UDPAddr
	closeOnce sync.Once
}

func newUDPRelay(t *testing.T) *udpRelay {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &udpRelay{conn: conn}
	go r.loop()
	t.Cleanup(r.close)
	return r
}

func (r *udpRelay) close() {
	r.closeOnce.Do(func() { _ = r.conn.Close() })
}

func (r *udpRelay) localAddr() *net.UDPAddr {
	return r.conn.LocalAddr().(*net.UDPAddr)
}

func (r *udpRelay) setTarget(addr *net.UDPAddr) {
	cp := *addr
	r.mu.Lock()
	r.target = &cp
	r.mu.Unlock()
}

func (r *udpRelay) setDrop(drop bool) { r.drop.Store(drop) }

func (r *udpRelay) loop() {
	buf := make([]byte, 2048)
	for {
		n, from, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.drop.Load() {
			continue
		}
		r.mu.Lock()
		target, browser := r.target, r.browser
		if target != nil && from.String() == target.String() {
			r.mu.Unlock()
			if browser != nil {
				_, _ = r.conn.WriteToUDP(buf[:n], browser)
			}
			continue
		}
		if browser == nil {
			cp := *from
			r.browser = &cp
		}
		target, browser = r.target, r.browser
		r.mu.Unlock()
		if target != nil {
			_, _ = r.conn.WriteToUDP(buf[:n], target)
		}
	}
}

// Test D: a blackout long enough to drive FreeSBC's ICE agent through
// Disconnected, but ending before Failed, must not end the call; after the
// path returns the call stays up.
func TestICEDisconnectedDoesNotEndCall(t *testing.T) {
	const disconnected = 2500 * time.Millisecond
	const failed = 8 * time.Second
	const total = disconnected + failed
	const blackout = 4800 * time.Millisecond

	h, rec := startHarnessRecorded(t, true)
	h.srv.setICETimeout(disconnected, failed)
	relay := newUDPRelay(t)
	call := placeOutboundBrowserCall(t, h, "active", func(answer []byte) []byte {
		target := candidateAddrFromSDP(t, answer)
		relay.setTarget(target)
		return rewriteCandidateAddr(t, answer, relay.localAddr())
	})
	callID := fsip.CallID(call.invite)
	waitWebRTCEstablished(t, h, callID)
	waitWebRTCSessions(t, h, 1)

	relay.setDrop(true)
	time.Sleep(blackout)
	relay.setDrop(false)
	// Let the browser's next keepalive reach FreeSBC and wait past the
	// Failed deadline measured from the last pre-blackout packet, including
	// pion's roughly 2 s state-check interval, so a call that never
	// recovered would be gone by now.
	time.Sleep(total - blackout + 4*time.Second)
	if h.srv.ActiveCalls() != 1 {
		t.Fatalf("call ended after a Disconnected interval recovered (active calls=%d)", h.srv.ActiveCalls())
	}
	waitWebRTCSessions(t, h, 1)
	for reason, n := range h.srv.metrics.Snapshot().CallsEnded {
		if n != 0 {
			t.Errorf("calls_ended{reason=%q} = %d, want 0 for a recovered Disconnected call", reason, n)
		}
	}
	if byes := h.fs.received(sip.BYE); len(byes) != 0 {
		t.Errorf("FreeSWITCH saw %d BYEs after Disconnected recovered", len(byes))
	}
	for _, r := range rec.snapshot() {
		if r.msg == "call ended" && r.attrs["sip_call_id"] == callID {
			t.Errorf("recovered Disconnected call logged call ended: %v", r.attrs)
		}
	}
}

// Test F: ICE Failed racing a normal BYE or a direct Close must not panic
// or deadlock, must release each port once, and must count the call ended
// exactly once. The BYE/Close offsets straddle the expected Failed time.
func TestICEFailedRacesByeAndClose(t *testing.T) {
	const disconnected = 200 * time.Millisecond
	const failed = 300 * time.Millisecond
	const total = disconnected + failed
	load := []time.Duration{400 * time.Millisecond, 600 * time.Millisecond, 750 * time.Millisecond, 900 * time.Millisecond}

	t.Run("bye", func(t *testing.T) {
		for _, delay := range load {
			delay := delay
			t.Run(delay.String(), func(t *testing.T) {
				h, rec := startHarnessRecorded(t, true)
				h.srv.setICETimeout(disconnected, failed)
				c, b, call, _ := placeBrowserCall(t, h, "ws", "active", "127.0.0.1")
				callID := fsip.CallID(call.res)
				waitWebRTCEstablished(t, h, callID)

				disappearBrowserICE(b)
				done := make(chan struct{})
				go func() {
					defer close(done)
					time.Sleep(delay)
					_ = c.do(t, browserUASBye(t, c, call), h.publicWS)
				}()
				waitCallEndedFor(t, h, total+delay+3*time.Second)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("racing BYE never completed")
				}
				assertRaceEnded(t, h, rec, callID, "ice_failed", "bye_callee")
			})
		}
	})

	t.Run("close", func(t *testing.T) {
		for _, delay := range load {
			delay := delay
			t.Run(delay.String(), func(t *testing.T) {
				h, rec := startHarnessRecorded(t, true)
				h.srv.setICETimeout(disconnected, failed)
				_, b, call, _ := placeBrowserCall(t, h, "ws", "active", "127.0.0.1")
				callID := fsip.CallID(call.res)
				waitWebRTCEstablished(t, h, callID)
				d := waitForDialog(t, h, callID)
				sess := d.session().webrtc

				disappearBrowserICE(b)
				done := make(chan struct{})
				go func() {
					defer close(done)
					time.Sleep(delay)
					_ = sess.Close()
				}()
				waitCallEndedFor(t, h, total+delay+3*time.Second)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("racing Close never returned")
				}
				assertRaceEnded(t, h, rec, callID, "ice_failed", "media_fault")
			})
		}
	})
}

// assertRaceEnded checks a race between ICE Failed and another teardown:
// exactly one end reason from allowed, one call-ended line, and everything
// released without a panic or deadlock.
func assertRaceEnded(t *testing.T, h *harness, rec *logRecorder, callID string, allowed ...string) {
	t.Helper()
	line := callEndedLine(t, rec, callID)
	reason := line.attrs["reason"]
	ok := false
	for _, a := range allowed {
		if reason == a {
			ok = true
			break
		}
	}
	if !ok {
		t.Errorf("call ended reason = %q, want one of %v", reason, allowed)
	}
	snap := h.srv.metrics.Snapshot()
	total := uint64(0)
	for _, n := range snap.CallsEnded {
		total += n
	}
	if total != 1 {
		t.Errorf("calls_ended total = %d, want 1", total)
	}
	if got := snap.CallsEnded[reason]; got != 1 {
		t.Errorf("calls_ended{reason=%q} = %d, want 1", reason, got)
	}
	lines := 0
	for _, r := range rec.snapshot() {
		if r.msg == "call ended" && r.attrs["sip_call_id"] == callID {
			lines++
		}
	}
	if lines != 1 {
		t.Errorf("call ended logged %d times, want 1", lines)
	}
	waitForRelease(t, h)
	waitWebRTCSessions(t, h, 0)
}
