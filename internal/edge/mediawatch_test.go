package edge

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
	"github.com/freesbc/freesbc/internal/sip/sdp"
)

// Where a call's media went, and a public leg that never sent any (issue
// #410): the addresses in the "call ended" line and in Server.Calls, and the
// media watch (mediawatch.go).
//
// Timing-based over real UDP loopback: re-run once before treating a flake
// as failure.

// testMediaWait replaces mediaWatchWait: long enough for a call to be set up
// and changed well inside it.
const testMediaWait = 500 * time.Millisecond

func watchedHarness(t *testing.T, webrtc bool) (*harness, *logRecorder) {
	t.Helper()
	h, rec := startHarnessRecorded(t, webrtc)
	h.srv.setMediaWait(testMediaWait)
	return h, rec
}

// watchWarns lists the media watch's lines for callID.
func watchWarns(rec *logRecorder, callID string) []recordedLog {
	var out []recordedLog
	for _, r := range rec.snapshot() {
		if strings.HasPrefix(r.msg, "no RTP accepted from the public side") && r.attrs["sip_call_id"] == callID {
			out = append(out, r)
		}
	}
	return out
}

// oneWarn waits for the call's Warn, then long enough for a second one, and
// checks that there is one line and one count.
func oneWarn(t *testing.T, h *harness, rec *logRecorder, callID string) recordedLog {
	t.Helper()
	deadline := time.Now().Add(8 * testMediaWait)
	for len(watchWarns(rec, callID)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a silent public leg was never reported")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(3 * testMediaWait / 2)
	warns := watchWarns(rec, callID)
	if n := h.srv.metrics.Snapshot().MediaNeverLatched; len(warns) != 1 || n != 1 {
		t.Fatalf("%d Warns and a count of %d, want one of each", len(warns), n)
	}
	if warns[0].level.String() != "WARN" {
		t.Errorf("logged at %s, want WARN", warns[0].level)
	}
	return warns[0]
}

func noWarn(t *testing.T, h *harness, rec *logRecorder, callID string) {
	t.Helper()
	time.Sleep(2 * testMediaWait)
	if warns, n := watchWarns(rec, callID), h.srv.metrics.Snapshot().MediaNeverLatched; len(warns) != 0 || n != 0 {
		t.Fatalf("%d Warns and a count of %d, want none: %v", len(warns), n, warns)
	}
}

func wantAttrs(t *testing.T, line recordedLog, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := line.attrs[k]; !ok || got != v {
			t.Errorf("%q: %s = %q (present %v), want %q", line.msg, k, got, ok, v)
		}
	}
}

func loAddr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// checkCall compares the one confirmed call's media paths in Server.Calls.
func checkCall(t *testing.T, h *harness, public, private CallMedia) {
	t.Helper()
	calls := h.srv.Calls()
	if len(calls) != 1 || calls[0].Public != public || calls[0].Private != private {
		t.Errorf("calls = %+v, want one with public %+v and private %+v", calls, public, private)
	}
}

// strictWatched is a harness on which only a registered client may call, so
// its media is pinned to its signalling address.
func strictWatched(t *testing.T) (*harness, *logRecorder) {
	t.Helper()
	rec := newLogRecorder()
	h := startStreamHarness(t, streamOpts{log: rec})
	h.srv.setMediaWait(testMediaWait)
	return h, rec
}

// A registered client behind NAT signals a private address: before it sends,
// its media goes to the address its SIP came from, and after that to the port
// its RTP came from. The seed stays what it signalled.
func TestCallAddressesOfLatchedCall(t *testing.T) {
	h, rec := strictWatched(t)
	phone := newUDPClient(t)
	auditRegisterPhone(t, h, phone, "1001")
	phoneRTP, fsRTP := listenRTP(t, freePort(t)), listenRTP(t, h.fs.rtpPort)
	const signalled = 40000
	invite := phone.buildInvite("1001", "2002", "example.com",
		strings.Replace(phoneOfferSDP(signalled), "c=IN IP4 127.0.0.1", "c=IN IP4 192.168.1.50", 1))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	callID := fsip.CallID(invite)
	sess := waitForDialog(t, h, callID).session()

	private := CallMedia{Target: loAddr(h.fs.rtpPort), Port: sess.privatePort}
	checkCall(t, h, CallMedia{Target: loAddr(signalled), Port: sess.publicPort}, private)
	if !relayReaches(t, phoneRTP, loopback(sess.publicPort), fsRTP, rtpPacket(0, 100, 160)) ||
		!relayReaches(t, fsRTP, loopback(sess.privatePort), phoneRTP, rtpPacket(0, 101, 160)) {
		t.Fatal("media never flowed")
	}
	checkCall(t, h, CallMedia{Target: loAddr(udpPort(phoneRTP)), Port: sess.publicPort}, private)
	noWarn(t, h, rec, callID)

	if r := phone.do(t, buildBye(phone, invite, res), h.publicUDP); r.StatusCode != 200 {
		t.Fatalf("BYE: %d", r.StatusCode)
	}
	wantAttrs(t, callEndedLine(t, rec, callID), map[string]string{
		"rtp_public_seed": "192.168.1.50:40000", "rtp_public_target": loAddr(udpPort(phoneRTP)),
		"rtp_public_port":  strconv.Itoa(sess.publicPort),
		"rtp_private_seed": loAddr(h.fs.rtpPort), "rtp_private_target": loAddr(h.fs.rtpPort),
		"rtp_private_port": strconv.Itoa(sess.privatePort),
	})
}

// A carrier's private address is refused as a destination, so nothing is sent
// to it: a seed and no target.
func TestCallAddressesOfRefusedSeed(t *testing.T) {
	h, rec := watchedHarness(t, false)
	phone := newUDPClient(t)
	invite := phone.buildInvite("1001", "2002", "example.com",
		strings.Replace(phoneOfferSDP(40000), "c=IN IP4 127.0.0.1", "c=IN IP4 192.168.1.50", 1))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	callID := fsip.CallID(invite)
	sess := waitForDialog(t, h, callID).session()
	checkCall(t, h, CallMedia{Port: sess.publicPort}, CallMedia{Target: loAddr(h.fs.rtpPort), Port: sess.privatePort})
	want := map[string]string{"rtp_public_seed": "192.168.1.50:40000", "rtp_public_target": "", "carrier": "true"}
	wantAttrs(t, oneWarn(t, h, rec, callID), want)
	phone.do(t, buildBye(phone, invite, res), h.publicUDP)
	wantAttrs(t, callEndedLine(t, rec, callID), want)
}

// A public leg that never sends: one Warn, one count, and a "call ended" line
// whose targets are still the seeds. The new keys follow the old ones.
func TestSilentPublicLegIsReportedOnce(t *testing.T) {
	r, rec := watchedRig(t)
	callID := fsip.CallID(r.invite)
	addrs := map[string]string{
		"rtp_public_seed": loAddr(udpPort(r.phoneRTP)), "rtp_public_target": loAddr(udpPort(r.phoneRTP)),
		"rtp_public_port": strconv.Itoa(r.pubPort),
	}
	warn := oneWarn(t, r.h, rec, callID)
	wantAttrs(t, warn, addrs)
	wantAttrs(t, warn, map[string]string{"rtp_rejected": "0", "srtp_rx_drops": "0", "webrtc": "false",
		"after": testMediaWait.String()})
	// Nor does a hold and a resume bring a second one.
	r.phoneReInvite(t, 2, sdpHeld(udpPort(r.phoneRTP)), 200)
	r.phoneReInvite(t, 3, phoneOfferSDP(udpPort(r.phoneRTP)), 200)
	oneWarn(t, r.h, rec, callID)
	r.end(t)
	line := callEndedLine(t, rec, callID)
	wantAttrs(t, line, addrs)
	wantAttrs(t, line, map[string]string{
		"rtp_private_seed": loAddr(r.h.fs.rtpPort), "rtp_private_target": loAddr(r.h.fs.rtpPort),
		"rtp_private_port": strconv.Itoa(r.privPort),
	})
}

// watchedRig is startUpdRig on a harness with a log and a short media watch.
func watchedRig(t *testing.T) (*updRig, *logRecorder) {
	t.Helper()
	h, rec := watchedHarness(t, false)
	return startUpdRigOn(t, h, false), rec
}

// Packets the latch refuses are not media: the Warn counts them.
func TestSilentPublicLegCountsRefusedPackets(t *testing.T) {
	r, rec := watchedRig(t)
	for range 3 {
		_, _ = r.phoneRTP.WriteToUDP([]byte("not RTP at all"), loopback(r.pubPort))
	}
	wantAttrs(t, oneWarn(t, r.h, rec, fsip.CallID(r.invite)), map[string]string{"rtp_rejected": "3"})
	r.end(t)
}

func TestNoWarnForCallThatEndsEarly(t *testing.T) {
	r, rec := watchedRig(t)
	r.end(t)
	noWarn(t, r.h, rec, fsip.CallID(r.invite))
}

// sdpHeld is the RFC 2543 hold: sendrecv at 0.0.0.0.
func sdpHeld(port int) string {
	return strings.Replace(phoneOfferSDP(port), "c=IN IP4 127.0.0.1", "c=IN IP4 0.0.0.0", 1)
}

// switchAnswers makes the switch answer a re-INVITE with code and body, and
// an UPDATE with body.
func (r *updRig) switchAnswers(code int, body string) {
	answer := func(req *sip.Request, tx sip.ServerTransaction) {
		var b []byte
		if code == 200 {
			b = []byte(body)
		}
		res := sip.NewResponseFromRequest(req, code, "", b)
		if b != nil {
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{User: "fs", Host: "127.0.0.1", Port: portOf(r.h.fs.addr)}})
		}
		_ = tx.Respond(res)
	}
	r.h.fs.setInviteHook(auditTaggedAnswerHook(r.h.fs, nil, answer))
	r.h.fs.setUpdateHook(func(req *sip.Request, tx sip.ServerTransaction) bool { answer(req, tx); return true })
}

func (r *updRig) phoneReInvite(t *testing.T, cseq uint32, body string, want int) {
	t.Helper()
	req, res := auditPhoneReInvite(t, r.h, r.phone, r.invite, r.res, cseq, body)
	if res.StatusCode != want {
		t.Fatalf("re-INVITE: got %d, want %d", res.StatusCode, want)
	}
	if want == 200 {
		sendAck(t, r.phone, req, res, r.h.publicUDP)
	}
}

// A held call is expected to be silent, however the hold is written, whoever
// asks for it and by which method.
func TestNoWarnForHeldCall(t *testing.T) {
	cases := map[string]func(t *testing.T, r *updRig){
		"phone re-INVITE 0.0.0.0": func(t *testing.T, r *updRig) {
			r.phoneReInvite(t, 2, sdpHeld(udpPort(r.phoneRTP)), 200)
		},
		"phone re-INVITE sendonly": func(t *testing.T, r *updRig) {
			r.switchAnswers(200, sdpWith(r.h.fs.rtpPort, "recvonly"))
			r.phoneReInvite(t, 2, sdpWith(udpPort(r.phoneRTP), "sendonly"), 200)
		},
		"phone UPDATE inactive": func(t *testing.T, r *updRig) {
			if res := r.phoneUpdate(t, 2, sdpWith(udpPort(r.phoneRTP), "inactive")); res.StatusCode != 200 {
				t.Fatalf("UPDATE: %d", res.StatusCode)
			}
		},
		"switch UPDATE sendonly": func(t *testing.T, r *updRig) {
			phoneAnswersUpdate(r.phone, udpPort(r.phoneRTP))
			if res := r.switchUpdate(t, 2, sdpWith(r.h.fs.rtpPort, "sendonly")); res.StatusCode != 200 {
				t.Fatalf("UPDATE: %d", res.StatusCode)
			}
		},
		"switch re-INVITE 0.0.0.0": func(t *testing.T, r *updRig) {
			auditPhoneAnswers(r.phone, udpPort(r.phoneRTP), nil)
			if res := auditInDialogWithBody(t, r.h.fs, sip.INVITE, r.upInv, r.fsTag, 2, sdpHeld(r.h.fs.rtpPort)); res.StatusCode != 200 {
				t.Fatalf("re-INVITE: %d", res.StatusCode)
			}
		},
		"held by the answer": func(t *testing.T, r *updRig) {
			r.switchAnswers(200, sdpWith(r.h.fs.rtpPort, "sendonly"))
			r.phoneReInvite(t, 2, phoneOfferSDP(udpPort(r.phoneRTP)), 200)
		},
	}
	for name, hold := range cases {
		t.Run(name, func(t *testing.T) {
			r, rec := watchedRig(t)
			hold(t, r)
			noWarn(t, r.h, rec, fsip.CallID(r.invite))
			// The hold changed neither the seed nor where media goes.
			at := loAddr(udpPort(r.phoneRTP))
			checkCall(t, r.h, CallMedia{Target: at, Port: r.pubPort},
				CallMedia{Target: loAddr(r.h.fs.rtpPort), Port: r.privPort})
			r.end(t)
			wantAttrs(t, callEndedLine(t, rec, fsip.CallID(r.invite)), map[string]string{"rtp_public_seed": at})
		})
	}
}

// The secured legs, held by their own re-INVITE while the clock runs: silent
// while held, and reported once when resumed without media, which shows that
// the clock was live.
func TestHeldSecureLegIsReportedOnlyAfterResume(t *testing.T) {
	holdAndResume := func(t *testing.T, h *harness, rec *logRecorder, callID, body string,
		reInvite func(cseq uint32, body string)) {
		t.Helper()
		if mustSDP(t, "offer", []byte(body)).Audio.Direction != sdp.SendRecv || !strings.Contains(body, "a=sendrecv") {
			t.Fatalf("the hold needs an a=sendrecv line to replace:\n%s", body)
		}
		sw := &updRig{h: h}
		sw.switchAnswers(200, sdpWith(h.fs.rtpPort, "recvonly"))
		reInvite(2, strings.Replace(body, "a=sendrecv", "a=sendonly", 1))
		noWarn(t, h, rec, callID)
		sw.switchAnswers(200, sdpWith(h.fs.rtpPort, "sendrecv"))
		reInvite(3, body)
		oneWarn(t, h, rec, callID)
	}
	t.Run("browser", func(t *testing.T) {
		h, rec := watchedHarness(t, true)
		call := placeOutboundBrowserCall(t, h, "active", nil)
		callID := fsip.CallID(call.invite)
		waitWebRTCEstablished(t, h, callID)
		holdAndResume(t, h, rec, callID, browserOfferForTest(call.browser), func(cseq uint32, body string) {
			req, res := auditPhoneReInvite(t, h, call.client, call.invite, call.res, cseq, body)
			if res.StatusCode != 200 {
				t.Fatalf("re-INVITE %d: %d", cseq, res.StatusCode)
			}
			sendAck(t, call.client, req, res, h.publicWS)
		})
	})
	t.Run("SDES", func(t *testing.T) {
		r, rec, peer, inv, res, own, _ := sdesWatched(t)
		sendAck(t, r.phone, inv, res, r.dest)
		holdAndResume(t, r.h, rec, fsip.CallID(inv), sdesBody(t, peer.port(), own), func(cseq uint32, body string) {
			re := phoneReInvite(t, r, inv, res, cseq, body)
			if re.StatusCode != 200 {
				t.Fatalf("re-INVITE %d: %d", cseq, re.StatusCode)
			}
			// bumpCSeq leaves the CSeq one below its argument, as buildBye wants.
			sendAck(t, r.phone, bumpCSeq(inv, cseq+1), re, r.dest)
		})
	})
}

// A call that starts held and is resumed without media: one Warn, a full wait
// after the resume.
func TestWarnCountsFromResume(t *testing.T) {
	h, rec := watchedHarness(t, false)
	tags := make(chan string, 1)
	h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, tags, nil))
	phone := newUDPClient(t)
	port := udpPort(listenRTP(t, freePort(t)))
	invite := phone.buildInvite("1001", "2002", "example.com", sdpHeld(port))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	sendAck(t, phone, invite, res, h.publicUDP)
	callID := fsip.CallID(invite)
	noWarn(t, h, rec, callID)

	resumed := time.Now()
	req, reRes := auditPhoneReInvite(t, h, phone, invite, res, 2, phoneOfferSDP(port))
	if reRes.StatusCode != 200 {
		t.Fatalf("resume: %d", reRes.StatusCode)
	}
	sendAck(t, phone, req, reRes, h.publicUDP)
	for len(watchWarns(rec, callID)) == 0 && time.Since(resumed) < 5*testMediaWait {
		time.Sleep(5 * time.Millisecond)
	}
	if d := time.Since(resumed); d < testMediaWait {
		t.Errorf("reported %v after the resume, want at least %v", d, testMediaWait)
	}
	oneWarn(t, h, rec, callID)
}

// A refused re-INVITE leaves the clock as it was, running or stopped.
func TestRefusedReInviteKeepsClock(t *testing.T) {
	t.Run("a refused hold", func(t *testing.T) {
		r, rec := watchedRig(t)
		r.switchAnswers(488, "")
		r.phoneReInvite(t, 2, sdpWith(udpPort(r.phoneRTP), "sendonly"), 488)
		oneWarn(t, r.h, rec, fsip.CallID(r.invite))
		r.end(t)
	})
	t.Run("a refused resume", func(t *testing.T) {
		r, rec := watchedRig(t)
		r.phoneReInvite(t, 2, sdpHeld(udpPort(r.phoneRTP)), 200)
		r.switchAnswers(488, "")
		r.phoneReInvite(t, 3, phoneOfferSDP(udpPort(r.phoneRTP)), 488)
		noWarn(t, r.h, rec, fsip.CallID(r.invite))
		r.end(t)
	})
}

// earlyCall places a phone call the switch answers with a 183 and SDP, and
// only when release is closed with a 183 from another fork and the 200 of the
// first.
func earlyCall(t *testing.T, h *harness) (invite *sip.Request, early *sip.Response, phone *client, phoneRTP *net.UDPConn, release chan struct{}, call *uacCall) {
	t.Helper()
	release = make(chan struct{})
	const tag = "uas-tag-early"
	h.fs.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		progress := func(tag string) {
			prog := finalAnswer(h.fs, req, tag)
			prog.StatusCode, prog.Reason = 183, "Session Progress"
			_ = tx.Respond(prog)
		}
		progress(tag)
		select {
		case <-release:
		case <-time.After(8 * time.Second):
		}
		progress("uas-tag-other")
		_ = tx.Respond(finalAnswer(h.fs, req, tag))
		return true
	})
	phone, phoneRTP = newUDPClient(t), listenRTP(t, freePort(t))
	invite = phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(udpPort(phoneRTP)))
	call = phoneUAC(t, h, phone, invite)
	return invite, call.provisional(t, 183), phone, phoneRTP, release, call
}

// Early media proves the path; silence after the answer is then no news.
func TestNoWarnAfterEarlyMedia(t *testing.T) {
	h, rec := watchedHarness(t, false)
	invite, early, phone, phoneRTP, release, call := earlyCall(t, h)
	fsRTP := listenRTP(t, h.fs.rtpPort)
	if !relayReaches(t, phoneRTP, loopback(mustSDP(t, "183", early.Body()).Audio.Port), fsRTP, rtpPacket(0, 100, 160)) {
		t.Fatal("early media never arrived")
	}
	close(release)
	sendAck(t, phone, invite, call.final200(t), h.publicUDP)
	waitForDialog(t, h, fsip.CallID(invite))
	noWarn(t, h, rec, fsip.CallID(invite))
}

// A hold agreed by UPDATE before the 200 is still in force after it, although
// the media followed another, unheld fork in between: the 200 restates its own
// fork's answer.
func TestNoWarnForHoldInEarlyDialog(t *testing.T) {
	h, rec := watchedHarness(t, false)
	invite, early, phone, phoneRTP, release, call := earlyCall(t, h)
	req := uacRequest(sip.UPDATE, invite, early, invite.CSeq().SeqNo+1, "127.0.0.1", 0)
	req.AppendHeader(&sip.ContactHeader{Address: phone.contactURI("1001")})
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody([]byte(sdpWith(udpPort(phoneRTP), "sendonly")))
	if res := phone.do(t, req, h.publicUDP); res.StatusCode != 200 {
		t.Fatalf("early UPDATE: %d", res.StatusCode)
	}
	close(release)
	sendAck(t, phone, invite, call.final200(t), h.publicUDP)
	waitForDialog(t, h, fsip.CallID(invite))
	noWarn(t, h, rec, fsip.CallID(invite))
}

// In a delayed-offer call the clock starts with the answer in the ACK, not
// with the 2xx that confirms the call; an offerless re-INVITE stops it until
// its own answer.
func TestWarnWaitsForOwedAnswer(t *testing.T) {
	h, rec := watchedHarness(t, false)
	h.fs.setInviteHook(offerIn200(h.fs, "uas-ol-watch", sdpWith(h.fs.rtpPort, "sendrecv")))
	phone := newUDPClient(t)
	port := udpPort(listenRTP(t, freePort(t)))
	invite := phone.buildInvite("1001", "2002", "example.com", "")
	res := phoneUAC(t, h, phone, invite).final200(t)
	callID := fsip.CallID(invite)
	waitForDialog(t, h, callID)
	noWarn(t, h, rec, callID)
	phoneAck(t, h, phone, invite, res, phoneOfferSDP(port))
	wantAttrs(t, oneWarn(t, h, rec, callID), map[string]string{"rtp_public_seed": loAddr(port)})
}

func TestNoWarnWhileReInviteAnswerIsOwed(t *testing.T) {
	r, rec := watchedRig(t)
	auditPhoneAnswers(r.phone, udpPort(r.phoneRTP), nil)
	req, res := auditInDialogRaw(t, r.h.fs, sip.INVITE, r.upInv, r.fsTag, 2, "")
	if res.StatusCode != 200 {
		t.Fatalf("offerless re-INVITE: %d", res.StatusCode)
	}
	noWarn(t, r.h, rec, fsip.CallID(r.invite))
	switchAck(t, r.h.fs, req, res, sdpWith(r.h.fs.rtpPort, "sendrecv"))
	oneWarn(t, r.h, rec, fsip.CallID(r.invite))
}

// sdesWatched is a TLS client's SRTP call, with the peer's media socket.
func sdesWatched(t *testing.T) (r *sdesRig, rec *logRecorder, peer *sdesPeer, inv *sip.Request, res *sip.Response, own, fsbc sdp.Crypto) {
	t.Helper()
	rec = newLogRecorder()
	r = newSDESRig(t, streamOpts{tls: true, edgeExtra: "  srtp: required\n", log: rec}, "tls")
	r.h.srv.setMediaWait(testMediaWait)
	peer = newSDESPeer(t)
	own = mustCrypto(t, 1, sdp.SuiteAESCM128HMACSHA180)
	inv, res = r.invite(t, sdesBody(t, peer.port(), own))
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: %d", res.StatusCode)
	}
	return r, rec, peer, inv, res, own, requireSAVPAnswer(t, res.Body(), own)
}

func TestSDESLegAddresses(t *testing.T) {
	r, rec, peer, inv, res, own, fsbc := sdesWatched(t)
	pub := mustParseBody(t, res.Body()).Audio.Port
	peer.keys(t, own, fsbc)
	peer.toSwitch(t, pub, r.fs, "from-client")
	noWarn(t, r.h, rec, fsip.CallID(inv))
	r.hangUp(t, inv, res)
	wantAttrs(t, callEndedLine(t, rec, fsip.CallID(inv)), map[string]string{
		"rtp_public_seed": loAddr(peer.port()), "rtp_public_target": loAddr(peer.port()), "rtp_public_port": strconv.Itoa(pub),
	})
}

// A peer that encrypts with the wrong key is not silent, and the latch does
// not refuse it: srtp_rx_drops tells it apart.
func TestSDESWrongKeyIsReported(t *testing.T) {
	r, rec, peer, inv, res, _, fsbc := sdesWatched(t)
	pub := mustParseBody(t, res.Body()).Audio.Port
	peer.keys(t, mustCrypto(t, 1, sdp.SuiteAESCM128HMACSHA180), fsbc)
	for i := range 4 {
		enc, err := peer.enc.EncryptRTP(nil, rtpOf(uint16(i+1), "wrong key"), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = peer.conn.WriteToUDP(enc, loopback(pub))
	}
	wantAttrs(t, oneWarn(t, r.h, rec, fsip.CallID(inv)), map[string]string{
		"rtp_rejected": "0", "srtp_rx_drops": "4", "rtp_public_seed": loAddr(peer.port()),
	})
	r.hangUp(t, inv, res)
}

// iceAddr is the browser's end of the ICE pair it uses.
func iceAddr(t *testing.T, b *fakeBrowser) string {
	t.Helper()
	pair, err := b.agent.GetSelectedCandidatePair()
	if err != nil || pair == nil {
		t.Fatalf("the browser has no selected pair: %v", err)
	}
	return net.JoinHostPort(pair.Local.Address(), strconv.Itoa(pair.Local.Port()))
}

// A browser call that has media, and that a browser which stops answering ICE
// ends: the browser's target is its ICE address, also after pion has dropped
// the pair, and it has no seed although its c= named an address.
func TestBrowserLegAddressesAfterICEFailure(t *testing.T) {
	h, rec := watchedHarness(t, true)
	h.srv.setICETimeout(2500*time.Millisecond, time.Second)
	_, b, call, fsRTP := placeBrowserCall(t, h, "ws", "active", "127.0.0.1")
	callID := fsip.CallID(call.res)
	waitWebRTCEstablished(t, h, callID)
	up := assertUpstreamPlain(t, h, call.res.Body(), b)
	assertMediaBothWays(t, b, fsRTP, up)
	at, port := iceAddr(t, b), mustSDP(t, "offer", call.offer).Audio.Port
	checkCall(t, h, CallMedia{Target: at, Port: port}, CallMedia{Target: loAddr(h.fs.rtpPort), Port: up.Audio.Port})
	noWarn(t, h, rec, callID)

	disappearBrowserICE(b)
	line := callEndedLine(t, rec, callID)
	wantAttrs(t, line, map[string]string{
		"reason": "ice_failed", "rtp_public_seed": "", "rtp_public_target": at, "rtp_public_port": strconv.Itoa(port),
		"rtp_private_seed": loAddr(h.fs.rtpPort), "rtp_private_target": loAddr(h.fs.rtpPort),
		"rtp_private_port": strconv.Itoa(up.Audio.Port),
	})
}

// A browser that gathered nothing before it answered writes c=0.0.0.0, which
// is no hold: its silence is reported.
func TestSilentBrowserIsReported(t *testing.T) {
	for _, connAddr := range []string{"127.0.0.1", "0.0.0.0"} {
		t.Run(connAddr, func(t *testing.T) {
			h, rec := watchedHarness(t, true)
			_, b, call, _ := placeBrowserCall(t, h, "ws", "active", connAddr)
			wantAttrs(t, oneWarn(t, h, rec, fsip.CallID(call.res)), map[string]string{
				"webrtc": "true", "rtp_public_seed": "", "rtp_public_target": iceAddr(t, b),
				"rtp_rejected": "0", "srtp_rx_drops": "0",
			})
		})
	}
}

// ICE and DTLS may take longer than the wait: the clock starts after them.
func TestNoWarnForSlowBrowser(t *testing.T) {
	h, rec := watchedHarness(t, true)
	call := placeOutboundBrowserCall(t, h, "active", func(answer []byte) []byte {
		// The call is up; the browser has yet to begin its ICE checks.
		time.Sleep(2 * testMediaWait)
		return answer
	})
	callID := fsip.CallID(call.invite)
	waitWebRTCEstablished(t, h, callID)
	for i := range 5 {
		call.browser.send(t, rtpPacket(0, uint16(100+i), 160))
		time.Sleep(20 * time.Millisecond)
	}
	noWarn(t, h, rec, callID)
}

// talks judges a side by its direction and the hold address.
func TestTalks(t *testing.T) {
	browser := newFakeBrowser(t, "active")
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"sendrecv":           {sdpWith(4000, "sendrecv"), true},
		"no direction":       {phoneOfferSDP(4000), true},
		"sendonly":           {sdpWith(4000, "sendonly"), false},
		"recvonly":           {sdpWith(4000, "recvonly"), false},
		"inactive":           {sdpWith(4000, "inactive"), false},
		"sendrecv, 0.0.0.0":  {sdpHeld(4000), false},
		"a browser, 0.0.0.0": {strings.ReplaceAll(browserOfferForTest(browser), "IP4 127.0.0.1", "IP4 0.0.0.0"), true},
	} {
		if got := talks(mustSDP(t, name, []byte(c.body))); got != c.want {
			t.Errorf("%s: talks = %v, want %v", name, got, c.want)
		}
	}
}

// The timer of an ended call must not keep it (see dialogHook): a stopped
// timer can stay in the runtime's heap with its closure.
func TestEndedDialogHasNoMediaWatch(t *testing.T) {
	r, _ := watchedRig(t)
	d := waitForDialog(t, r.h, fsip.CallID(r.invite))
	watch := func() *mediaWatch {
		d.tab.mu.Lock()
		defer d.tab.mu.Unlock()
		return d.watch
	}
	if watch() == nil {
		t.Fatal("no media watch on a call that should have media")
	}
	r.end(t)
	waitForRelease(t, r.h)
	if watch() != nil {
		t.Error("the media watch outlived the call")
	}
}
