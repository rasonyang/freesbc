package media

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

// Issue #402: the sanity gate, probation for unvouched RTP sources, the
// RTCP pairing rule, and authenticated (SDES) packets.

// rtpFrom is a valid RTP packet with the given SSRC.
func rtpFrom(ssrc uint32) []byte {
	p := rtpPacket(0, 1, 20)
	binary.BigEndian.PutUint32(p[8:12], ssrc)
	return p
}

func TestGateValidRTPAndRTCP(t *testing.T) {
	rtp := rtpPacket(0, 1, 0) // a bare 12-byte header
	for _, tc := range []struct {
		name      string
		pkt       []byte
		rtp, rtcp bool
	}{
		{"empty", nil, false, false},
		{"rtp header", rtp, true, false},
		{"rtp short", rtp[:11], false, false},
		{"rtp v1", append([]byte{0x40}, rtp[1:]...), false, false},
		{"rtp v0 (STUN)", append([]byte{0x00, 0x01}, make([]byte, 18)...), false, false},
		{"rtp v3", append([]byte{0xc0}, rtp[1:]...), false, false},
		{"rtp marker, PT 96", append([]byte{0x80, 0xe0}, rtp[2:]...), true, false},
		{"rtcp RR", testRTCPPacket(), false, true}, // 8 bytes: shorter than an RTP header
		{"rtcp short", testRTCPPacket()[:7], false, false},
		{"rtcp PT 191", []byte{0x80, 191, 0, 1, 0, 0, 0, 1}, false, false},
		{"rtcp PT 192", []byte{0x80, 192, 0, 1, 0, 0, 0, 1}, false, true},
		{"rtcp PT 223", []byte{0x80, 223, 0, 1, 0, 0, 0, 1}, false, true},
		{"rtcp PT 224", []byte{0x80, 224, 0, 1, 0, 0, 0, 1}, false, false},
		{"rtcp v1", []byte{0x40, 201, 0, 1, 0, 0, 0, 1}, false, false},
		{"sr", append([]byte{0x80, 200, 0, 6}, make([]byte, 24)...), true, true},
	} {
		if got := validRTP(tc.pkt); got != tc.rtp {
			t.Errorf("%s: validRTP = %v, want %v", tc.name, got, tc.rtp)
		}
		if got := validRTCP(tc.pkt); got != tc.rtcp {
			t.Errorf("%s: validRTCP = %v, want %v", tc.name, got, tc.rtcp)
		}
	}
}

// A datagram that fails the gate never latches, in either mode, however
// many arrive, and is refused with reason "invalid"; one from the held
// source is marked own (counted, not logged).
func TestLatchGateNeverLatches(t *testing.T) {
	src := fbAddr("198.51.100.7:4000")
	junk := []byte("evil-datagram-xx")
	for _, mode := range []LatchMode{LatchLoose, LatchStrict} {
		rtpL, rtcpL := newLatchPair(mode, false, DestPolicy{})
		rtpL.seed(src) // even the exact signalled address
		rtcpL.seed(src)
		for _, l := range []*latch{rtpL, rtcpL} {
			for i := 0; i < 2*LatchProbation; i++ {
				v := l.decide(src, junk, time.Now(), false)
				if v.ev != evRefused || v.reason() != "invalid" || v.ok() {
					t.Fatalf("mode %d rtcp=%v: junk verdict %+v", mode, l.rtcp, v)
				}
				if v := l.permit(src, junk, time.Now()); v.ok() || v.reason() != "invalid" {
					t.Fatalf("mode %d rtcp=%v: permit verdict %+v", mode, l.rtcp, v)
				}
				if v := l.decide(src, junk, time.Now(), true); v.ok() {
					t.Fatalf("mode %d rtcp=%v: an authenticated junk packet passed the gate", mode, l.rtcp)
				}
			}
			if _, ok := l.latchedHost(); ok {
				t.Fatalf("mode %d rtcp=%v: junk latched", mode, l.rtcp)
			}
		}
		// Once latched, junk from the latched source is refused as own.
		if !rtpL.acceptFrom(src) {
			t.Fatal("the exact source must latch")
		}
		if v := rtpL.decide(src, junk, time.Now(), false); v.ev != evRefused || !v.own || v.heldRank != rankExact {
			t.Fatalf("own junk verdict %+v", v)
		}
		if v := rtpL.decide(fbAddr("203.0.113.1:9"), junk, time.Now(), false); v.own || v.heldRank != rankExact {
			t.Fatalf("stranger junk verdict %+v", v)
		}
		if !rtpL.acceptFrom(src) {
			t.Fatal("junk moved the latch")
		}
	}
}

// An unvouched source takes an empty loose RTP latch only with
// LatchProbation consecutive packets of one SSRC from one address; the
// earlier ones are pending (dropped, not refusals).
func TestLatchProbation(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	a, b := fbAddr("203.0.113.5:4000"), fbAddr("203.0.113.6:4000")
	step := 20 * time.Millisecond
	feed := func(l *latch, src netip.AddrPort, ssrc uint32) latchVerdict {
		now = now.Add(step)
		return l.decide(src, rtpFrom(ssrc), now, false)
	}

	l := &latch{mode: LatchLoose, now: clock}
	for i := 1; i < LatchProbation; i++ {
		if v := feed(l, a, 1); v.ev != evPending || v.ok() || v.rank != rankAny {
			t.Fatalf("packet %d: %+v, want pending", i, v)
		}
	}
	if v := feed(l, a, 1); v.ev != evSet || v.rank != rankAny {
		t.Fatalf("packet %d: %+v, want the latch", LatchProbation, v)
	}
	if l.dest() != a || l.cand != (candidate{}) {
		t.Fatalf("dest %v cand %+v", l.dest(), l.cand)
	}
	// Held now: another unvouched source is refused outright, however long
	// its run, and counted (evRefused, reason latched).
	for i := 0; i < 2*LatchProbation; i++ {
		if v := feed(l, b, 2); v.ev != evRefused || v.reason() != "latched" {
			t.Fatalf("held latch, stranger packet %d: %+v", i, v)
		}
	}

	// Restarts: another SSRC, another port, another IP, or idle too long.
	for _, tc := range []struct {
		name  string
		reset func(l *latch)
	}{
		{"ssrc", func(l *latch) { feed(l, a, 99) }},
		{"port", func(l *latch) { feed(l, fbAddr("203.0.113.5:4002"), 1) }},
		{"interleaved source", func(l *latch) { feed(l, b, 1) }},
		{"idle", func(l *latch) { now = now.Add(LatchProbationIdle + time.Millisecond) }},
	} {
		l := &latch{mode: LatchLoose, now: clock}
		for i := 1; i < LatchProbation; i++ {
			feed(l, a, 1)
		}
		tc.reset(l)
		for i := 1; i < LatchProbation; i++ {
			if v := feed(l, a, 1); v.ev != evPending {
				t.Fatalf("%s: packet %d after the restart: %+v, want pending", tc.name, i, v)
			}
		}
		if v := feed(l, a, 1); v.ev != evSet {
			t.Fatalf("%s: a full run after the restart: %+v, want the latch", tc.name, v)
		}
	}

	// Idle just within the window keeps the count.
	l = &latch{mode: LatchLoose, now: clock}
	for i := 1; i < LatchProbation; i++ {
		feed(l, a, 1)
	}
	now = now.Add(LatchProbationIdle - step)
	if v := feed(l, a, 1); v.ev != evSet {
		t.Fatalf("a run with a gap inside LatchProbationIdle: %+v", v)
	}

	// Relatch forgets a run in progress.
	l = &latch{mode: LatchLoose, now: clock}
	for i := 1; i < LatchProbation; i++ {
		feed(l, a, 1)
	}
	l.relatch(fbAddr("198.51.100.9:4000"))
	if v := feed(l, a, 1); v.ev != evPending {
		t.Fatalf("after relatch: %+v, want a new probation", v)
	}
}

// Vouched sources latch on their first packet, in either mode; probation is
// only for rankAny.
func TestLatchVouchedSkipsProbation(t *testing.T) {
	sdp := fbAddr("198.51.100.7:4000")
	for _, tc := range []struct {
		name string
		mode LatchMode
		src  netip.AddrPort
		rank latchRank
	}{
		{"loose exact", LatchLoose, sdp, rankExact},
		{"loose signalled IP", LatchLoose, fbAddr("198.51.100.7:5000"), rankSignalled},
		{"loose SIP source", LatchLoose, fbAddr("203.0.113.44:5000"), rankSignalled},
		{"strict exact", LatchStrict, sdp, rankExact},
		{"strict signalled IP", LatchStrict, fbAddr("198.51.100.7:5000"), rankSignalled},
	} {
		l := &latch{mode: tc.mode}
		l.seed(sdp)
		l.setSignallingSource(netip.MustParseAddr("203.0.113.44"))
		v := l.decide(tc.src, rtpFrom(7), time.Now(), false)
		if v.ev != evSet || v.rank != tc.rank {
			t.Errorf("%s: first packet %+v, want evSet at %v", tc.name, v, tc.rank)
		}
	}
	// A vouched source takes an empty latch while an unvouched one is on
	// probation, and the run then counts for nothing.
	l := &latch{mode: LatchLoose}
	l.seed(sdp)
	stranger := fbAddr("203.0.113.5:4000")
	for i := 1; i < LatchProbation; i++ {
		l.decide(stranger, rtpFrom(1), time.Now(), false)
	}
	if v := l.decide(fbAddr("198.51.100.7:5000"), rtpFrom(2), time.Now(), false); v.ev != evSet {
		t.Fatalf("vouched during probation: %+v", v)
	}
	if v := l.decide(stranger, rtpFrom(1), time.Now(), false); v.ev != evRefused {
		t.Fatalf("stranger after a vouched latch: %+v", v)
	}
}

// An authenticated (SDES) packet is proven: an unvouched source latches with
// its first, RTP or RTCP, and permit agrees beforehand.
func TestLatchProvenSkipsProbation(t *testing.T) {
	src := fbAddr("203.0.113.5:4000")
	rtpL, rtcpL := newLatchPair(LatchLoose, false, DestPolicy{})
	if !rtpL.permitsFrom(src) || !rtcpL.permitsFrom(src) {
		t.Fatal("permit must allow what an authenticated packet would latch")
	}
	if v := rtpL.decide(src, rtpFrom(1), time.Now(), true); v.ev != evSet || v.rank != rankAny {
		t.Fatalf("proven RTP: %+v", v)
	}
	// RTCP from another IP than the RTP latch's: proven, so it latches.
	rtcpSrc := fbAddr("203.0.113.99:4001")
	if v := rtcpL.decide(rtcpSrc, testRTCPPacket(), time.Now(), true); v.ev != evSet {
		t.Fatalf("proven RTCP: %+v", v)
	}
}

// An unvouched RTCP source takes the RTCP latch only from the IP the side's
// RTP latch holds; vouched RTCP sources are unchanged.
func TestLatchRTCPRidesOnRTP(t *testing.T) {
	rtpL, rtcpL := newLatchPair(LatchLoose, false, DestPolicy{})
	rtcpSrc := fbAddr("203.0.113.5:4001")
	// Before RTP latches: refused (counted, reason source), never pending.
	v := rtcpL.decide(rtcpSrc, testRTCPPacket(), time.Now(), false)
	if v.ev != evRefused || v.reason() != "source" || v.rank != rankAny {
		t.Fatalf("RTCP before RTP: %+v", v)
	}
	// RTP from another IP latches through probation: RTCP still refused.
	if !rtpL.earnFrom(fbAddr("203.0.113.6:4000")) {
		t.Fatal("RTP probation")
	}
	if rtcpL.acceptFrom(rtcpSrc) {
		t.Fatal("RTCP from an IP the RTP latch does not hold was accepted")
	}
	// RTP relatched to rtcpSrc's IP (an authorised move, then a new run):
	// RTCP from that IP, any port, latches with its first packet.
	rtpL.relatch(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 4000))
	if !rtpL.earnFrom(fbAddr("203.0.113.5:6000")) {
		t.Fatal("RTP probation after relatch")
	}
	if v := rtcpL.decide(rtcpSrc, testRTCPPacket(), time.Now(), false); v.ev != evSet || v.rank != rankAny {
		t.Fatalf("RTCP beside the RTP latch: %+v", v)
	}

	// Vouched RTCP latches without any RTP latch.
	rtpL, rtcpL = newLatchPair(LatchLoose, false, DestPolicy{})
	seedPair(rtpL, rtcpL, fbAddr("198.51.100.7:4000"))
	if v := rtcpL.decide(fbAddr("198.51.100.7:7001"), testRTCPPacket(), time.Now(), false); v.ev != evSet || v.rank != rankSignalled {
		t.Fatalf("vouched RTCP: %+v", v)
	}
	// A lone RTCP latch (no RTP pair) never takes an unvouched source.
	lone := &latch{mode: LatchLoose, rtcp: true}
	if lone.acceptFrom(rtcpSrc) {
		t.Fatal("an unpaired RTCP latch took an unvouched source")
	}
}

// The reporter neither counts nor logs a pending packet, and counts but does
// not log invalid packets from the held source.
func TestLatchReporterPendingAndOwn(t *testing.T) {
	log := &capLog{}
	var c counters
	rep := newLatchReporter(slog.New(log), &c, [2]string{"public", "private"}, [2]*planeBudget{})
	src := fbAddr("203.0.113.5:4000")
	if rep.observe(SideA, true, src, latchVerdict{ev: evPending, rank: rankAny}) {
		t.Fatal("a pending packet was let through")
	}
	if st := c.snapshot(); st.A.RTPRejected != 0 || len(log.recs) != 0 {
		t.Fatalf("pending counted or logged: %+v %+v", st, log.recs)
	}
	own := latchVerdict{ev: evRefused, why: refusedInvalid, own: true, held: src, heldRank: rankAny}
	if rep.observe(SideA, true, src, own) {
		t.Fatal("an invalid packet was let through")
	}
	if st := c.snapshot(); st.A.RTPRejected != 1 || len(log.recs) != 0 {
		t.Fatalf("own invalid: %+v, %d log lines", st, len(log.recs))
	}
	other := own
	other.own = false
	rep.observe(SideA, false, fbAddr("203.0.113.9:1"), other)
	recs := log.find(msgRejected)
	if st := c.snapshot(); st.A.RTCPRejected != 1 || len(recs) != 1 || recs[0].attrs["reason"] != "invalid" {
		t.Fatalf("stranger invalid: %+v %+v", st, recs)
	}
}

// The per-packet decision allocates nothing: steady state, probation and
// the gate.
func TestLatchDecideAllocatesNothing(t *testing.T) {
	l := &latch{mode: LatchLoose}
	src := fbAddr("203.0.113.5:4000")
	pkt, junk := rtpFrom(1), []byte("junk")
	now := time.Now()
	if a := testing.AllocsPerRun(100, func() { l.decide(src, pkt, now, false) }); a != 0 {
		t.Errorf("decide allocates %.0f", a)
	}
	other := fbAddr("203.0.113.6:4000")
	if a := testing.AllocsPerRun(100, func() {
		l.decide(other, pkt, now, false)
		l.decide(src, junk, now, false)
		l.permit(other, pkt, now)
	}); a != 0 {
		t.Errorf("refusals allocate %.0f", a)
	}
	_, rtcpL := newLatchPair(LatchLoose, false, DestPolicy{})
	rr := testRTCPPacket()
	if a := testing.AllocsPerRun(100, func() { rtcpL.decide(src, rr, now, false) }); a != 0 {
		t.Errorf("RTCP pairing allocates %.0f", a)
	}
}

// Over real sockets: fewer than LatchProbation packets from an unvouched
// source relay nothing and count nothing; the LatchProbation-th latches and
// is relayed. An authenticated SDES packet latches with the first.
func TestRelayProbationAndSDESFirstPacket(t *testing.T) {
	s := newLooseSession(t, 24080, 24095, time.Minute)
	s.Start()
	a, b := dialSide(t, s, SideA), dialSide(t, s, SideB)
	sendProbation(t, b, "b") // b's side latched, so A's packets have a destination
	eventually(t, "b latched", func() bool { return s.Stats().B.RTPPacketsRx == 1 })
	for i := 1; i < LatchProbation; i++ {
		_, _ = a.Write(rtpWith("early"))
	}
	if _, got := readOne(b, 200*time.Millisecond); got {
		t.Fatal("a packet before the end of probation was relayed")
	}
	if st := s.Stats().A; st.RTPPacketsRx != 0 || st.RTPRejected != 0 {
		t.Fatalf("probation packets counted: %+v", st)
	}
	_, _ = a.Write(rtpWith("third"))
	if p, got := readOne(b, time.Second); !got || rtpPayload(p) != "third" {
		t.Fatalf("the LatchProbation-th packet was not relayed: %q %v", p, got)
	}

	r := newSDESRig(t, 24100, 0)
	sa, sb := dialSide(t, r.s, SideA), dialSide(t, r.s, SideB)
	latchPlainB(t, r.s, sb)
	_, _ = sa.Write(r.srtpPacket(t, "first"))
	if p, got := readOne(sb, time.Second); !got || payloadOf(t, p) != "first" {
		t.Fatalf("an authenticated first packet from an unvouched source was not relayed: %v", got)
	}
	if st := r.s.Stats().A; st.RTPPacketsRx != 1 {
		t.Fatalf("stats %+v", st)
	}
}
