package media

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/ice/v4"
	"github.com/pion/logging"
)

// Issue #432: non-RTP/RTCP keep-alives (STUN binding indications, empty UDP
// datagrams) from an already-latched source refresh the silence watchdog for
// their side without being forwarded, moving a latch, or logging a WARN.
// Ports 21500-21799 belong to this file (inside the 20000-24999 media band).
//
// Timing-based over real UDP loopback: re-run once before treating a flake as
// failure.

// stunKeepAlive is a 20-byte STUN Binding Indication (first two bits 00, so
// it fails the RTP/RTCP version-2 sanity gate).
func stunKeepAlive() []byte {
	b := make([]byte, 20)
	b[0] = 0x00
	b[1] = 0x11 // Binding Indication
	// Magic cookie 0x2112A442.
	b[4], b[5], b[6], b[7] = 0x21, 0x12, 0xa4, 0x42
	return b
}

func dialSideRTCP(t *testing.T, s *Session, side Side) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{
		IP: net.IPv4(127, 0, 0, 1), Port: s.RTPPort(side) + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// An invalid datagram from the latched source refreshes lastRx for its side
// (both RTP and RTCP, STUN and empty datagrams), is counted in Rejected
// without a WARN, and is never forwarded; one from another source, or before
// anything is latched, does not refresh lastRx.
func TestKeepAliveRefreshesWatchdogOnlyFromLatchedSource(t *testing.T) {
	log := &capLog{}
	p := testPool(21500, 21507)
	s, err := AllocateAcross(p, p, SessionConfig{
		Latch:   [2]LatchMode{LatchLoose, LatchLoose},
		Timeout: time.Minute,
		Log:     slog.New(log),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Start()

	ea := dialSide(t, s, SideA)
	eb := dialSide(t, s, SideB)
	ebRTCP := dialSideRTCP(t, s, SideB)
	sendProbation(t, eb, "latch-b")
	eventually(t, "b RTP latched", func() bool { return s.Stats().B.RTPPacketsRx == 1 })
	if _, err := ebRTCP.Write(rtcpWith("rr-b")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "b RTCP latched", func() bool { return s.rtcp[SideB].dest().IsValid() })

	past := time.Now().Add(-time.Hour).UnixNano()

	// 1. Before SideA is latched: invalid datagrams must NOT refresh lastRx.
	s.lastRx[SideA].Store(past)
	if _, err := ea.Write(stunKeepAlive()); err != nil {
		t.Fatal(err)
	}
	if _, err := ea.Write(nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "unlatched invalid datagrams counted", func() bool { return s.Stats().A.RTPRejected >= 2 })
	if got := s.lastRx[SideA].Load(); got != past {
		t.Fatalf("unlatched invalid datagram refreshed lastRx: got %d, want %d", got, past)
	}
	if _, got := readOne(eb, 100*time.Millisecond); got {
		t.Fatal("unlatched invalid datagram was forwarded")
	}
	if s.Stats().A.RTPPacketsRx != 0 {
		t.Fatalf("RTPPacketsRx = %d, want 0", s.Stats().A.RTPPacketsRx)
	}

	// 2. Latch SideA, then send keep-alives from the latched source.
	sendProbation(t, ea, "latch-a")
	if p, got := readOne(eb, time.Second); !got || rtpPayload(p) != "latch-a" {
		t.Fatalf("expected latch packet on B, got %q %v", p, got)
	}
	eventually(t, "a RTP latched", func() bool { return s.Stats().A.RTPPacketsRx == 1 })
	eaAddr := ea.LocalAddr().(*net.UDPAddr).AddrPort()

	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"stun", stunKeepAlive()},
		{"empty", nil},
	} {
		wantRej := s.Stats().A.RTPRejected + 1
		s.lastRx[SideA].Store(past)
		if _, err := ea.Write(tc.pkt); err != nil {
			t.Fatal(err)
		}
		eventually(t, tc.name+" counted", func() bool { return s.Stats().A.RTPRejected >= wantRej })
		if got := s.lastRx[SideA].Load(); got <= past {
			t.Fatalf("%s keep-alive from latched source did not refresh lastRx: got %d <= %d", tc.name, got, past)
		}
		if _, got := readOne(eb, 100*time.Millisecond); got {
			t.Fatalf("%s keep-alive was forwarded", tc.name)
		}
		if s.Stats().A.RTPPacketsRx != 1 {
			t.Fatalf("%s keep-alive counted as RTPPacketsRx: %d", tc.name, s.Stats().A.RTPPacketsRx)
		}
		if recs := log.find(msgRejected); len(recs) != 0 {
			t.Fatalf("%s keep-alive from latched source logged WARN: %+v", tc.name, recs)
		}
	}

	// 3. RTCP keep-alive from the latched RTCP source refreshes lastRx too.
	eaRTCP := dialSideRTCP(t, s, SideA)
	if _, err := eaRTCP.Write(rtcpWith("rr-a")); err != nil {
		t.Fatal(err)
	}
	if _, got := readOne(ebRTCP, time.Second); !got {
		t.Fatal("valid RTCP from A was not forwarded")
	}
	eventually(t, "a RTCP latched", func() bool { return s.rtcp[SideA].dest().IsValid() })
	s.lastRx[SideA].Store(past)
	if _, err := eaRTCP.Write(stunKeepAlive()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "rtcp keep-alive counted", func() bool { return s.Stats().A.RTCPRejected >= 1 })
	if got := s.lastRx[SideA].Load(); got <= past {
		t.Fatalf("RTCP keep-alive from latched source did not refresh lastRx: got %d <= %d", got, past)
	}
	if _, got := readOne(ebRTCP, 100*time.Millisecond); got {
		t.Fatal("RTCP keep-alive was forwarded")
	}
	if recs := log.find(msgRejected); len(recs) != 0 {
		t.Fatalf("RTCP keep-alive from latched source logged WARN: %+v", recs)
	}

	// 4. Invalid datagram from another source must NOT refresh lastRx or move the latch.
	stranger := dialSide(t, s, SideA)
	wantRej := s.Stats().A.RTPRejected + 1
	s.lastRx[SideA].Store(past)
	if _, err := stranger.Write(stunKeepAlive()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "stranger invalid counted", func() bool { return s.Stats().A.RTPRejected >= wantRej })
	if got := s.lastRx[SideA].Load(); got != past {
		t.Fatalf("stranger invalid datagram refreshed lastRx: got %d, want %d", got, past)
	}
	if _, got := readOne(eb, 100*time.Millisecond); got {
		t.Fatal("stranger invalid datagram was forwarded")
	}
	if got := s.rtp[SideA].dest(); got != eaAddr {
		t.Fatalf("latch moved to %v, want %v", got, eaAddr)
	}
}

// Short-timeout session test: a side that sends only keep-alives from its
// latched source stays alive past multiple timeouts; when it goes silent (or
// only another source sends keep-alives), the watchdog closes the session
// with CloseSilence.
func TestKeepAliveFromLatchedSourceDefersSilenceTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond

	t.Run("latched_keepalives_keep_alive_then_silence_closes", func(t *testing.T) {
		s := newLooseSession(t, 21520, 21527, timeout)
		s.Start()
		ea := dialSide(t, s, SideA)
		eb := dialSide(t, s, SideB)
		sendProbation(t, ea, "a")
		sendProbation(t, eb, "b")
		eventually(t, "both sides latched", func() bool {
			st := s.Stats()
			return st.A.RTPPacketsRx >= 1 && st.B.RTPPacketsRx >= 1
		})
		rxBefore := s.Stats().A.RTPPacketsRx

		// ~3 timeout periods: B streams audio (MOH), A sends only keep-alives.
		stop := time.Now().Add(3 * timeout)
		for i := 0; time.Now().Before(stop); i++ {
			ka := stunKeepAlive()
			if i%2 == 1 {
				ka = nil // empty UDP keep-alive
			}
			if _, err := ea.Write(ka); err != nil {
				t.Fatal(err)
			}
			if _, err := eb.Write(rtpWith("moh")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-s.Done():
				t.Fatalf("session closed (%v) despite keep-alives from latched source", s.Cause())
			case <-time.After(40 * time.Millisecond):
			}
		}
		if st := s.Stats().A; st.RTPPacketsRx != rxBefore || st.RTPRejected == 0 {
			t.Fatalf("unexpected A stats during keep-alives: %+v (rxBefore=%d)", st, rxBefore)
		}

		// Now A sends nothing while B keeps streaming: watchdog must close with CloseSilence.
		deadline := time.After(3 * time.Second)
		for {
			_, _ = eb.Write(rtpWith("moh"))
			select {
			case <-s.Done():
				if s.Cause() != CloseSilence {
					t.Fatalf("cause = %v, want CloseSilence", s.Cause())
				}
				return
			case <-deadline:
				t.Fatal("silent side was not closed by watchdog")
			case <-time.After(40 * time.Millisecond):
			}
		}
	})

	t.Run("stranger_keepalives_do_not_keep_alive", func(t *testing.T) {
		s := newLooseSession(t, 21530, 21537, timeout)
		s.Start()
		ea := dialSide(t, s, SideA)
		eb := dialSide(t, s, SideB)
		sendProbation(t, ea, "a")
		sendProbation(t, eb, "b")
		eventually(t, "both sides latched", func() bool {
			st := s.Stats()
			return st.A.RTPPacketsRx >= 1 && st.B.RTPPacketsRx >= 1
		})

		// A goes silent; a stranger sends keep-alives to A's port while B streams.
		stranger := dialSide(t, s, SideA)
		deadline := time.After(3 * time.Second)
		for {
			_, _ = stranger.Write(stunKeepAlive())
			_, _ = eb.Write(rtpWith("moh"))
			select {
			case <-s.Done():
				if s.Cause() != CloseSilence {
					t.Fatalf("cause = %v, want CloseSilence", s.Cause())
				}
				return
			case <-deadline:
				t.Fatal("stranger keep-alives kept the session alive")
			case <-time.After(40 * time.Millisecond):
			}
		}
	})
}

func newSDESRigWithTimeout(t *testing.T, base int, timeout time.Duration, log *slog.Logger) *sdesRig {
	t.Helper()
	su := sdesSuites[0]
	p := testPool(base, base+7)
	s, err := AllocateAcross(p, p, SessionConfig{
		Latch:   [2]LatchMode{LatchLoose, LatchLoose},
		Timeout: timeout,
		Log:     log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	r := &sdesRig{s: s, profile: su.profile, salt: su.saltLen, suite: su.suite, seq: 1000}
	r.remote = sdesKey(su.suite, su.saltLen, 0x11)
	r.local = sdesKey(su.suite, su.saltLen, 0x22)
	if err := s.SetSDESRemote(SideA, r.remote); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSDESLocal(SideA, r.local); err != nil {
		t.Fatal(err)
	}
	r.farEnc = farCtx(t, su.profile, r.remote)
	r.farDec = farCtx(t, su.profile, r.local)
	s.Start()
	return r
}

// On an SDES side, keep-alives from the already-latched source refresh the
// watchdog without being forwarded, counted as SRTP drops, or logging a WARN;
// keep-alives before latching, keep-alives from another source, and forged
// SRTP packets from the latched source do not.
func TestSDESKeepAliveFromLatchedSourceDefersSilenceTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond

	t.Run("latched_keepalives_keep_alive_then_forged_srtp_does_not", func(t *testing.T) {
		log := &capLog{}
		r := newSDESRigWithTimeout(t, 21540, timeout, slog.New(log))
		sa := dialSide(t, r.s, SideA)
		sb := dialSide(t, r.s, SideB)
		latchPlainB(t, r.s, sb)

		// Latch SDES side A with one genuine authenticated SRTP packet.
		if _, err := sa.Write(r.srtpPacket(t, "hello")); err != nil {
			t.Fatal(err)
		}
		if p, got := readOne(sb, time.Second); !got || payloadOf(t, p) != "hello" {
			t.Fatalf("initial SRTP packet not forwarded: %q %v", p, got)
		}
		eventually(t, "sdes A latched", func() bool { return r.s.Stats().A.RTPPacketsRx == 1 })

		// ~3 timeout periods: B sends plain RTP, A sends only STUN/empty keep-alives.
		stop := time.Now().Add(3 * timeout)
		for i := 0; time.Now().Before(stop); i++ {
			ka := stunKeepAlive()
			if i%2 == 1 {
				ka = nil
			}
			if _, err := sa.Write(ka); err != nil {
				t.Fatal(err)
			}
			if _, err := sb.Write(rtpWith("moh")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-r.s.Done():
				t.Fatalf("SDES session closed (%v) despite latched keep-alives", r.s.Cause())
			case <-time.After(40 * time.Millisecond):
			}
		}
		st := r.s.Stats().A
		if st.RTPPacketsRx != 1 || st.RTPRejected == 0 || st.SRTPRxDrops != 0 {
			t.Fatalf("unexpected SDES A stats: %+v", st)
		}
		if recs := log.find(msgRejected); len(recs) != 0 {
			t.Fatalf("SDES latched keep-alives logged WARN: %+v", recs)
		}

		// Now A sends only forged SRTP packets (valid RTP header, bad auth tag):
		// they pass the sanity gate, fail SRTP auth, and must NOT keep the session alive.
		deadline := time.After(3 * time.Second)
		for {
			_, _ = sa.Write(r.rtpPacket("forged"))
			_, _ = sb.Write(rtpWith("moh"))
			select {
			case <-r.s.Done():
				if r.s.Cause() != CloseSilence {
					t.Fatalf("cause = %v, want CloseSilence", r.s.Cause())
				}
				if r.s.Stats().A.SRTPRxDrops == 0 {
					t.Fatal("forged SRTP packets were not counted in SRTPRxDrops")
				}
				return
			case <-deadline:
				t.Fatal("forged SRTP packets from latched source kept SDES session alive")
			case <-time.After(40 * time.Millisecond):
			}
		}
	})

	t.Run("unlatched_keepalives_do_not_keep_alive", func(t *testing.T) {
		r := newSDESRigWithTimeout(t, 21550, timeout, nil)
		sa := dialSide(t, r.s, SideA)
		sb := dialSide(t, r.s, SideB)
		latchPlainB(t, r.s, sb)

		// SideA never authenticated, so it is not latched: keep-alives must not keep it alive.
		deadline := time.After(3 * time.Second)
		for {
			_, _ = sa.Write(stunKeepAlive())
			_, _ = sb.Write(rtpWith("moh"))
			select {
			case <-r.s.Done():
				if r.s.Cause() != CloseSilence {
					t.Fatalf("cause = %v, want CloseSilence", r.s.Cause())
				}
				return
			case <-deadline:
				t.Fatal("unlatched keep-alives kept SDES session alive")
			case <-time.After(40 * time.Millisecond):
			}
		}
	})

	t.Run("stranger_keepalives_do_not_keep_alive", func(t *testing.T) {
		r := newSDESRigWithTimeout(t, 21560, timeout, nil)
		sa := dialSide(t, r.s, SideA)
		sb := dialSide(t, r.s, SideB)
		latchPlainB(t, r.s, sb)

		// Latch SideA with an authenticated SRTP packet, then stop sending from sa.
		if _, err := sa.Write(r.srtpPacket(t, "hello")); err != nil {
			t.Fatal(err)
		}
		eventually(t, "sdes A latched", func() bool { return r.s.Stats().A.RTPPacketsRx == 1 })

		stranger := dialSide(t, r.s, SideA)
		deadline := time.After(3 * time.Second)
		for {
			_, _ = stranger.Write(stunKeepAlive())
			_, _ = sb.Write(rtpWith("moh"))
			select {
			case <-r.s.Done():
				if r.s.Cause() != CloseSilence {
					t.Fatalf("cause = %v, want CloseSilence", r.s.Cause())
				}
				return
			case <-deadline:
				t.Fatal("stranger keep-alives kept SDES session alive")
			case <-time.After(40 * time.Millisecond):
			}
		}
	})
}

// establishVerifiedBrowserCall sets up a WebRTCSession with a verified browser
// fingerprint and a configurable silence timeout.
func establishVerifiedBrowserCall(t *testing.T, pubLo, pubHi, privLo, privHi int, timeout time.Duration, log *slog.Logger) (*auditBrowserCall, *net.UDPAddr) {
	t.Helper()
	pub := testPlanePool(t, "public", pubLo, pubHi)
	priv := testPlanePool(t, "private", privLo, privHi)
	id, err := ProcessDTLSIdentity()
	if err != nil {
		t.Fatal(err)
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelError
	browser, err := ice.NewAgentWithOptions(
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4}),
		ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeHost}),
		ice.WithIncludeLoopback(),
		ice.WithLoggerFactory(lf),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = browser.Close() })
	bUfrag, bPwd, err := browser.GetLocalUserCredentials()
	if err != nil {
		t.Fatal(err)
	}
	browserCert, err := selfSignedForTest()
	if err != nil {
		t.Fatal(err)
	}
	leg, err := NewWebRTCLeg(pub, WebRTCLegConfig{
		AdvertisedIP:           netip.MustParseAddr("127.0.0.1"),
		RemoteUfrag:            bUfrag,
		RemotePwd:              bPwd,
		RemoteSetup:            "actpass",
		Identity:               id,
		RemoteFingerprintHash:  "sha-256",
		RemoteFingerprintValue: fingerprintOf(browserCert),
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewWebRTCSession(leg, priv, WebRTCSessionConfig{
		PrivateLatch: LatchStrict,
		Timeout:      timeout,
		Log:          log,
	})
	if err != nil {
		_ = leg.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	fsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsConn.Close() })
	sess.SetPrivateRemote(auditAddrPort(fsConn))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	leg.Start(ctx, 15*time.Second)

	lUfrag, lPwd := leg.LocalCredentials()
	cand, err := ice.NewCandidateHost(&ice.CandidateHostConfig{
		Network: "udp", Address: "127.0.0.1", Port: leg.Port(), Component: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := browser.AddRemoteCandidate(cand); err != nil {
		t.Fatal(err)
	}
	if err := browser.OnCandidate(func(ice.Candidate) {}); err != nil {
		t.Fatal(err)
	}
	if err := browser.GatherCandidates(); err != nil {
		t.Fatal(err)
	}
	browserConn, err := browser.Dial(ctx, lUfrag, lPwd)
	if err != nil {
		t.Fatalf("browser ICE dial: %v", err)
	}
	t.Cleanup(func() { _ = browserConn.Close() })

	bDemux := newDemux(browserConn)
	t.Cleanup(func() { _ = bDemux.Close() })
	bDTLS, err := dtls.ClientWithOptions(bDemux.dtls, bDemux.dtls.RemoteAddr(),
		dtls.WithCertificates(browserCert),
		dtls.WithSRTPProtectionProfiles(dtls.SRTP_AES128_CM_HMAC_SHA1_80),
		dtls.WithInsecureSkipVerify(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	hs := make(chan error, 1)
	go func() { hs <- bDTLS.HandshakeContext(ctx) }()
	if err := sess.Start(ctx); err != nil {
		t.Fatalf("session start: %v", err)
	}
	if err := <-hs; err != nil {
		t.Fatalf("browser DTLS handshake: %v", err)
	}
	st, ok := bDTLS.ConnectionState()
	if !ok {
		t.Fatal("browser has no DTLS state")
	}
	profile, _ := srtpProfileFor(dtls.SRTP_AES128_CM_HMAC_SHA1_80)
	keyLen, _ := profile.KeyLen()
	saltLen, _ := profile.SaltLen()
	m, err := st.ExportKeyingMaterial(srtpExporterLabel, nil, keyLen*2+saltLen*2)
	if err != nil {
		t.Fatal(err)
	}
	out, err := newSRTPContextFromKeys(profile, m[:keyLen], m[keyLen*2:keyLen*2+saltLen])
	if err != nil {
		t.Fatal(err)
	}
	in, err := newSRTPContextFromKeys(profile, m[keyLen:keyLen*2], m[keyLen*2+saltLen:])
	if err != nil {
		t.Fatal(err)
	}
	privDst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sess.PrivateRTPPort()}
	return &auditBrowserCall{
		leg: leg, sess: sess, browserConn: browserConn, bDemux: bDemux,
		browserOut: out, browserIn: in, browserCert: browserCert,
		fsConn: fsConn, pub: pub, priv: priv,
	}, privDst
}

// On a WebRTCSession's private side, keep-alives from the latched private
// source refresh SideB's watchdog without forwarding or logging a WARN; when
// the private side goes silent (or only another source sends keep-alives),
// the session closes with CloseSilence.
func TestWebRTCPrivateKeepAliveDefersSilenceTimeout(t *testing.T) {
	const timeout = 400 * time.Millisecond
	log := &capLog{}
	c, privDst := establishVerifiedBrowserCall(t, 21600, 21639, 21640, 21679, timeout, slog.New(log))

	// Before the private side is latched, a keep-alive from fsConn must not refresh lastRx[SideB].
	before := c.sess.lastRx[SideB].Load()
	if _, err := c.fsConn.WriteToUDP(stunKeepAlive(), privDst); err != nil {
		t.Fatal(err)
	}
	eventually(t, "unlatched private keep-alive counted", func() bool { return c.sess.Stats().B.RTPRejected >= 1 })
	if got := c.sess.lastRx[SideB].Load(); got != before {
		t.Fatalf("unlatched private keep-alive refreshed lastRx: got %d, want %d", got, before)
	}

	// Latch the private side with one valid RTP packet.
	if _, err := c.fsConn.WriteToUDP(rtpPacket(0, 1, 20), privDst); err != nil {
		t.Fatal(err)
	}
	eventually(t, "private side latched", func() bool { return c.sess.Stats().B.RTPPacketsRx == 1 })

	// Drain that first packet from the browser side so we can verify no
	// keep-alives are forwarded.
	drainBuf := make([]byte, 1500)
	_ = c.bDemux.srtp.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.bDemux.srtp.Read(drainBuf); err != nil {
		t.Fatalf("browser did not receive initial private RTP: %v", err)
	}

	// ~3 timeout periods: browser sends valid SRTP, private side sends only keep-alives.
	rejBefore := c.sess.Stats().B.RTPRejected
	var seq uint16 = 1
	stop := time.Now().Add(3 * timeout)
	for i := 0; time.Now().Before(stop); i++ {
		raw := rtpPacket(0, seq, 20)
		seq++
		pkt := make([]byte, len(raw), len(raw)+srtpMaxOverhead)
		copy(pkt, raw)
		enc, ok := c.browserOut.protectRTPInto(pkt, pkt)
		if !ok {
			t.Fatal("protectRTPInto failed")
		}
		if _, err := c.bDemux.srtp.Write(enc); err != nil {
			t.Fatal(err)
		}
		ka := stunKeepAlive()
		if i%2 == 1 {
			ka = nil
		}
		if _, err := c.fsConn.WriteToUDP(ka, privDst); err != nil {
			t.Fatal(err)
		}
		select {
		case <-c.sess.Done():
			t.Fatalf("WebRTCSession closed (%v) despite private-side keep-alives", c.sess.Cause())
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Verify keep-alives were counted, not forwarded, and produced no WARN.
	st := c.sess.Stats().B
	if st.RTPPacketsRx != 1 || st.RTPRejected <= rejBefore {
		t.Fatalf("unexpected private stats during keep-alives: %+v (rejBefore=%d)", st, rejBefore)
	}
	if recs := log.find(msgRejected); len(recs) != 0 {
		t.Fatalf("WebRTC private keep-alives logged WARN: %+v", recs)
	}
	_ = c.bDemux.srtp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := c.bDemux.srtp.Read(drainBuf); err == nil {
		t.Fatalf("browser received %d bytes from private keep-alives", n)
	}

	// Now the private side stops sending, and a different port on 127.0.0.1
	// sends keep-alives instead while the browser keeps streaming: the
	// session must close with CloseSilence.
	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()

	deadline := time.After(3 * time.Second)
	for {
		raw := rtpPacket(0, seq, 20)
		seq++
		pkt := make([]byte, len(raw), len(raw)+srtpMaxOverhead)
		copy(pkt, raw)
		if enc, ok := c.browserOut.protectRTPInto(pkt, pkt); ok {
			_, _ = c.bDemux.srtp.Write(enc)
		}
		_, _ = stranger.WriteToUDP(stunKeepAlive(), privDst)
		select {
		case <-c.sess.Done():
			if c.sess.Cause() != CloseSilence {
				t.Fatalf("cause = %v, want CloseSilence", c.sess.Cause())
			}
			return
		case <-deadline:
			t.Fatal("stranger keep-alives kept WebRTCSession alive")
		case <-time.After(50 * time.Millisecond):
		}
	}
}
