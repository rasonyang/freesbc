package media

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// WebRTCSession is the media half of a browser call: a WebRTC leg on the
// public side and a plain RTP/RTCP port pair on the private side, relaying
// audio between them without decoding a single sample.
//
//	Browser ──SRTP/SRTCP (muxed, one socket)──▶ WebRTCLeg
//	                                              │ decrypt
//	                                              ▼
//	                                          plain RTP ──▶ FreeSWITCH
//
// and the reverse. The session owns both directions' goroutines and releases
// every socket and port reservation in Close.
//
// It is a separate type from Session: the public side here is one muxed
// socket driven by ICE and DTLS, which shares nothing with Session's
// symmetric four-socket shape.
type WebRTCSession struct {
	leg      *WebRTCLeg
	priv     *portPair
	privPool *PlanePool

	// Private-side latches, as on Session. The public side needs none: ICE
	// already fixed the peer, and SRTP authenticates every packet.
	privRTP  *latch
	privRTCP *latch

	timeout time.Duration
	// lastRx is per sending side, as on Session: SideA is the browser,
	// SideB FreeSWITCH.
	lastRx   [2]atomic.Int64
	counters counters

	log *slog.Logger // nil = the default logger
	rep latchReporter

	done  chan struct{}
	cause atomic.Int32
	// state is allocated → running → closed (see session.go). Start claims
	// allocated→running, so only the first caller launches the relays.
	state atomic.Int32
}

var errWebRTCSessionClosed = errors.New("media: webrtc session closed before establishment")

// WebRTCSessionConfig configures one browser call's media.
type WebRTCSessionConfig struct {
	// PrivateLatch is the latching mode for the FreeSWITCH side.
	PrivateLatch LatchMode
	// Timeout tears the session down after this much media silence.
	Timeout time.Duration
	// Log receives relay-level errors; nil uses the default logger.
	Log *slog.Logger
	// PublicPlane names the browser side in latch logs; empty means "a".
	// The private side is named by its pool.
	PublicPlane string
}

// NewWebRTCSession pairs an already-allocated WebRTC leg with a freshly
// allocated private RTP port pair. The leg's handshake may still be in
// flight — Start waits for it.
//
// On error the private pair is released; the caller still owns the leg
// (it holds the port and credentials that already went out in SDP).
func NewWebRTCSession(leg *WebRTCLeg, privPool *PlanePool, cfg WebRTCSessionConfig) (*WebRTCSession, error) {
	par := privPool.params() // once: one allocation, one snapshot
	priv, err := privPool.allocatePairWith(par)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = par.Timeout
	}
	s := &WebRTCSession{
		leg:      leg,
		priv:     priv,
		privPool: privPool,
		timeout:  timeout,
		log:      cfg.Log,
		done:     make(chan struct{}),
	}
	if leg != nil {
		leg.setICEFailedHandler(func() { _ = s.closeWith(CloseICEFailed) })
	}
	s.privRTP, s.privRTCP = newLatchPair(cfg.PrivateLatch, par.AllowLoopback, DestPolicy{})
	s.rep = newLatchReporter(cfg.Log, &s.counters, [2]string{cfg.PublicPlane, privPool.name}, [2]*planeBudget{nil, &privPool.rejectBudget})
	return s, nil
}

// PrivateRTPPort is the FreeSWITCH-facing RTP port (RTCP is +1). The
// signaling plane writes it into the SDP it sends upstream.
func (s *WebRTCSession) PrivateRTPPort() int { return s.priv.RTPPort() }

// PublicPort is the browser-facing port (the WebRTC leg's socket).
func (s *WebRTCSession) PublicPort() int { return s.leg.Port() }

// SendTarget is where one side's RTP is sent right now. The private side is
// Session.SendTarget; the browser's is the address ICE selected last
// (WebRTCLeg.RemoteAddr). Valid to call after the session closed.
func (s *WebRTCSession) SendTarget(side Side) netip.AddrPort {
	if side == SideA {
		return s.leg.RemoteAddr()
	}
	return s.privRTP.dest()
}

// Leg exposes the WebRTC leg so the signaling plane can read its ICE
// credentials, DTLS role and readiness.
func (s *WebRTCSession) Leg() *WebRTCLeg { return s.leg }

// SetPrivateRemote seeds the private side with the media address
// FreeSWITCH signalled, so audio flows toward it before its first packet
// arrives (see latch.seed).
func (s *WebRTCSession) SetPrivateRemote(addr netip.AddrPort) {
	seedPair(s.privRTP, s.privRTCP, addr)
}

// RelatchPrivate re-arms the private side's latches to addr, for an
// authorised change of FreeSWITCH's media address signalled in SDP (a
// re-INVITE, or an answer from another fork); see relatchPair.
func (s *WebRTCSession) RelatchPrivate(addr netip.AddrPort) {
	relatchPair(s.privRTP, s.privRTCP, addr)
}

// Done is closed when the session ends (Close or silence timeout).
func (s *WebRTCSession) Done() <-chan struct{} { return s.done }

// Stats returns the session's packet counters.
func (s *WebRTCSession) Stats() Stats { return s.counters.snapshot() }

// Start waits for the WebRTC leg to finish ICE and DTLS, then launches the
// relay. It returns the leg's establishment error if the handshake failed,
// in which case the session is already closed.
//
// Calling it more than once is a no-op after the first; after Close it
// reports errWebRTCSessionClosed.
func (s *WebRTCSession) Start(ctx context.Context) error {
	if !s.state.CompareAndSwap(sessAllocated, sessRunning) {
		if s.state.Load() == sessClosed {
			return errWebRTCSessionClosed
		}
		return nil // already started
	}
	return s.start(ctx)
}

func (s *WebRTCSession) start(ctx context.Context) error {
	select {
	case <-s.leg.Ready():
	case <-ctx.Done():
		_ = s.Fail()
		return ctx.Err()
	case <-s.done:
		// Torn down before the handshake finished. Returning nil would read
		// as "the media leg is up", and the caller would go on to use
		// contexts that do not exist.
		return errWebRTCSessionClosed
	}
	if err := s.leg.Err(); err != nil {
		_ = s.Fail()
		return err
	}
	in, out, err := s.leg.SRTPContexts()
	if err != nil {
		_ = s.Fail()
		return err
	}
	conn, err := s.leg.Conn()
	if err != nil {
		_ = s.Fail()
		return err
	}
	now := time.Now().UnixNano()
	s.lastRx[SideA].Store(now)
	s.lastRx[SideB].Store(now)
	go s.publicToPrivate(conn, in)
	go s.privateToPublic(conn, out, true)
	go s.privateToPublic(conn, out, false)
	go watchdog(s.timeout, &s.lastRx, s.done, func() error { return s.closeWith(CloseSilence) })
	return nil
}

// publicToPrivate reads the browser's muxed SRTP/SRTCP flow, authenticates
// and decrypts each packet, and forwards the plaintext to FreeSWITCH.
//
// A packet that fails authentication is dropped and — importantly — does
// NOT refresh the silence watchdog: only a packet proven genuine counts as
// media activity, so an attacker who can reach the socket cannot keep a
// dead call alive with garbage.
//
// Nothing is relayed, in either direction, while the leg's DTLS peer has
// not been matched against the signalled fingerprint (mediaVerified):
// authenticating SRTP only proves the packet came from whoever finished
// the handshake, not that it is the browser signaling agreed on.
func (s *WebRTCSession) publicToPrivate(conn net.Conn, in *SRTPContext) {
	defer recoverRelayPanic(s.log, func() error { return s.closeWith(CloseFault) })
	buf := make([]byte, relayBufSize)
	for {
		// The demultiplexer never queues more than maxPacketSize bytes.
		n, err := conn.Read(buf[:maxPacketSize])
		if err != nil {
			return // leg closed
		}
		if !s.leg.mediaVerified() {
			continue // fingerprint not (yet) verified: fail closed
		}
		pkt := buf[:n]
		rtcp := isRTCP(pkt)
		var ok bool
		if rtcp {
			pkt, ok = in.unprotectRTCPInto(pkt, pkt)
		} else {
			pkt, ok = in.unprotectRTPInto(pkt, pkt)
		}
		if !ok {
			continue // bad auth tag or replay: fail closed, call stays up
		}
		s.lastRx[SideA].Store(time.Now().UnixNano())
		s.counters.recordRx(SideA, !rtcp, len(pkt))

		sock, lat := s.priv.RTP, s.privRTP
		if rtcp {
			sock, lat = s.priv.RTCP, s.privRTCP
		}
		dst := lat.dest()
		if !dst.IsValid() {
			// FreeSWITCH has neither signalled an address nor sent a packet;
			// media starts flowing as soon as its first packet latches.
			continue
		}
		if w, err := sock.WriteToUDPAddrPort(pkt, dst); err == nil {
			s.counters.recordTx(SideB, !rtcp, w)
		}
	}
}

// privateToPublic reads one of the private sockets, gates it through the
// latch, encrypts, and writes to the browser.
func (s *WebRTCSession) privateToPublic(conn net.Conn, out *SRTPContext, rtpKind bool) {
	defer recoverRelayPanic(s.log, func() error { return s.closeWith(CloseFault) })
	sock, lat := s.priv.RTP, s.privRTP
	if !rtpKind {
		sock, lat = s.priv.RTCP, s.privRTCP
	}
	buf := make([]byte, relayBufSize)
	for {
		n, src, err := sock.ReadFromUDPAddrPort(buf[:maxPacketSize+1])
		if err != nil {
			return // socket closed (session teardown)
		}
		if n > maxPacketSize {
			continue // oversize: forwarding it would forward a truncation
		}
		now := time.Now()
		v := lat.decide(src, buf[:n], now, false)
		if !s.rep.observe(SideB, rtpKind, src, v) {
			if v.own && s.leg.mediaVerified() {
				s.lastRx[SideB].Store(now.UnixNano())
			}
			continue // not RTP/RTCP, pre-latch source mismatch, or post-latch hijack
		}
		if !s.leg.mediaVerified() {
			// Never send media to an unverified DTLS peer. Latching the
			// private side above is harmless: it is FreeSWITCH, on the
			// trusted plane, and only tells the reverse direction where
			// to send once the browser is verified.
			continue
		}
		pkt := buf[:n]
		rtcp := !rtpKind
		s.lastRx[SideB].Store(now.UnixNano())
		s.counters.recordRx(SideB, !rtcp, n)

		// In place: buf has room for the SRTP overhead.
		var ok bool
		if rtcp {
			pkt, ok = out.protectRTCPInto(pkt, pkt)
		} else {
			pkt, ok = out.protectRTPInto(pkt, pkt)
		}
		if !ok {
			continue
		}
		if w, err := conn.Write(pkt); err == nil {
			s.counters.recordTx(SideA, !rtcp, w)
		}
	}
}

// Cause says why the session closed; CloseNone until Done is closed.
func (s *WebRTCSession) Cause() CloseCause { return CloseCause(s.cause.Load()) }

// Fail closes the session because its browser leg is unusable: it never
// established, or its peer could not be verified. Like Close otherwise.
func (s *WebRTCSession) Fail() error { return s.closeWith(CloseLegFailed) }

// Close tears the session down: both relay directions stop, the WebRTC leg
// closes, and the private pair returns to its pool. Idempotent and safe from
// any goroutine.
func (s *WebRTCSession) Close() error { return s.closeWith(CloseRequested) }

// closeWith is Close recording why, before Done fires.
func (s *WebRTCSession) closeWith(c CloseCause) error {
	if s.state.Swap(sessClosed) == sessClosed {
		return nil
	}
	s.cause.Store(int32(c))
	close(s.done)
	s.priv.Close()
	s.privPool.release(s.priv.RTPPort())
	_ = s.leg.Close()
	return nil
}
