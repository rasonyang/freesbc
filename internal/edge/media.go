package edge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/media"
	fsip "github.com/freesbc/freesbc/internal/sip"
	"github.com/freesbc/freesbc/internal/sip/sdp"
)

// mediaSession is one call's anchored media. Exactly one of rtp and webrtc
// is set: a plain SIP phone gets an RTP↔RTP relay, a browser gets a
// DTLS-SRTP leg on the public side.
//
// The two are kept as distinct types rather than hidden behind one
// interface because their packet paths genuinely differ — four sockets
// with symmetric latching versus one ICE-muxed socket — and an interface
// wide enough to cover both would have to expose that difference anyway.
// What they DO share is this wrapper's lifecycle contract, which is the
// part the signaling plane actually depends on.
type mediaSession struct {
	rtp    *media.Session
	webrtc *media.WebRTCSession
	// sdes is the SDES-SRTP state of the public leg of a plain-RTP session
	// (sdes.go); nil when the leg's policy is off.
	sdes *sdesLeg

	// publicPort and privatePort are what the two SDP bodies advertise.
	publicPort  int
	privatePort int

	// mu guards codecs and applied, which the INVITE path, re-INVITEs from
	// either side and the logs all touch.
	mu sync.Mutex
	// codecs is the list negotiated for this call, for logs and metrics.
	codecs []sdp.Codec
	// applied is the media address each side was last pointed at from
	// signaling, indexed by plane. It is what tells an answer or re-offer
	// that MOVES a side's media (which re-arms the latch) from one that
	// restates it (which must not: re-latching mid-call drops audio).
	applied [2]netip.AddrPort

	closeOnce sync.Once
}

// negotiated is the codec list currently agreed for the call.
func (m *mediaSession) negotiated() []sdp.Codec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.codecs
}

// setNegotiated records a newly agreed codec list.
func (m *mediaSession) setNegotiated(cs []sdp.Codec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codecs = cs
}

// seedApplied records the address a side was seeded with at allocation.
func (m *mediaSession) seedApplied(p plane, addr netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applied[p] = addr
}

// Close releases every socket, port reservation and relay goroutine.
// Idempotent.
func (m *mediaSession) Close() error {
	m.closeOnce.Do(func() {
		if m.rtp != nil {
			_ = m.rtp.Close()
		}
		if m.webrtc != nil {
			_ = m.webrtc.Close()
		}
	})
	return nil
}

// Done is closed when the media session ends — including by its own
// silence watchdog, which is how a call whose signaling was lost still
// gets reclaimed.
func (m *mediaSession) Done() <-chan struct{} {
	if m.webrtc != nil {
		return m.webrtc.Done()
	}
	return m.rtp.Done()
}

// Stats returns the session's packet counters.
func (m *mediaSession) Stats() media.Stats {
	if m.webrtc != nil {
		return m.webrtc.Stats()
	}
	return m.rtp.Stats()
}

// Cause says why the session closed (media.CloseNone while it is open).
func (m *mediaSession) Cause() media.CloseCause {
	if m.webrtc != nil {
		return m.webrtc.Cause()
	}
	return m.rtp.Cause()
}

// IsWebRTC reports whether the public leg is a browser leg.
func (m *mediaSession) IsWebRTC() bool { return m.webrtc != nil }

// rtpLeg returns the plain RTP↔RTP relay behind this session. It fails
// when the session is a browser leg instead, so a caller whose correctness
// rests on "this leg is never WebRTC" states that invariant and has it
// checked rather than dereferencing a nil.
func (m *mediaSession) rtpLeg() (*media.Session, error) {
	if m.rtp == nil {
		return nil, errors.New("proxy: expected a plain RTP session, got a WebRTC leg")
	}
	return m.rtp, nil
}

// offerResult is what buildUpstreamOffer produces: the SDP to send on and
// the dialog it belongs to.
type offerResult struct {
	// dialog owns the media session this offer allocated, the o= identity
	// its bodies are built with and the answer already sent. The offer
	// result itself is per-exchange; the dialog outlives it.
	dialog *dialog

	sdp []byte
	// offer is the parsed offer this exchange is answering — the public
	// client's for an outbound call, FreeSWITCH's for an inbound one. It
	// is retained so the answer can be built with the same media-section
	// count (RFC 3264 §6) and intersected against the right codec list.
	offer *sdp.Session
}

var (
	// errNoUsableCodec maps to 488: the two sides share no codec and
	// FreeSBC does not transcode.
	errNoUsableCodec = errors.New("proxy: no usable codec in common")
	// errRenumbered maps to 488 as well: an answerer that renumbered a
	// payload type would need every RTP packet's PT byte rewritten, which
	// is transcoding-adjacent work this phase does not do.
	errRenumbered = errors.New("proxy: answer renumbered a payload type")
)

// negotiateError maps an sdp.Negotiate failure onto the proxy's own two
// sentinels, which rejectMedia turns into a 488.
func negotiateError(err error) error {
	if errors.Is(err, sdp.ErrRenumbered) {
		return fmt.Errorf("%w: %v", errRenumbered, err)
	}
	return fmt.Errorf("%w: %v", errNoUsableCodec, err)
}

// buildUpstreamOffer takes a public client's offer and produces the plain
// RTP offer FreeSWITCH will see, allocating the media session behind it.
//
// The upstream body is CONSTRUCTED, never derived: nothing is copied from
// the public offer except the negotiated codec list. That is what makes
// "do not pass browser ICE candidates to FreeSWITCH" and "FreeSWITCH never
// learns the public endpoint's address" structural properties rather than
// a list of attributes someone remembered to strip.
//
// src is the IP the client's INVITE came from (see allocateRTP).
func (s *Server) buildUpstreamOffer(ctx context.Context, d *dialog, offerBody []byte, src netip.Addr) (*offerResult, error) {
	offer, err := s.parseSDP(offerBody)
	if err != nil {
		return nil, fmt.Errorf("proxy: public offer: %w", err)
	}
	codecs := filterCodecs(offer.Audio.Codecs)
	if !sdp.HasMedia(codecs) {
		return nil, fmt.Errorf("%w: client offered %s", errNoUsableCodec, sdp.Describe(offer.Audio.Codecs))
	}

	if !d.open() {
		return nil, errShuttingDown
	}
	var sess *mediaSession
	if offer.Audio.WebRTC() {
		if !s.webrtcEnabled {
			return nil, errors.New("proxy: a WebRTC offer arrived but WebRTC is not enabled")
		}
		if err := requireRTCPMux(offer); err != nil {
			return nil, err
		}
		sess, err = s.allocateWebRTC(ctx, offer, s.log.With("sip_call_id", d.callID))
	} else {
		sess, err = s.allocateRTP(offer, src, d.publicSRTP(), d.carrierName() == "", s.log.With("sip_call_id", d.callID))
	}
	if err != nil {
		return nil, err
	}
	sess.codecs = codecs
	// From here the session belongs to the dialog: every failure below
	// leaves it to the dialog's own end(), which is the single teardown.
	if err := d.attach(sess); err != nil {
		return nil, err
	}
	// The public side's offer must fit the leg's SRTP policy (a plain offer
	// under "required", an SAVP offer with no usable key) before anything
	// is sent upstream; the keys themselves are committed with the answer.
	if sess.sdes != nil {
		if _, err := sess.planAnswer(offer.Audio); err != nil {
			return nil, err
		}
	}

	// A fresh session identity: the upstream body is FreeSBC's own offer,
	// not a relay of the client's, so it must not reuse the client's o=
	// line (which would leak the client's session id and, in some stacks,
	// its address).
	id, version := d.nextOrigin(planePrivate)
	body, err := sdp.Build{
		Address:        s.topo.privateMediaIP,
		Port:           sess.privatePort,
		Codecs:         codecs,
		Direction:      offer.Audio.Direction,
		SessionID:      id,
		SessionVersion: version,
	}.Marshal()
	if err != nil {
		return nil, fmt.Errorf("proxy: build upstream offer: %w", err)
	}
	return &offerResult{dialog: d, sdp: body, offer: offer}, nil
}

// allocateRTP builds the RTP↔RTP session for a plain SIP phone: side A in
// the public plane, side B in the private one.
//
// With the shared socket (single-IP layout) both pools bind one address over
// the one range, so a call takes two pairs from it and each pool's sweep moves
// on past a port the other holds; sessionLimit counts half the range so
// overload is refused before ports run out.
//
// src is the IP the phone's SIP came from; pin (a registered client, not a
// carrier) sends its early media to src rather than to the address its SDP
// names.
func (s *Server) allocateRTP(offer *sdp.Session, src netip.Addr, pol srtpPolicy, pin bool, log *slog.Logger) (*mediaSession, error) {
	if pol == srtpImpossible {
		return nil, errSDESInsecure
	}
	sess, err := media.AllocateAcross(s.pubPool, s.privPool, media.SessionConfig{
		// Loose latching on the PUBLIC leg (media.LatchLoose, the config
		// name for "symmetric RTP"): a phone behind a hard NAT cannot be
		// trusted to signal the source address its RTP actually comes from
		// — some put an unroutable fake IP in c=/Via and send from the
		// NATed one — so a source signalling never named is still
		// accepted and fixes the send-destination. It is only a fallback,
		// though: a later packet from the exact SDP address, or from the
		// IP the phone's SIP came from, takes the latch back from whoever
		// sent first (media.latchRank, P2-EDG-001). The PRIVATE leg stays
		// strict: FreeSWITCH's signalled address over wg0 is trustworthy,
		// and strict mode already tolerates a NAT-rewritten port.
		Latch: [2]media.LatchMode{media.LatchLoose, media.LatchStrict},
		Log:   log,
	})
	if err != nil {
		return nil, err
	}
	sess.SetSignallingSource(media.SideA, src)
	// A registered client's media goes to the IP its signalling came from,
	// at its SDP port; a carrier keeps its SDP address, minus the classes
	// the public plane refuses (media.DestPolicy).
	sess.PinSeedToSignallingSource(media.SideA, pin)
	// Seed the public side from the client's own offer so audio can flow
	// toward it immediately; its first packet still corrects the port
	// (symmetric RTP through NAT).
	remote := netip.AddrPortFrom(offer.Audio.Address, uint16(offer.Audio.Port))
	sess.SetRemote(media.SideA, remote)
	if offer.Audio.RTCPPort > 0 {
		sess.SetRTCPRemote(media.SideA, netip.AddrPortFrom(offer.Audio.Address, uint16(offer.Audio.RTCPPort)))
	}
	ms := &mediaSession{
		rtp:         sess,
		publicPort:  sess.RTPPort(media.SideA),
		privatePort: sess.RTPPort(media.SideB),
		sdes:        newSDESLeg(pol),
	}
	ms.seedApplied(planePublic, remote)
	return ms, nil
}

// parseSDP parses a body from either side under the edge's address
// policy: a loopback c= is accepted only when one of the SBC's own media
// planes advertises a loopback address (a single-host lab). The media
// pools apply the same policy per plane before sending anything.
func (s *Server) parseSDP(body []byte) (*sdp.Session, error) {
	return sdp.ParseWithOptions(body, sdp.ParseOptions{
		AllowLoopback: s.topo.publicMediaIP.IsLoopback() || s.topo.privateMediaIP.IsLoopback(),
	})
}

// allocateWebRTC builds the browser leg and its private RTP pair, and
// starts ICE/DTLS in the background so the SDP answer can go out
// immediately — the browser cannot begin its connectivity checks until it
// has our ICE credentials, so waiting here would deadlock.
func (s *Server) allocateWebRTC(ctx context.Context, offer *sdp.Session, log *slog.Logger) (*mediaSession, error) {
	a := offer.Audio
	iceDisconnected, iceFailed := s.iceTimeouts()
	cfg := media.WebRTCLegConfig{
		AdvertisedIP:           s.topo.publicMediaIP,
		RemoteUfrag:            a.ICEUfrag,
		RemotePwd:              a.ICEPwd,
		RemoteSetup:            a.Setup,
		Identity:               s.identity,
		ICEDisconnectedTimeout: iceDisconnected,
		ICEFailedTimeout:       iceFailed,
	}
	// The a=fingerprint is checked inside the DTLS handshake, so a peer
	// with the wrong certificate never gets a media path at all.
	if a.Fingerprint != nil {
		cfg.RemoteFingerprintHash = a.Fingerprint.Hash
		cfg.RemoteFingerprintValue = a.Fingerprint.Value
	}
	leg, err := media.NewWebRTCLeg(s.pubPool, cfg)
	if err != nil {
		return nil, err
	}
	sess, err := media.NewWebRTCSession(leg, s.privPool, media.WebRTCSessionConfig{
		PrivateLatch: media.LatchStrict,
		Log:          log,
		PublicPlane:  "public",
	})
	if err != nil {
		_ = leg.Close()
		return nil, err
	}
	// Establishment runs on its own context, not the request's: the
	// INVITE transaction finishes as soon as the answer is sent, long
	// before the browser has finished ICE.
	s.startWebRTC(context.WithoutCancel(ctx), sess, a.Fingerprint)
	return &mediaSession{
		webrtc:      sess,
		publicPort:  sess.PublicPort(),
		privatePort: sess.PrivateRTPPort(),
	}, nil
}

// startWebRTC starts a browser leg's ICE/DTLS establishment (bounded by
// the leg's 30 s default deadline) and, in the background, waits for it:
// on success the relay runs and "webrtc media established" is logged; on
// failure the session is closed, which ends the dialog through its Done
// channel, and the failure is counted. It is the one establishment path
// for both directions of a browser call — the browser's own offer
// (allocateWebRTC) and the browser's answer to FreeSBC's offer
// (startOfferedWebRTC).
//
// fingerprint is the browser's signalled a=fingerprint.
func (s *Server) startWebRTC(ctx context.Context, sess *media.WebRTCSession, fingerprint *sdp.Fingerprint) {
	leg := sess.Leg()
	leg.Start(ctx, 0)
	go func() {
		if err := sess.Start(context.Background()); err != nil {
			s.log.Warn("webrtc leg failed", "err", err)
			s.metrics.WebRTCFailure(err)
			return
		}
		// The a=fingerprint from signaling is the only thing binding the
		// DTLS peer to the call. The handshake already refused a
		// mismatched peer (sess.Start then fails with
		// ErrFingerprintMismatch); this re-check is defence in depth, and
		// the relay carries no media for a leg that was never verified.
		if fingerprint != nil {
			if err := leg.VerifyFingerprint(fingerprint.Hash, fingerprint.Value); err != nil {
				// The message deliberately does not echo either
				// fingerprint: one is attacker-supplied and the other is
				// our own identity.
				s.log.Warn("webrtc peer certificate does not match the signalled fingerprint; tearing down media", "err", err)
				s.metrics.WebRTCFailure(err)
				_ = sess.Fail()
				return
			}
		}
		s.log.Info("webrtc media established",
			"media_session_id", sess.PublicPort(),
			"rtp_public_port", sess.PublicPort(),
			"rtp_private_port", sess.PrivateRTPPort())
	}()
}

// allocateOfferedWebRTC builds the browser leg for a call placed TO a
// browser: an offerer leg on the public pool and its private RTP pair.
// Nothing is started — the browser's ICE credentials, DTLS role and
// fingerprint arrive only in its answer, and startOfferedWebRTC takes it
// from there. Until then the leg has its socket and local credentials,
// which is all the offer needs.
func (s *Server) allocateOfferedWebRTC(log *slog.Logger) (*media.WebRTCSession, error) {
	iceDisconnected, iceFailed := s.iceTimeouts()
	leg, err := media.NewWebRTCLeg(s.pubPool, media.WebRTCLegConfig{
		AdvertisedIP:           s.topo.publicMediaIP,
		Offerer:                true,
		Identity:               s.identity,
		ICEDisconnectedTimeout: iceDisconnected,
		ICEFailedTimeout:       iceFailed,
	})
	if err != nil {
		return nil, err
	}
	sess, err := media.NewWebRTCSession(leg, s.privPool, media.WebRTCSessionConfig{
		PrivateLatch: media.LatchStrict,
		Log:          log,
		PublicPlane:  "public",
	})
	if err != nil {
		_ = leg.Close()
		return nil, err
	}
	return sess, nil
}

// errNotWebRTCAnswer maps to 488 (every negotiateFork error does): a
// browser answered FreeSBC's DTLS-SRTP offer with something else.
var errNotWebRTCAnswer = errors.New("proxy: answer to a WebRTC offer is not a DTLS-SRTP answer with a=rtcp-mux")

// checkOfferedWebRTC validates a browser's answer to FreeSBC's DTLS-SRTP
// offer: it must be a complete WebRTC body (ICE credentials, fingerprint,
// secure profile), with a=rtcp-mux — the leg is one ICE component, so an
// answer that declined the mux FreeSBC offered cannot be served — and a
// DTLS role an answer may take.
func checkOfferedWebRTC(answer *sdp.Session) error {
	a := answer.Audio
	if !a.WebRTC() || !a.RTCPMux {
		return errNotWebRTCAnswer
	}
	switch a.Setup {
	case "", "active", "passive":
		return nil
	}
	return fmt.Errorf("%w: a=setup:%s", errNotWebRTCAnswer, a.Setup)
}

// startOfferedWebRTC hands a browser's answer to the offerer leg and
// starts establishment. The answer's a=setup picks the DTLS role: active
// (what an answerer to actpass normally picks) makes FreeSBC the DTLS
// server, passive makes it the client. A fork restating the remote the
// leg already has is a no-op; one naming a different remote is refused,
// since one leg carries one association.
func (s *Server) startOfferedWebRTC(sess *media.WebRTCSession, answer *sdp.Session) error {
	a := answer.Audio
	r := media.WebRTCRemote{Ufrag: a.ICEUfrag, Pwd: a.ICEPwd, Setup: a.Setup}
	if a.Fingerprint != nil {
		r.FingerprintHash, r.FingerprintValue = a.Fingerprint.Hash, a.Fingerprint.Value
	}
	if err := sess.Leg().SetRemote(r); err != nil {
		return fmt.Errorf("proxy: browser answer: %w", err)
	}
	// Start is a no-op on a leg already started by an earlier answer.
	s.startWebRTC(context.Background(), sess, a.Fingerprint)
	return nil
}

// forkAnswer returns the body the caller is sent with one response of a
// forwarded INVITE, negotiating it the first time the response's fork (its
// To tag) sends a body.
//
// Every fork's answer is its own (RFC 3264 §6): negotiated against the
// ORIGINAL offer — never against a previous fork's agreement, whose narrow
// taste must not cost this one its codecs — built with the fork's own o=
// identity, and restated byte for byte whenever the same fork repeats it.
// Whichever fork's answer was seen last is the one the anchored media
// follows, so a 2xx from a fork that is not the one ringing re-points the
// media to the address it signalled.
//
// A nil body with a nil error means there is nothing to put in the relayed
// response (a body-less provisional).
func (s *Server) forkAnswer(l *inviteLeg, res *sip.Response) ([]byte, error) {
	d := l.dialog()
	f := d.fork(fsip.ToTag(res))
	if l.offerless != nil && res.StatusCode/100 != 2 && !requiresTag(res, "100rel") {
		return nil, nil
	}
	if prev := d.forkAnswer(f); prev != nil {
		// A restated answer (the 200 echoing a body-bearing 183, say): the
		// body this fork already has — re-negotiating would re-latch media
		// under it. An offer whose answer is still owed has no media to
		// follow yet.
		if !d.owedOnFork(f) {
			s.followFork(l, f)
		}
		return prev, nil
	}
	if l.offerless != nil {
		return s.offerlessFork(l, f, res)
	}
	if len(res.Body()) == 0 {
		if res.StatusCode/100 != 2 {
			return nil, nil
		}
		// A body-less 2xx on a fork that never answered. A far end that
		// answered in one early dialog and confirmed in another without
		// restating (the To tag of a 183 and a 200 need not match) means
		// the answer the media already follows.
		if a := d.lastApplied(); a != nil {
			return d.forkAnswer(a), nil
		}
		return nil, errNoAnswer
	}
	return s.negotiateFork(l, f, res.Body())
}

// negotiateFork negotiates one fork's answer, points the media at it and
// builds the caller's body.
func (s *Server) negotiateFork(l *inviteLeg, f *earlyFork, answerBody []byte) ([]byte, error) {
	answer, err := s.parseSDP(answerBody)
	if err != nil {
		return nil, fmt.Errorf("proxy: answer: %w", err)
	}
	if l.callee == calleeUpstream && answer.Audio.SDES() {
		return nil, errSDESSwitch
	}
	offer := l.offer.offer
	agreed, err := sdp.Negotiate(filterCodecs(offer.Audio.Codecs), answer.Audio.Codecs)
	if err != nil {
		return nil, negotiateError(err)
	}
	sess := l.dialog().session()
	// offeredWebRTC is a call FreeSBC offered to a browser as DTLS-SRTP:
	// this answer is the browser's, and it is what starts the leg.
	offeredWebRTC := l.callee == calleeClient && sess.webrtc != nil
	switch {
	case offeredWebRTC:
		if err := checkOfferedWebRTC(answer); err != nil {
			return nil, err
		}
	case l.callee != calleeUpstream:
		// A carrier leg, and a client leg that was not offered WebRTC, is
		// always the plain RTP relay — checked rather than assumed,
		// because reaching into the wrong leg would be a nil dereference
		// on the call path.
		if _, err := sess.rtpLeg(); err != nil {
			return nil, err
		}
	}
	remote := netip.AddrPortFrom(answer.Audio.Address, uint16(answer.Audio.Port))
	var rtcp netip.AddrPort
	if answer.Audio.RTCPPort > 0 {
		rtcp = netip.AddrPortFrom(answer.Audio.Address, uint16(answer.Audio.RTCPPort))
	}

	// The public leg's SRTP. A public callee answered FreeSBC's offer: its
	// answer must select a line that was offered, and the plan is applied
	// when the media follows this fork. A public caller's offer was checked
	// on arrival; its keys are committed now, before the relay can start,
	// and the answer carries FreeSBC's line.
	var cryptoLines []sdp.Crypto
	var forkSDES sdesPlan
	if sess.sdes != nil {
		if l.callee == calleeUpstream {
			plan, err := sess.planAnswer(l.offer.offer.Audio)
			if err != nil {
				return nil, err
			}
			if err := sess.commit(plan); err != nil {
				return nil, err
			}
			cryptoLines = plan.answerLines()
		} else {
			offered, err := sess.answerSet(true)
			if err != nil {
				return nil, err
			}
			if forkSDES, err = sess.checkAnswer(answer.Audio, offered); err != nil {
				return nil, err
			}
		}
	}

	d := l.dialog()
	callerPlane := planePublic
	if l.callee.calleePlane() == planePublic {
		callerPlane = planePrivate
	}
	addr, port := s.anchorFor(sess, callerPlane)
	id, version := d.nextForkOrigin(f)
	build := sdp.Build{
		Address:        addr,
		Port:           port,
		Codecs:         agreed,
		Direction:      answer.Audio.Direction,
		SessionID:      id,
		SessionVersion: version,
		Crypto:         cryptoLines,
	}
	if callerPlane == planePublic && sess.webrtc != nil {
		s.setWebRTCBlock(&build, sess.webrtc.Leg())
	}
	body, err := build.MarshalDeclining(offer)
	if err != nil {
		return nil, err
	}
	if offeredWebRTC {
		if err := s.startOfferedWebRTC(sess.webrtc, answer); err != nil {
			return nil, err
		}
	}
	d.setForkAnswer(f, body, agreed, remote, rtcp)
	d.setForkSDES(f, forkSDES)
	if l.callee.calleePlane() == planePublic && sess.rtp != nil {
		// The answering phone or gateway: rank its media by the address
		// FreeSBC sent the INVITE to, as allocateRTP does for a caller.
		if to, err := netip.ParseAddrPort(l.calleeRemote); err == nil {
			sess.rtp.SetSignallingSource(media.SideA, to.Addr())
		}
	}
	s.followFork(l, f)
	return body, nil
}

// followFork points the callee-facing media side at the address a fork's
// answer signalled, unless it already follows that fork.
func (s *Server) followFork(l *inviteLeg, f *earlyFork) {
	d := l.dialog()
	if d.lastApplied() == f {
		return
	}
	remote, rtcp, codecs := d.forkMedia(f)
	sess := d.session()
	if l.callee.calleePlane() == planePublic && sess.sdes != nil {
		if err := sess.commit(d.forkSDES(f)); err != nil {
			s.log.Warn("SDES keys not applied; the public leg carries no media", "err", err, "sip_call_id", d.callID)
		}
	}
	s.pointMedia(sess, l.callee.calleePlane(), remote, rtcp)
	sess.setNegotiated(codecs)
	d.setApplied(f)
}

// pointMedia arms one side of the session with a media address signalled
// in SDP, and starts the plain RTP relay.
//
// Seeding the latch is what lets the side's first packet be accepted and
// gives the reverse direction a destination. When the side was already
// pointed somewhere else — another fork's answer, a failed gateway, a
// re-offer that moved the far end's port — the latch is re-armed first:
// once latched, an unsolicited packet cannot move it, and neither can a
// plain seed, so an authorised change of address has to say so. An answer
// that restates the address the side already follows leaves the latch
// alone.
func (s *Server) pointMedia(sess *mediaSession, p plane, remote, rtcp netip.AddrPort) {
	sess.mu.Lock()
	prev := sess.applied[p]
	sess.applied[p] = remote
	sess.mu.Unlock()
	moved := prev.IsValid() && prev != remote

	if sess.webrtc != nil {
		// The browser side is ICE's business, not SDP's; only the private
		// side follows signaling.
		if p == planePrivate {
			if moved {
				sess.webrtc.RelatchPrivate(remote)
			}
			sess.webrtc.SetPrivateRemote(remote)
		}
		return
	}
	side := media.SideB
	if p == planePublic {
		side = media.SideA
	}
	if moved {
		sess.rtp.Relatch(side, remote)
	}
	sess.rtp.SetRemote(side, remote)
	if rtcp.IsValid() {
		sess.rtp.SetRTCPRemote(side, rtcp)
	}
	// Start is idempotent: the first anchored answer starts the relay, and
	// every later one (another fork, another gateway) is a no-op.
	sess.rtp.Start()
}

// buildPublicOffer is the mirror of buildUpstreamOffer for a call coming
// FROM FreeSWITCH: the private body is the offer, and the client sees a
// constructed public one.
//
// toBrowser selects the public leg's shape. A UDP phone gets a plain RTP↔RTP relay and an RTP/AVP offer. A client
// registered over ws or wss is a browser, which accepts only DTLS-SRTP: it
// gets an offerer WebRTC leg on the public pool and an offer with the
// browser-facing block — UDP/TLS/RTP/SAVPF, a=ice-lite, one host
// candidate at the public media address, FreeSBC's a=fingerprint,
// a=rtcp-mux and a=setup:actpass. That leg is allocated here, so the offer
// carries its local credentials and socket, but it starts only when the
// browser's answer arrives (negotiateFork → startOfferedWebRTC). The
// caller must not ask for a browser leg while WebRTC is not enabled:
// there is no DTLS identity to offer (inviteToClient refuses with 488).
//
// src is the IP the public caller's INVITE came from when this builds the
// offer for an offerless INVITE from it, else the zero Addr: a public
// callee's address is recorded with each fork's answer (negotiateFork).
// The public side is pinned to it when the party is a client, not a carrier.
func (s *Server) buildPublicOffer(d *dialog, offerBody []byte, toBrowser bool, src netip.Addr) (*offerResult, error) {
	offer, err := s.parseSDP(offerBody)
	if err != nil {
		return nil, fmt.Errorf("proxy: upstream offer: %w", err)
	}
	if offer.Audio.SDES() {
		return nil, errSDESSwitch
	}
	codecs := filterCodecs(offer.Audio.Codecs)
	if !sdp.HasMedia(codecs) {
		return nil, fmt.Errorf("%w: upstream offered %s", errNoUsableCodec, sdp.Describe(offer.Audio.Codecs))
	}
	if !d.open() {
		return nil, errShuttingDown
	}
	// The upstream offer is the private side's remote.
	remote := netip.AddrPortFrom(offer.Audio.Address, uint16(offer.Audio.Port))
	var ms *mediaSession
	if toBrowser {
		if !s.webrtcEnabled {
			return nil, errWebRTCDisabled
		}
		sess, err := s.allocateOfferedWebRTC(s.log.With("sip_call_id", d.callID))
		if err != nil {
			return nil, err
		}
		// RTCP rides RTP+1 on the private side (SetPrivateRemote), as it
		// does for a browser's own call.
		sess.SetPrivateRemote(remote)
		ms = &mediaSession{
			webrtc:      sess,
			publicPort:  sess.PublicPort(),
			privatePort: sess.PrivateRTPPort(),
			codecs:      codecs,
		}
	} else {
		if d.publicSRTP() == srtpImpossible {
			return nil, errSDESInsecure
		}
		sess, err := media.AllocateAcross(s.pubPool, s.privPool, media.SessionConfig{
			// Same policy as allocateRTP: the public leg (the answering
			// phone) latches loosely so a hard-NAT phone's real RTP
			// source — which may differ from the IP it signalled — can fix
			// the send-destination, below any source signalling vouches
			// for (negotiateFork records the phone's SIP address); the
			// private FreeSWITCH leg stays strict.
			Latch: [2]media.LatchMode{media.LatchLoose, media.LatchStrict},
			Log:   s.log.With("sip_call_id", d.callID),
		})
		if err != nil {
			return nil, err
		}
		// The answering public side is seeded by pointMedia once its answer
		// arrives (negotiateFork records its signalling source first).
		sess.PinSeedToSignallingSource(media.SideA, d.carrierName() == "")
		if src.IsValid() {
			// An offerless INVITE from the public caller: its own answer,
			// in the ACK, seeds this side, and its source is known now.
			sess.SetSignallingSource(media.SideA, src)
		}
		sess.SetRemote(media.SideB, remote)
		if offer.Audio.RTCPPort > 0 {
			sess.SetRTCPRemote(media.SideB, netip.AddrPortFrom(offer.Audio.Address, uint16(offer.Audio.RTCPPort)))
		}
		ms = &mediaSession{
			rtp:         sess,
			publicPort:  sess.RTPPort(media.SideA),
			privatePort: sess.RTPPort(media.SideB),
			codecs:      codecs,
			sdes:        newSDESLeg(d.publicSRTP()),
		}
	}
	ms.seedApplied(planePrivate, remote)
	// From here the session belongs to the dialog: every failure below
	// leaves it to the dialog's own end(), which is the single teardown.
	if err := d.attach(ms); err != nil {
		return nil, err
	}
	id, version := d.nextOrigin(planePublic)
	build := sdp.Build{
		Address:        s.topo.publicMediaIP,
		Port:           ms.publicPort,
		Codecs:         codecs,
		Direction:      offer.Audio.Direction,
		SessionID:      id,
		SessionVersion: version,
	}
	if ms.webrtc != nil {
		// The leg has no remote yet, so its DTLSSetup is actpass.
		s.setWebRTCBlock(&build, ms.webrtc.Leg())
	}
	if build.Crypto, err = ms.sdesOffer(); err != nil {
		return nil, err
	}
	body, err := build.Marshal()
	if err != nil {
		return nil, err
	}
	return &offerResult{dialog: d, sdp: body, offer: offer}, nil
}

// errWebRTCDisabled: a call to a browser needs a DTLS-SRTP offer, which
// cannot be built without edge.listen.ws or edge.listen.wss (there is no DTLS identity).
var errWebRTCDisabled = errors.New("proxy: the client is a WebSocket (browser) client and WebRTC is not enabled, so no DTLS-SRTP offer can be built")

// isBrowserTransport reports whether a client registered over this public
// transport is a browser, which accepts only DTLS-SRTP media. ws and wss
// are one case: whether TLS was terminated by FreeSBC (wss) or by a
// reverse proxy in front of it (ws) says nothing about the media.
func isBrowserTransport(transport string) bool {
	return transport == "ws" || transport == "wss"
}

// anchorFor is the address and port this session presents on one plane —
// what a body built toward that plane must advertise. It is what keeps a
// re-negotiation on the ports it already holds: nothing here allocates.
func (s *Server) anchorFor(m *mediaSession, p plane) (netip.Addr, int) {
	if p == planePublic {
		return s.topo.publicMediaIP, m.publicPort
	}
	return s.topo.privateMediaIP, m.privatePort
}

// requireRTCPMux refuses a browser offer without a=rtcp-mux. The WebRTC
// leg is a single ICE component carrying RTP and RTCP together, so every
// body toward the browser states a=rtcp-mux; an answer may do that only
// when its offer did (RFC 5761 §5.1.1), so a non-mux offer is rejected
// (488) rather than answered with an attribute it did not offer.
func requireRTCPMux(offer *sdp.Session) error {
	if !offer.Audio.RTCPMux {
		return errors.New("proxy: WebRTC offer without a=rtcp-mux; only muxed RTCP is supported")
	}
	return nil
}

// setWebRTCBlock fills in the browser-facing half of a body: the ICE-Lite
// credentials, the DTLS role and FreeSBC's own fingerprint.
//
// Every in-dialog body toward the browser — the answer to its re-offer and
// a re-offer FreeSWITCH makes to it — must restate exactly these values:
// changing any of them would look like an ICE restart or a new DTLS
// association and tear down the media path the session is still using.
// That is why the initial body (FreeSBC's answer to a browser's offer, or
// its offer to a browser) and every in-dialog body are built by the same
// function rather than side by side.
//
// The DTLS role is the leg's DTLSSetup: actpass in the initial offer to a
// browser, whose answer has not picked a role yet; after that, and in
// every answer, the role the leg actually plays (active or passive).
func (s *Server) setWebRTCBlock(build *sdp.Build, leg *media.WebRTCLeg) {
	ufrag, pwd := leg.LocalCredentials()
	build.DTLS, build.RTCPMux = true, true
	build.ICEUfrag, build.ICEPwd = ufrag, pwd
	build.Setup = leg.DTLSSetup()
	build.Fingerprint = &sdp.Fingerprint{
		Hash:  s.identity.FingerprintHash,
		Value: s.identity.FingerprintValue,
	}
}

// rebuildInDialogOffer rewrites a re-INVITE's offer body for the far side.
//
// This exists because forwarding an in-dialog body unchanged would hand
// each side the other's media address MID-CALL — the anchor would simply
// fall away on the first hold, unhold or session-timer refresh, and for a
// browser the body would carry its ICE candidates and DTLS fingerprint
// straight to FreeSWITCH. Like the initial offer, the outgoing body is
// CONSTRUCTED rather than derived; unlike it, nothing is allocated: the
// session keeps the ports it already holds.
//
// Codec changes ARE conveyed (the offerer's list, filtered to what the
// proxy relays, with its payload numbers), so a re-offer that drops or
// adds a codec still works without transcoding.
//
// f is the early fork the exchange belongs to when it happens in an early
// dialog (an UPDATE), nil in a confirmed one; it only decides which o=
// identity the body carries (dialog.originFor).
func (s *Server) rebuildInDialogOffer(d *dialog, f *earlyFork, body []byte, toward plane) ([]byte, *sdp.Session, error) {
	offer, err := s.parseSDP(body)
	if err != nil {
		return nil, nil, fmt.Errorf("proxy: in-dialog offer: %w", err)
	}
	if toward == planePublic && offer.Audio.SDES() {
		return nil, nil, errSDESSwitch // the offer came from the switch
	}
	codecs := filterCodecs(offer.Audio.Codecs)
	if !sdp.HasMedia(codecs) {
		return nil, nil, fmt.Errorf("%w: re-offer had %s", errNoUsableCodec, sdp.Describe(offer.Audio.Codecs))
	}
	sess := d.session()
	if toward == planePrivate && sess.webrtc != nil {
		// The browser's re-offer is answered with the same a=rtcp-mux the
		// initial answer carried, which RFC 5761 §5.1.1 allows only when
		// the offer has it too.
		if err := requireRTCPMux(offer); err != nil {
			return nil, nil, err
		}
	}
	if toward == planePrivate && sess.sdes != nil {
		// The public side's re-offer is checked against the leg's SRTP
		// state now, before anything is forwarded or changed: one that
		// drops SRTP, or offers none the policy allows, is refused (488)
		// and the keys in force stay.
		if _, err := sess.planAnswer(offer.Audio); err != nil {
			return nil, nil, err
		}
	}
	addr, port := s.anchorFor(sess, toward)
	id, version := d.originFor(f, toward)
	build := sdp.Build{
		Address: addr,
		Port:    port,
		Codecs:  codecs,
		// The direction passes through unreversed: FreeSBC is a relay in
		// the middle, so a caller putting the call on hold (sendonly) must
		// present as sendonly to the far end too.
		Direction:      offer.Audio.Direction,
		SessionID:      id,
		SessionVersion: version,
	}
	if toward == planePublic && sess.webrtc != nil {
		// A re-offer toward a browser describes the SAME DTLS-SRTP stream:
		// the profile, ICE-Lite credentials, fingerprint and the DTLS role
		// already in use (RFC 5763 §5, RFC 8842 §5.3). A plain RTP/AVP
		// re-offer would be refused, or taken as a request to drop the
		// secure transport.
		s.setWebRTCBlock(&build, sess.webrtc.Leg())
	}
	if toward == planePublic {
		// A re-offer toward an SRTP leg repeats the key in force; toward
		// one still undecided it repeats the initial offer's lines.
		if build.Crypto, err = sess.sdesOffer(); err != nil {
			return nil, nil, err
		}
	}
	out, err := build.Marshal()
	if err != nil {
		return nil, nil, fmt.Errorf("proxy: build in-dialog offer: %w", err)
	}
	return out, offer, nil
}

// rebuildInDialogAnswer rewrites the answer to a re-INVITE for the near
// side, and records the newly agreed codec list on the session. It also
// returns the far end's answer as parsed, for the media update the 2xx
// applies.
func (s *Server) rebuildInDialogAnswer(d *dialog, f *earlyFork, offer *sdp.Session, body []byte, toward plane) ([]byte, *sdp.Session, error) {
	answer, err := s.parseSDP(body)
	if err != nil {
		return nil, nil, fmt.Errorf("proxy: in-dialog answer: %w", err)
	}
	if toward == planePublic && answer.Audio.SDES() {
		return nil, nil, errSDESSwitch // the answer came from the switch
	}
	agreed, err := sdp.Negotiate(filterCodecs(offer.Audio.Codecs), answer.Audio.Codecs)
	if err != nil {
		return nil, nil, negotiateError(err)
	}
	sess := d.session()
	// The public leg's SRTP: toward the public side FreeSBC answers its
	// offer (its key stays, or is replaced when the offer changes suite);
	// toward the private side the public side answered FreeSBC's offer,
	// and its key is the peer's. Committed before the negotiated codecs
	// are recorded so a refusal changes nothing.
	var cryptoLines []sdp.Crypto
	if sess.sdes != nil {
		var plan sdesPlan
		if toward == planePublic {
			plan, err = sess.planAnswer(offer.Audio)
		} else {
			var offered []sdp.Crypto
			if offered, err = sess.answerSet(false); err == nil {
				plan, err = sess.checkAnswer(answer.Audio, offered)
			}
		}
		if err != nil {
			return nil, nil, err
		}
		if err := sess.commit(plan); err != nil {
			return nil, nil, err
		}
		if toward == planePublic {
			cryptoLines = plan.answerLines()
		}
	}
	sess.setNegotiated(agreed)

	addr, port := s.anchorFor(sess, toward)
	id, version := d.originFor(f, toward)
	build := sdp.Build{
		Address:        addr,
		Port:           port,
		Codecs:         agreed,
		Direction:      answer.Audio.Direction,
		SessionID:      id,
		SessionVersion: version,
		Crypto:         cryptoLines,
	}
	if toward == planePublic && sess.webrtc != nil {
		s.setWebRTCBlock(&build, sess.webrtc.Leg())
	}
	out, err := build.MarshalDeclining(offer)
	if err != nil {
		return nil, nil, err
	}
	return out, answer, nil
}
