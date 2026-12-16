package media

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/srtp/v3"
)

// WebRTCLeg is the browser-facing half of a media session: ICE-Lite over
// one UDP socket, then DTLS on that socket, then SRTP/SRTCP keyed from the
// DTLS handshake.
//
// It deliberately does NOT use pion/webrtc.PeerConnection. The proxy owns
// the media session, the SDP and the leg lifecycle; Pion supplies protocol
// primitives only — ice.Agent for connectivity checks, dtls.Conn for the
// handshake and key export, srtp.Context for the transforms.
//
// Lifecycle: NewWebRTCLeg (allocates the socket and ICE credentials, so
// the answer SDP can be built) → Start (background: ICE accept, DTLS
// handshake, SRTP keying; publishes readiness on Ready) → Close.
//
// An offerer leg (WebRTCLegConfig.Offerer, for a call placed TO a browser)
// inserts one step: NewWebRTCLeg → the offer goes out → SetRemote with
// the browser's answer → Start → Close. Its remote credentials, DTLS role
// and fingerprint do not exist until the answer arrives, so establishment
// cannot begin before then.
//
// Not supported: re-keying and ICE restart. deriveSRTP sets in/out exactly
// once, at the end of the single handshake this leg ever runs; a browser
// that renegotiates gets its DTLS records absorbed (see establish) rather
// than applied, and a new media path means a new leg.
type WebRTCLeg struct {
	pool *PlanePool
	conn *net.UDPConn
	port int

	// localUfrag/localPwd are OUR ICE credentials, generated up front so
	// they can go into the SDP answer before any packet arrives.
	localUfrag string
	localPwd   string

	identity *DTLSIdentity

	// remote credentials and DTLS role, set from the browser's offer —
	// or, on an offerer leg, from its answer by SetRemote. They are
	// written under mu and only before Start, and establish reads them
	// only after Start has claimed the leg under mu, so that lock is the
	// happens-before edge between the two.
	remoteUfrag string
	remotePwd   string
	dtlsClient  bool
	// remoteFingerprint is the browser's signalled a=fingerprint, checked
	// inside the DTLS handshake when set. Zero means none was given.
	remoteFingerprint fingerprint
	// iceDisconnectedTimeout and iceFailedTimeout are the ICE agent's
	// connection-state timers; zero in the config means the production
	// constants below.
	iceDisconnectedTimeout time.Duration
	iceFailedTimeout       time.Duration
	// offerer marks a leg built for FreeSBC's own offer; remoteSet says
	// the remote half above is known (always, for an answerer leg).
	offerer   bool
	remoteSet bool

	// verified gates media: the relay forwards nothing to or from the
	// browser until the DTLS peer's certificate has been matched against
	// the signalled fingerprint — in the handshake (remoteFingerprint) or
	// by a later VerifyFingerprint. Fail closed: an established leg with
	// no fingerprint check yet carries no media.
	verified atomic.Bool

	ready     chan struct{}
	readyOnce sync.Once

	// mu guards every field below. They are created by the establish
	// goroutine and read (and closed) by Close, which any goroutine may
	// call at any time — including before establish has finished. Without
	// the lock those are plain unsynchronized cross-goroutine accesses,
	// which the race detector correctly flags on any teardown that races
	// establishment.
	mu    sync.Mutex
	agent *ice.Agent
	mux   *ice.UDPMuxDefault
	demux *demux
	// in/out are the SRTP contexts once DTLS has keyed: in decrypts what
	// the browser sends, out encrypts what we send it.
	in     *SRTPContext
	out    *SRTPContext
	srtpEP *muxEndpoint
	// peerCerts is the established connection's state accessor, kept so
	// VerifyFingerprint can hash the peer certificate after the handshake.
	peerCerts func() (dtls.State, bool)
	// cancel aborts an in-flight establish; Close calls it so ICE and the
	// DTLS handshake stop at once instead of running to their deadline.
	cancel context.CancelFunc
	// iceFailed records that pion's connection-state handler saw Failed;
	// iceFailedReported makes the established-leg callback fire once.
	// iceFailedHandler is installed by WebRTCSession.
	iceFailed         bool
	iceFailedReported bool
	iceFailedHandler  func()
	err               error
	state             legState

	closed chan struct{}
}

// legState is the leg's lifecycle, explicit rather than spread over an
// "established" flag, a nil check per field and a sync.Once. It only moves
// forward, and legClosed is terminal.
type legState int

const (
	legAllocated    legState = iota // socket and credentials exist, nothing else
	legEstablishing                 // Start called; ICE/DTLS in flight
	legEstablished                  // handshake done, SRTP keyed
	legFailed                       // establishment failed; err says why
	legClosed                       // torn down
)

// setState is the only writer of state and err. The first error recorded
// wins, and a leg closed before it was established is stamped as failed
// retroactively, so a caller that wakes on Ready never reads "up" for a
// leg whose resources are already gone.
//
// Callers read err via Err, which waits on ready first — the channel close
// is the happens-before edge that makes the value visible; the lock is
// what keeps the write itself from racing a concurrent Close.
func (l *WebRTCLeg) setState(s legState, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.set(s, err)
}

// set is setState's body, for callers already holding mu.
func (l *WebRTCLeg) set(s legState, err error) {
	if l.state == legClosed {
		return // terminal
	}
	if err != nil && l.err == nil {
		l.err = err
	}
	if s == legClosed && l.state != legEstablished && l.err == nil {
		l.err = errors.New("media: webrtc leg closed before it was established")
	}
	l.state = s
}

func (l *WebRTCLeg) loadErr() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// WebRTCLegConfig is what the signaling plane knows before the leg exists.
type WebRTCLegConfig struct {
	// AdvertisedIP is the public media address written into the SDP
	// candidate and c= line. ICE candidates are rewritten to it, so a
	// NAT'ed deployment advertises the reachable address while the socket
	// binds the private one.
	AdvertisedIP netip.Addr
	// Offerer builds the leg for an SDP offer FreeSBC sends before the
	// browser has answered: a call placed to a browser. The Remote*
	// fields below are then ignored — they are supplied from the answer
	// through SetRemote — and DTLSSetup reports "actpass" until they are.
	Offerer bool
	// RemoteUfrag/RemotePwd come from the browser's offer.
	RemoteUfrag string
	RemotePwd   string
	// RemoteSetup is the browser's a=setup value. "actpass" or "active"
	// makes FreeSBC the DTLS server (we answer a=setup:passive);
	// "passive" makes it the client.
	RemoteSetup string
	// Identity is the DTLS certificate to present.
	Identity *DTLSIdentity
	// RemoteFingerprintHash/RemoteFingerprintValue are the browser's
	// a=fingerprint (hash function token and colon-separated hex). When
	// set, the DTLS handshake itself fails unless the peer's certificate
	// matches, so no media is ever relayed for a mismatched peer. When
	// left empty, the leg still establishes but carries no media until
	// VerifyFingerprint succeeds.
	RemoteFingerprintHash  string
	RemoteFingerprintValue string
	// ICEDisconnectedTimeout and ICEFailedTimeout override the ICE agent's
	// connection-state timers. Zero uses the production constants
	// iceDisconnectedTimeout and iceFailedTimeout. Tests shorten them with
	// Server.setICETimeout; production never sets them.
	ICEDisconnectedTimeout time.Duration
	ICEFailedTimeout       time.Duration
}

// Sentinels classifying how a browser leg failed. Every failure path below
// wraps one of them, so a caller (the proxy's metrics, for one) can tell
// "the browser never reached us" from "it reached us and the handshake
// failed" from "it handshook as someone else" with errors.Is, instead of
// matching on message text.
var (
	// ErrWebRTCNotReady is returned by accessors called before the
	// handshake completes.
	ErrWebRTCNotReady = errors.New("media: webrtc leg not established")
	// ErrICEFailed covers every failure before the peer is reachable:
	// agent construction, gathering, and connectivity checks.
	ErrICEFailed = errors.New("media: ice failed")
	// ErrDTLSHandshake covers the DTLS handshake itself and the SRTP
	// keying material derived from it — the peer reached us, but no
	// protected media path came out of it.
	ErrDTLSHandshake = errors.New("media: dtls handshake failed")
	// ErrFingerprintMismatch means the DTLS peer's certificate is not the
	// one signaling promised: the media path is being taken over.
	ErrFingerprintMismatch = errors.New("media: dtls peer certificate does not match the signalled fingerprint")
)

// NewWebRTCLeg allocates the leg's socket and ICE identity. It performs no
// network I/O beyond binding, so the caller can build and send the SDP
// answer (or, for an offerer leg, the offer) immediately and only then
// Start the handshake.
func NewWebRTCLeg(pool *PlanePool, cfg WebRTCLegConfig) (*WebRTCLeg, error) {
	if cfg.Identity == nil {
		return nil, errors.New("media: webrtc leg needs a DTLS identity")
	}
	if cfg.Offerer {
		// Nothing about the browser is known yet; SetRemote fills it in.
		cfg.RemoteUfrag, cfg.RemotePwd, cfg.RemoteSetup = "", "", ""
		cfg.RemoteFingerprintHash, cfg.RemoteFingerprintValue = "", ""
	} else if cfg.RemoteUfrag == "" || cfg.RemotePwd == "" {
		return nil, errors.New("media: webrtc leg needs the remote ICE credentials")
	}
	if !cfg.AdvertisedIP.IsValid() {
		return nil, errors.New("media: webrtc leg needs an advertised media address")
	}
	var fp fingerprint
	if cfg.RemoteFingerprintHash != "" || cfg.RemoteFingerprintValue != "" {
		var err error
		if fp, err = newFingerprint(cfg.RemoteFingerprintHash, cfg.RemoteFingerprintValue); err != nil {
			return nil, err
		}
	}
	conn, err := pool.allocateSingle()
	if err != nil {
		return nil, err
	}
	ufrag, pwd, err := newICECredentials()
	if err != nil {
		_ = conn.Close()
		pool.unreserve(conn.LocalAddr().(*net.UDPAddr).Port) // never advertised: no quarantine
		return nil, err
	}
	l := &WebRTCLeg{
		pool:        pool,
		conn:        conn,
		port:        conn.LocalAddr().(*net.UDPAddr).Port,
		localUfrag:  ufrag,
		localPwd:    pwd,
		identity:    cfg.Identity,
		remoteUfrag: cfg.RemoteUfrag,
		remotePwd:   cfg.RemotePwd,
		// RFC 5763 §5: when the offer says actpass the answerer picks, and
		// the conventional pick for a gateway with a stable address is the
		// server role (a=setup:passive). Only an explicit a=setup:passive
		// from the browser makes us the client.
		dtlsClient:             cfg.RemoteSetup == "passive",
		remoteFingerprint:      fp,
		iceDisconnectedTimeout: cfg.ICEDisconnectedTimeout,
		iceFailedTimeout:       cfg.ICEFailedTimeout,
		offerer:                cfg.Offerer,
		remoteSet:              !cfg.Offerer,
		ready:                  make(chan struct{}),
		closed:                 make(chan struct{}),
	}
	return l, nil
}

// Port is the public UDP port this leg listens on — the port that goes
// into the SDP answer's m= line and host candidate.
func (l *WebRTCLeg) Port() int { return l.port }

// LocalCredentials are the ICE ufrag/pwd for the SDP answer.
func (l *WebRTCLeg) LocalCredentials() (ufrag, pwd string) { return l.localUfrag, l.localPwd }

// DTLSSetup is the a=setup value every body toward the browser carries.
// On an offerer leg whose answer has not arrived it is "actpass" — the
// offer leaves the role to the answerer (RFC 5763 §5). Otherwise it is the
// role this leg plays: "active" as the DTLS client, "passive" as the
// server — what an answer states, and what a later re-offer restates to
// keep the existing association (RFC 8842 §5.5).
func (l *WebRTCLeg) DTLSSetup() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case !l.remoteSet:
		return "actpass"
	case l.dtlsClient:
		return "active"
	default:
		return "passive"
	}
}

// WebRTCRemote is the browser's half of an offerer leg, taken from its SDP
// answer.
type WebRTCRemote struct {
	Ufrag string
	Pwd   string
	// Setup is the answer's a=setup: "active" (the browser is the DTLS
	// client, FreeSBC the server — what an answerer to actpass normally
	// picks) or "passive" (FreeSBC is the client). An absent a=setup
	// means "active" (RFC 4145 §4). "actpass" and "holdconn" are not
	// roles an answer may take, and are refused.
	Setup string
	// FingerprintHash/FingerprintValue are the answer's a=fingerprint,
	// checked inside the DTLS handshake as on an answerer leg.
	FingerprintHash  string
	FingerprintValue string
}

// ErrRemoteMismatch is returned by SetRemote when the leg already has a
// different remote: one leg carries one ICE and DTLS association.
var ErrRemoteMismatch = errors.New("media: webrtc leg already has a different remote")

// SetRemote supplies an offerer leg's remote credentials, DTLS role and
// fingerprint from the browser's answer. It must be called before Start.
//
// Restating the same remote is a no-op, so a caller need not track whether
// an answer it has seen before was already applied; a different one is
// ErrRemoteMismatch. It fails on a leg that was not built as an offerer,
// whose remote was fixed at allocation.
func (l *WebRTCLeg) SetRemote(r WebRTCRemote) error {
	if r.Ufrag == "" || r.Pwd == "" {
		return fmt.Errorf("%w: answer carries no ICE credentials", ErrICEFailed)
	}
	var client bool
	switch r.Setup {
	case "", "active":
		client = false
	case "passive":
		client = true
	default:
		return fmt.Errorf("%w: answer a=setup:%s is not a DTLS role", ErrDTLSHandshake, r.Setup)
	}
	var fp fingerprint
	if r.FingerprintHash != "" || r.FingerprintValue != "" {
		var err error
		if fp, err = newFingerprint(r.FingerprintHash, r.FingerprintValue); err != nil {
			return err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.offerer {
		return errors.New("media: SetRemote on a webrtc leg that is not an offerer")
	}
	if l.remoteSet {
		if l.remoteUfrag == r.Ufrag && l.remotePwd == r.Pwd &&
			l.dtlsClient == client && l.remoteFingerprint == fp {
			return nil
		}
		return ErrRemoteMismatch
	}
	if l.state != legAllocated {
		return fmt.Errorf("%w: SetRemote after the leg left its allocated state", ErrWebRTCNotReady)
	}
	l.remoteUfrag, l.remotePwd = r.Ufrag, r.Pwd
	l.dtlsClient = client
	l.remoteFingerprint = fp
	l.remoteSet = true
	return nil
}

// Ready is closed once the leg is established or has failed; Err then
// reports which.
func (l *WebRTCLeg) Ready() <-chan struct{} { return l.ready }

// Err returns the establishment error, or nil once the leg is up. It is
// only meaningful after Ready is closed.
func (l *WebRTCLeg) Err() error {
	<-l.ready
	return l.loadErr()
}

// Start drives ICE and DTLS in the background. ctx cancels establishment;
// once established, the leg lives until Close.
//
// Only the first call on a freshly allocated leg does anything: the
// legAllocated → legEstablishing transition is claimed under mu, so a
// second Start (or a Start after Close) cannot launch a second establish
// that would build another ICE agent over the same socket and leak it.
//
// An offerer leg started before SetRemote has nothing to establish
// against: it fails at once (and is closed) rather than running ICE with
// empty credentials until the deadline.
func (l *WebRTCLeg) Start(ctx context.Context, timeout time.Duration) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	l.mu.Lock()
	if l.state != legAllocated {
		l.mu.Unlock()
		return
	}
	if !l.remoteSet {
		l.set(legFailed, fmt.Errorf("%w: started before the remote credentials were supplied", ErrICEFailed))
		l.mu.Unlock()
		_ = l.Close()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	l.cancel = cancel
	l.set(legEstablishing, nil)
	l.mu.Unlock()
	go func() {
		defer cancel()
		if err := l.establish(ctx); err != nil {
			// Publish the failure BEFORE tearing down, then let Close
			// close the ready channel: a caller that wakes on Ready must
			// find every resource already released, or a "leg failed"
			// signal would race the port actually returning to the pool.
			l.setState(legFailed, err)
			_ = l.Close()
			return
		}
		l.setState(legEstablished, nil)
		l.readyOnce.Do(func() { close(l.ready) })
		// A Failed that landed while the last handshake step was finishing
		// happened after connectivity had come up; report it now that the
		// leg is established so it is not lost.
		l.reportICEFailed()
	}()
}

// errLegClosed aborts establish when Close won the race for a resource.
var errLegClosed = errors.New("media: webrtc leg closed during establishment")

// keep runs store under mu unless the leg is already closed, and reports
// whether it ran. establish hands every resource it creates to the leg
// through keep; when it returns false, Close has already taken its one
// snapshot of the handles, so the caller must close the resource itself
// or it would outlive the leg.
func (l *WebRTCLeg) keep(store func()) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state == legClosed {
		return false
	}
	store()
	return true
}

// ICE connection-state timers for a browser leg. They are explicit rather
// than pion defaults so the consent-expiry budget is visible here: an
// ICE-Lite peer is Disconnected after 10 s without a check and Failed 25 s
// after that (35 s total), matching pion/ice's ICE-Lite defaults and
// RFC 7675's consent expiry.
const (
	iceDisconnectedTimeout = 10 * time.Second
	iceFailedTimeout       = 25 * time.Second
)

func (l *WebRTCLeg) establish(ctx context.Context) error {
	// --- ICE-Lite ---
	//
	// A lite agent never sends connectivity checks; it answers them and
	// lets the full-ICE peer nominate. Host candidates are the only kind
	// it may offer (RFC 5245 §4.2), which is exactly right for a gateway
	// with one stable public media address. The candidate the SDP answer
	// advertises is written by the signaling plane at the configured
	// public address (AdvertisedIP), so a NAT'ed deployment binds
	// privately and advertises publicly without a STUN round trip.
	loggerFactory := logging.NewDefaultLoggerFactory()
	loggerFactory.DefaultLogLevel = logging.LogLevelError
	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: l.conn, Logger: loggerFactory.NewLogger("ice")})
	if !l.keep(func() { l.mux = mux }) {
		_ = mux.Close()
		return errLegClosed
	}
	disconnectedTimeout, failedTimeout := l.iceDisconnectedTimeout, l.iceFailedTimeout
	if disconnectedTimeout <= 0 {
		disconnectedTimeout = iceDisconnectedTimeout
	}
	if failedTimeout <= 0 {
		failedTimeout = iceFailedTimeout
	}
	agent, err := ice.NewAgentWithOptions(
		ice.WithICELite(true),
		ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeHost}),
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithUDPMux(mux),
		ice.WithLocalCredentials(l.localUfrag, l.localPwd),
		ice.WithDisconnectedTimeout(disconnectedTimeout),
		ice.WithFailedTimeout(failedTimeout),
		ice.WithLoggerFactory(loggerFactory),
		// A single-host deployment may legitimately serve media on
		// loopback (an all-on-one-box lab, and every test in this
		// package); excluding it would make those setups fail ICE for no
		// security gain, since the socket is bound to exactly the address
		// the operator configured either way.
		ice.WithIncludeLoopback(),
	)
	if err != nil {
		return fmt.Errorf("%w: ice agent: %w", ErrICEFailed, err)
	}
	if !l.keep(func() { l.agent = agent }) {
		_ = agent.Close()
		return errLegClosed
	}
	if err := agent.OnConnectionStateChange(l.onICEStateChange); err != nil {
		return fmt.Errorf("%w: ice connection state handler: %w", ErrICEFailed, err)
	}
	// pion requires a candidate handler before gathering. FreeSBC does not
	// use the gathered candidates in SDP — it advertises exactly one host
	// candidate at the configured public address (see sdp.Build) — so the
	// handler is intentionally empty; gathering exists only to give the
	// agent a local candidate to answer connectivity checks from.
	if err := agent.OnCandidate(func(ice.Candidate) {}); err != nil {
		return fmt.Errorf("%w: ice candidate handler: %w", ErrICEFailed, err)
	}
	if err := agent.GatherCandidates(); err != nil {
		return fmt.Errorf("%w: ice gather: %w", ErrICEFailed, err)
	}
	// A lite agent is always controlled, so Accept (not Dial) is the
	// correct side regardless of which end offered.
	iceConn, err := agent.Accept(ctx, l.remoteUfrag, l.remotePwd)
	if err != nil {
		return fmt.Errorf("%w: ice accept: %w", ErrICEFailed, err)
	}

	// --- DTLS over the same socket ---
	dm := newDemux(iceConn)
	if !l.keep(func() { l.demux, l.srtpEP = dm, dm.srtp }) {
		_ = dm.Close()
		return errLegClosed
	}

	// The peer certificate is self-signed by design, so there is no PKI
	// to verify a chain against and chain verification is skipped. What
	// binds the certificate to the call is the a=fingerprint line from
	// signaling, and it is checked INSIDE the handshake: a peer whose
	// certificate does not match fails the handshake, so the leg never
	// reaches legEstablished, no SRTP keys are derived and no media is
	// relayed (RFC 5763 §5, RFC 8122 §5).
	var fingerprintMismatch atomic.Bool
	opts := []dtls.Option{
		dtls.WithCertificates(l.identity.Certificate),
		dtls.WithSRTPProtectionProfiles(
			dtls.SRTP_AES128_CM_HMAC_SHA1_80,
			dtls.SRTP_AES128_CM_HMAC_SHA1_32,
		),
		dtls.WithInsecureSkipVerify(true),
	}
	if l.remoteFingerprint.Value != "" {
		opts = append(opts, dtls.WithVerifyPeerCertificate(func(raw [][]byte, _ [][]*x509.Certificate) error {
			if err := l.remoteFingerprint.match(raw); err != nil {
				fingerprintMismatch.Store(true)
				return err
			}
			return nil
		}))
	}
	var dtlsConn *dtls.Conn
	if l.dtlsClient {
		clientOpts := make([]dtls.ClientOption, 0, len(opts))
		for _, o := range opts {
			clientOpts = append(clientOpts, o)
		}
		dtlsConn, err = dtls.ClientWithOptions(dm.dtls, dm.dtls.RemoteAddr(), clientOpts...)
	} else {
		// As the server we must ask for the browser's certificate, or
		// there would be nothing to check the fingerprint against.
		serverOpts := make([]dtls.ServerOption, 0, len(opts)+1)
		for _, o := range opts {
			serverOpts = append(serverOpts, o)
		}
		serverOpts = append(serverOpts, dtls.WithClientAuth(dtls.RequireAnyClientCert))
		dtlsConn, err = dtls.ServerWithOptions(dm.dtls, dm.dtls.RemoteAddr(), serverOpts...)
	}
	if err != nil {
		return fmt.Errorf("%w: dtls setup: %w", ErrDTLSHandshake, err)
	}
	// ClientWithOptions/ServerWithOptions only build the connection; the
	// handshake itself runs here, under the establishment deadline, so a
	// peer that opens the flow and then goes quiet cannot pin the port
	// past the timeout.
	if err := dtlsConn.HandshakeContext(ctx); err != nil {
		_ = dtlsConn.Close()
		if fingerprintMismatch.Load() {
			// pion wraps the callback's error in an alert; classify it
			// from the callback itself so errors.Is is reliable.
			return fmt.Errorf("%w: %w", ErrFingerprintMismatch, err)
		}
		return fmt.Errorf("%w: %w", ErrDTLSHandshake, err)
	}
	// The DTLS connection has done its job once keyed (it exists only to
	// key SRTP); its records are already drained by the demultiplexer, and
	// closing it here would tear the shared socket down. It is retained
	// only so a late renegotiation attempt is absorbed rather than
	// reaching SRTP, and is closed with the leg — on every path from here
	// on, including a keying failure below, which ends in Close.
	go func() {
		<-l.closed
		_ = dtlsConn.Close()
	}()
	if !l.keep(func() { l.peerCerts = dtlsConn.ConnectionState }) {
		return errLegClosed
	}
	// Defence in depth: pion only calls VerifyPeerCertificate when the
	// peer sent a certificate, so re-match the one the handshake actually
	// ended with before anything is keyed. A certificate-less handshake
	// cannot pass this.
	if l.remoteFingerprint.Value != "" {
		state, ok := dtlsConn.ConnectionState()
		if !ok {
			return fmt.Errorf("%w: connection state unavailable", ErrFingerprintMismatch)
		}
		if err := l.remoteFingerprint.match(state.PeerCertificates); err != nil {
			return err
		}
	}

	// --- SRTP keying (RFC 5764 §4.2) ---
	if err := l.deriveSRTP(dtlsConn); err != nil {
		return err
	}
	// The handshake only completed if VerifyPeerCertificate accepted the
	// peer, so a leg given the fingerprint up front is verified now,
	// before Start publishes legEstablished and the relay can start.
	if l.remoteFingerprint.Value != "" {
		l.verified.Store(true)
	}
	return nil
}

// onICEStateChange runs on pion's notifier goroutine. Only Failed matters
// here: Disconnected can recover on the next consent check. The callback is
// invoked after releasing l.mu, and it closes the leg with agent.Close,
// never GracefulClose, because waiting for pion's notifier from inside the
// notifier would deadlock.
func (l *WebRTCLeg) onICEStateChange(state ice.ConnectionState) {
	if state != ice.ConnectionStateFailed {
		return
	}
	l.mu.Lock()
	l.iceFailed = true
	l.mu.Unlock()
	l.reportICEFailed()
}

// setICEFailedHandler installs the established-leg Failed callback. If the
// leg is already established and its ICE agent already failed, the handler
// runs now.
func (l *WebRTCLeg) setICEFailedHandler(h func()) {
	l.mu.Lock()
	l.iceFailedHandler = h
	l.mu.Unlock()
	l.reportICEFailed()
}

// reportICEFailed invokes the handler once, and only after the leg is
// established: a failure during establishment stays an establishment
// failure (CloseLegFailed) reported by Start.
func (l *WebRTCLeg) reportICEFailed() {
	l.mu.Lock()
	if l.state != legEstablished || !l.iceFailed || l.iceFailedReported {
		l.mu.Unlock()
		return
	}
	h := l.iceFailedHandler
	if h == nil {
		l.mu.Unlock()
		return
	}
	l.iceFailedReported = true
	l.mu.Unlock()
	h()
}

// deriveSRTP exports the DTLS keying material and splits it into the two
// SRTP contexts, per RFC 5764 §4.2: the exporter produces
// client_key ‖ server_key ‖ client_salt ‖ server_salt, and which half is
// "ours" depends on whether we ran the handshake as client or server.
func (l *WebRTCLeg) deriveSRTP(conn *dtls.Conn) error {
	profileID, ok := conn.SelectedSRTPProtectionProfile()
	if !ok {
		return fmt.Errorf("%w: peer negotiated no SRTP profile", ErrDTLSHandshake)
	}
	profile, err := srtpProfileFor(profileID)
	if err != nil {
		return err
	}
	keyLen, err := profile.KeyLen()
	if err != nil {
		return fmt.Errorf("%w: srtp profile: %w", ErrDTLSHandshake, err)
	}
	saltLen, err := profile.SaltLen()
	if err != nil {
		return fmt.Errorf("%w: srtp profile: %w", ErrDTLSHandshake, err)
	}
	state, ok := conn.ConnectionState()
	if !ok {
		return fmt.Errorf("%w: connection state unavailable", ErrDTLSHandshake)
	}
	material, err := state.ExportKeyingMaterial(srtpExporterLabel, nil, keyLen*2+saltLen*2)
	if err != nil {
		return fmt.Errorf("%w: key export: %w", ErrDTLSHandshake, err)
	}
	off := 0
	clientKey := material[off : off+keyLen]
	off += keyLen
	serverKey := material[off : off+keyLen]
	off += keyLen
	clientSalt := material[off : off+saltLen]
	off += saltLen
	serverSalt := material[off : off+saltLen]

	// The writer of a direction keys it: whichever role WE played picks
	// our outbound key, and the peer's role picks the key we decrypt with.
	ourKey, ourSalt := serverKey, serverSalt
	theirKey, theirSalt := clientKey, clientSalt
	if l.dtlsClient {
		ourKey, ourSalt = clientKey, clientSalt
		theirKey, theirSalt = serverKey, serverSalt
	}
	out, err := newSRTPContextFromKeys(profile, ourKey, ourSalt)
	if err != nil {
		return err
	}
	in, err := newSRTPContextFromKeys(profile, theirKey, theirSalt)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.in, l.out = in, out
	l.mu.Unlock()
	return nil
}

// srtpExporterLabel is the RFC 5764 §4.2 exporter label.
const srtpExporterLabel = "EXTRACTOR-dtls_srtp"

func srtpProfileFor(id dtls.SRTPProtectionProfile) (srtp.ProtectionProfile, error) {
	switch id {
	case dtls.SRTP_AES128_CM_HMAC_SHA1_80:
		return srtp.ProtectionProfileAes128CmHmacSha1_80, nil
	case dtls.SRTP_AES128_CM_HMAC_SHA1_32:
		return srtp.ProtectionProfileAes128CmHmacSha1_32, nil
	default:
		return 0, fmt.Errorf("%w: unsupported SRTP protection profile %d", ErrDTLSHandshake, id)
	}
}

// VerifyFingerprint checks the peer certificate the DTLS handshake
// produced against the a=fingerprint the browser signalled. This is the
// ONLY binding between the signaling identity and the media path in
// WebRTC, so a mismatch must fail the leg.
//
// A leg configured with RemoteFingerprint* has already done this inside
// the handshake; calling it again is a harmless re-check. For a leg
// configured without one, a successful call is what opens the media gate,
// and a mismatch keeps (or puts) it shut: nothing is relayed to or from
// the peer, and the caller is expected to tear the session down.
func (l *WebRTCLeg) VerifyFingerprint(hash, value string) error {
	select {
	case <-l.ready:
	default:
		return ErrWebRTCNotReady
	}
	if err := l.loadErr(); err != nil {
		return err
	}
	want, err := newFingerprint(hash, value)
	if err != nil {
		l.verified.Store(false)
		return err
	}
	l.mu.Lock()
	get := l.peerCerts
	established := l.state == legEstablished
	l.mu.Unlock()
	if !established || get == nil {
		return ErrWebRTCNotReady
	}
	state, ok := get()
	if !ok {
		l.verified.Store(false)
		return fmt.Errorf("%w: peer presented no certificate", ErrFingerprintMismatch)
	}
	if err := want.match(state.PeerCertificates); err != nil {
		l.verified.Store(false)
		return err
	}
	l.verified.Store(true)
	return nil
}

// mediaVerified reports whether the relay may carry media for this leg:
// the DTLS peer has been matched against the signalled fingerprint.
func (l *WebRTCLeg) mediaVerified() bool { return l.verified.Load() }

// fingerprint is a signalled a=fingerprint, normalised for comparison.
type fingerprint struct {
	Hash  string // "sha-256", "sha-384" or "sha-512"
	Value string // colon-separated uppercase hex
}

// newFingerprint validates a signalled fingerprint. The hash functions
// are the ones internal/sip/sdp accepts; SHA-1 and MD5 are refused.
func newFingerprint(hash, value string) (fingerprint, error) {
	hash = strings.ToLower(hash)
	switch hash {
	case "sha-256", "sha-384", "sha-512":
	default:
		return fingerprint{}, fmt.Errorf("%w: unsupported hash %q", ErrFingerprintMismatch, hash)
	}
	if value == "" {
		return fingerprint{}, fmt.Errorf("%w: empty fingerprint", ErrFingerprintMismatch)
	}
	return fingerprint{Hash: hash, Value: strings.ToUpper(value)}, nil
}

// match reports whether the peer's leaf certificate (the first of certs,
// DER) hashes to f.
func (f fingerprint) match(certs [][]byte) error {
	if len(certs) == 0 || len(certs[0]) == 0 {
		return fmt.Errorf("%w: peer presented no certificate", ErrFingerprintMismatch)
	}
	if got := fingerprintWith(f.Hash, certs[0]); got != f.Value {
		return ErrFingerprintMismatch
	}
	return nil
}

// fingerprintWith renders der's digest under hash the way SDP
// a=fingerprint does: colon-separated uppercase hex.
func fingerprintWith(hash string, der []byte) string {
	var sum []byte
	switch hash {
	case "sha-384":
		d := sha512.Sum384(der)
		sum = d[:]
	case "sha-512":
		d := sha512.Sum512(der)
		sum = d[:]
	default:
		d := sha256.Sum256(der)
		sum = d[:]
	}
	hexed := strings.ToUpper(hex.EncodeToString(sum))
	var b strings.Builder
	b.Grow(len(hexed) + len(sum))
	for i := 0; i < len(hexed); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexed[i : i+2])
	}
	return b.String()
}

// SRTPContexts returns the leg's inbound (decrypt) and outbound (encrypt)
// contexts, or ErrWebRTCNotReady before the handshake completes.
func (l *WebRTCLeg) SRTPContexts() (in, out *SRTPContext, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != legEstablished {
		return nil, nil, ErrWebRTCNotReady
	}
	return l.in, l.out, nil
}

// Conn returns the established media endpoint: reads yield SRTP/SRTCP
// packets from the browser, writes send them back over the selected
// candidate pair.
func (l *WebRTCLeg) Conn() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != legEstablished {
		return nil, ErrWebRTCNotReady
	}
	return l.srtpEP, nil
}

// Close releases the leg's socket, ICE agent and port reservation.
// Idempotent and safe from any goroutine.
func (l *WebRTCLeg) Close() error {
	// Claim the transition to closed and take the handles in one critical
	// section, then close them outside it: establish may still be running
	// and holding the lock briefly, and pion's Close paths can block.
	l.mu.Lock()
	if l.state == legClosed {
		l.mu.Unlock()
		return nil
	}
	l.set(legClosed, nil)
	dm, agent, mux, cancel := l.demux, l.agent, l.mux, l.cancel
	l.mu.Unlock()

	// From here on establish cannot store a new handle (keep refuses once
	// the state is legClosed), so this snapshot is complete; anything it
	// creates later it closes itself. Cancelling its context makes it
	// notice promptly instead of at its deadline.
	if cancel != nil {
		cancel()
	}
	close(l.closed)
	if dm != nil {
		_ = dm.Close()
	}
	if agent != nil {
		_ = agent.Close()
	}
	if mux != nil {
		// Closing the mux closes the underlying UDP socket.
		_ = mux.Close()
	}
	_ = l.conn.Close()
	l.pool.release(l.port)
	// Unblock anyone waiting on establishment, last: everything above has
	// already been released by the time Ready fires.
	l.readyOnce.Do(func() { close(l.ready) })
	return nil
}

// newICECredentials generates an RFC 5245-conformant ufrag/pwd pair. The
// lengths are the WebRTC norm (4-byte ufrag, 24-byte password) and the
// alphabet is base64url without padding, which is inside the ice-char set.
//
// These are secrets: an attacker who learns the pwd can answer
// connectivity checks and hijack the media path. They must never be logged
// at normal levels.
func newICECredentials() (ufrag, pwd string, err error) {
	buf := make([]byte, 3+18)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("media: ice credentials: %w", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(buf[:3]), enc.EncodeToString(buf[3:]), nil
}
