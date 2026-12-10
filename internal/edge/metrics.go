package edge

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/media"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Metrics are the edge proxy's counters and gauges.
//
// Deliberately free of high-cardinality labels: a Call-ID
// belongs in a log line or a trace, never in a metric, because each
// distinct value would create a permanent time series. Status classes are a
// bounded set; request methods and transports come off the wire, so they
// are bounded here (metricMethods, metricTransports) with one "OTHER"
// bucket each rather than labelled by whatever a client wrote
// (P2-EDG-002).
type Metrics struct {
	// requestsIn is a fixed table, one counter per known method (plus
	// OTHER) per known transport (plus OTHER): no request can add a row.
	requestsIn   [len(metricMethods) + 1][len(metricTransports) + 1]atomic.Uint64
	responsesOut sync.Map // status class ("2xx") → *atomic.Uint64

	registrations       atomic.Int64 // gauge
	subscriptions       atomic.Int64 // gauge
	registrationTotal   atomic.Uint64
	registrationFailure atomic.Uint64
	// registerAuthFailures counts failed REGISTER credential attempts
	// struck against their source (regguard.go).
	registerAuthFailures atomic.Uint64
	// registerUnanswered counts REGISTER attempts a switch node answered
	// with nothing; registerBreakerRejects counts REGISTERs answered 503
	// locally because every node's breaker was open.
	registerUnanswered     atomic.Uint64
	registerBreakerRejects atomic.Uint64

	dialogs        atomic.Int64 // gauge
	sessions       atomic.Int64 // gauge: calls holding a session slot
	draining       atomic.Int64 // gauge: 1 while the edge is in drain mode
	mediaSessions  atomic.Int64 // gauge
	webrtcSessions atomic.Int64 // gauge

	portFailures  atomic.Uint64
	iceFailures   atomic.Uint64
	dtlsFailures  atomic.Uint64
	handlerPanics atomic.Uint64

	// parseFailures counts messages sipgo's parser rejected on a read, one
	// counter per known transport plus OTHER (sipgolog.go).
	parseFailures [len(metricTransports) + 1]atomic.Uint64

	// upgradeFailures counts WS/WSS connections sipgo closed because the
	// request was not a WebSocket upgrade, same label set (sipgolog.go).
	upgradeFailures [len(metricTransports) + 1]atomic.Uint64

	// peerErrors counts sipgo transport and transaction errors triggered by a
	// remote peer, one counter per fixed kind (sipgolog.go).
	peerErrors [numPeerErrorKinds]atomic.Uint64

	// admissionDrops counts public requests dropped silently by the
	// admission policy, one counter per (fixed) reason (admission.go).
	admissionDrops [numDropReasons]atomic.Uint64

	// structureDrops counts public messages dropped over a structural cap,
	// indexed by fsip.Limit (structcap.go); LimitNone is never counted.
	structureDrops [fsip.NumLimits]atomic.Uint64

	// callsEnded counts confirmed calls by the reason they ended
	// (dialog.go), one counter per (fixed) reason.
	callsEnded [numEndReasons]atomic.Uint64

	// ackMissed counts 2xx ACKs that never came, by the plane that owed
	// them (ack.go), indexed by plane.
	ackMissed [2]atomic.Uint64

	// inviteRejects counts final responses the edge itself originated to an
	// out-of-dialog INVITE, one counter per (fixed) reason (invite.go).
	inviteRejects [numInviteRejects]atomic.Uint64

	// inviteFailures counts out-of-dialog INVITEs that ended without a
	// confirmed dialog, by leg, direction and class (invitefail.go).
	inviteFailures [numFailLegs][numFailDirs][numFailClasses]atomic.Uint64

	// registerBindingRejects counts 2xx REGISTER answers that did not
	// record a binding because the request did not prove what it claims,
	// one counter per (fixed) reason (registerproof.go).
	registerBindingRejects [numBindingRejects]atomic.Uint64

	// credentialMismatches counts public INVITE, MESSAGE and SUBSCRIBE
	// refused 403 for a credential no binding at the source proved, by
	// method (credentialcheck.go).
	credentialMismatches [numCredMethods]atomic.Uint64

	// streamConns is the gauge of open stream connections per transport
	// (streamTransports); streamRefused counts connections refused at
	// accept, streamClosed connections closed by policy, both by (fixed)
	// reason (stream.go).
	streamConns   [len(streamTransports)]atomic.Int64
	streamRefused [numStreamRefusals]atomic.Uint64
	streamClosed  [numStreamCloses]atomic.Uint64

	// carrierReqs counts requests of the carrier path by (carrier,
	// direction, method) — key "carrier/direction/method". The carrier is a
	// configured name or "unknown", the direction one of two, the method
	// folded like requestsIn, so the set is bounded.
	carrierReqs sync.Map // string → *atomic.Uint64

	// carrierRegs is the live carrier registration count per carrier name
	// (a configured name, so the set is bounded), replaced whole by
	// SetCarrierRegistrations.
	carrierRegsMu sync.Mutex
	carrierRegs   map[string]int64

	// Media byte/packet totals of finished sessions, folded in at call
	// teardown. A scrape adds the live sessions' own atomic counters on top
	// (rtpTotals). mediaMu makes "drop from live, add to finished" one step
	// against a scrape, so a session is never counted twice or missed.
	mediaMu      sync.Mutex
	liveMedia    map[any]func() media.Stats
	rtpPacketsRx atomic.Uint64
	rtpPacketsTx atomic.Uint64
	rtpBytesRx   atomic.Uint64
	rtpBytesTx   atomic.Uint64
	// rtpRejected counts RTP packets the media latches refused, finished
	// sessions only, per plane: public is media side A, private side B.
	rtpRejectedPublic  atomic.Uint64
	rtpRejectedPrivate atomic.Uint64
}

func NewMetrics() *Metrics { return &Metrics{} }

func bump(m *sync.Map, key string) {
	v, ok := m.Load(key)
	if !ok {
		v, _ = m.LoadOrStore(key, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

// metricOther is the label of the bucket every unknown method or
// transport is counted in.
const metricOther = "OTHER"

// metricMethods are the request methods counted under their own label: the
// methods sipgo names (RFC 3261 and its extensions). Anything else is
// OTHER.
var metricMethods = [...]sip.RequestMethod{
	sip.INVITE, sip.ACK, sip.CANCEL, sip.BYE, sip.REGISTER, sip.OPTIONS,
	sip.SUBSCRIBE, sip.NOTIFY, sip.REFER, sip.INFO, sip.MESSAGE, sip.PRACK,
	sip.UPDATE, sip.PUBLISH,
}

// metricTransports are the transports counted under their own label,
// matched case-insensitively and labelled in upper case as a Via writes
// them (RFC 3261 §20.42). Anything else is OTHER.
var metricTransports = [...]string{"UDP", "TCP", "TLS", "WS", "WSS"}

func methodIndex(method string) int {
	for i, m := range metricMethods {
		if string(m) == method {
			return i
		}
	}
	return len(metricMethods)
}

func transportIndex(transport string) int {
	for i, t := range metricTransports {
		if strings.EqualFold(t, transport) {
			return i
		}
	}
	return len(metricTransports)
}

// RequestIn counts one received request by method and transport, each
// folded into a bounded label set.
func (m *Metrics) RequestIn(method, transport string) {
	m.requestsIn[methodIndex(method)][transportIndex(transport)].Add(1)
}

// responseClassKeys are responsesOut's keys by code/100, boxed once: a
// string built per response, or a string variable converted to a map key,
// would allocate on every relayed response.
var responseClassKeys = [...]any{1: "1xx", 2: "2xx", 3: "3xx", 4: "4xx", 5: "5xx", 6: "6xx"}

func (m *Metrics) ResponseOut(code int) {
	if code < 100 || code > 699 {
		return
	}
	key := responseClassKeys[code/100]
	v, ok := m.responsesOut.Load(key)
	if !ok {
		v, _ = m.responsesOut.LoadOrStore(key, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

func (m *Metrics) Registered()         { m.registrationTotal.Add(1) }
func (m *Metrics) RegistrationFailed() { m.registrationFailure.Add(1) }

// RegisterAuthFailed counts one failed REGISTER credential attempt struck
// against its source.
func (m *Metrics) RegisterUnanswered()      { m.registerUnanswered.Add(1) }
func (m *Metrics) RegisterBreakerRejected() { m.registerBreakerRejects.Add(1) }
func (m *Metrics) RegisterAuthFailed()      { m.registerAuthFailures.Add(1) }
func (m *Metrics) SetRegistrations(n int)   { m.registrations.Store(int64(n)) }

// SetSubscriptions publishes the live subscription record count.
func (m *Metrics) SetSubscriptions(n int) { m.subscriptions.Store(int64(n)) }

func (m *Metrics) PortAllocationFailed() { m.portFailures.Add(1) }

// AdmissionDropped counts one public request dropped by admission.
func (m *Metrics) AdmissionDropped(r dropReason) { m.admissionDrops[r].Add(1) }

// CallEnded counts one confirmed call that ended, by reason.
func (m *Metrics) CallEnded(r endReason) { m.callsEnded[r].Add(1) }

// AckMissed counts one 2xx ACK that never arrived from plane p.
func (m *Metrics) AckMissed(p plane) { m.ackMissed[p].Add(1) }

// InviteRejected counts one out-of-dialog INVITE the edge refused itself.
func (m *Metrics) InviteRejected(r inviteReject) { m.inviteRejects[r].Add(1) }

// InviteFailed counts one out-of-dialog INVITE that never connected.
func (m *Metrics) InviteFailed(leg failLeg, dir int, class failClass) {
	m.inviteFailures[leg][dir][class].Add(1)
}

// CredentialMismatch counts one request refused for an unproved credential.
func (m *Metrics) CredentialMismatch(c credMethod) { m.credentialMismatches[c].Add(1) }

// RegisterBindingRejected counts one 2xx REGISTER that recorded no binding.
func (m *Metrics) RegisterBindingRejected(r bindingReject) { m.registerBindingRejects[r].Add(1) }

// StreamConnOpened and StreamConnClosed move the open-connection gauge of
// one stream transport.
func (m *Metrics) StreamConnOpened(transport string) {
	if i := streamIndex(transport); i >= 0 {
		m.streamConns[i].Add(1)
	}
}

func (m *Metrics) StreamConnClosed(transport string) {
	if i := streamIndex(transport); i >= 0 {
		m.streamConns[i].Add(-1)
	}
}

// StreamRefused counts one connection refused at accept.
func (m *Metrics) StreamRefused(r streamRefusal) { m.streamRefused[r].Add(1) }

// StreamClosed counts one connection closed by policy.
func (m *Metrics) StreamClosed(r streamClose) { m.streamClosed[r].Add(1) }

// CarrierRequest counts one request of the carrier path.
func (m *Metrics) CarrierRequest(carrier, direction, method string) {
	label := metricOther
	if i := methodIndex(method); i < len(metricMethods) {
		label = string(metricMethods[i])
	}
	bump(&m.carrierReqs, carrier+"/"+direction+"/"+label)
}

// SetCarrierRegistrations publishes the live carrier registration counts
// per carrier name.
func (m *Metrics) SetCarrierRegistrations(counts map[string]int) {
	next := make(map[string]int64, len(counts))
	for k, v := range counts {
		next[k] = int64(v)
	}
	m.carrierRegsMu.Lock()
	m.carrierRegs = next
	m.carrierRegsMu.Unlock()
}

// HandlerPanicked counts a SIP handler panic the guard recovered.
func (m *Metrics) HandlerPanicked() { m.handlerPanics.Add(1) }

// ParseFailed counts one read sipgo's parser rejected, by transport (folded
// into the bounded label set).
func (m *Metrics) ParseFailed(transport string) { m.parseFailures[transportIndex(transport)].Add(1) }

// UpgradeFailed counts one failed WebSocket upgrade, by transport (folded
// into the bounded label set).
func (m *Metrics) UpgradeFailed(transport string) {
	m.upgradeFailures[transportIndex(transport)].Add(1)
}

// PeerError counts one sipgo transport or transaction error triggered by a
// remote peer, by fixed kind (sipgolog.go).
func (m *Metrics) PeerError(kind string) {
	if i := peerErrorKindIndex(kind); i >= 0 {
		m.peerErrors[i].Add(1)
	}
}

// StructureDropped counts one public message dropped over a structural cap.
func (m *Metrics) StructureDropped(l fsip.Limit) {
	if l > fsip.LimitNone && l < fsip.NumLimits {
		m.structureDrops[l].Add(1)
	}
}

// SetSessions publishes the dialog table's session count.
func (m *Metrics) SetSessions(n int) { m.sessions.Store(int64(n)) }

// SetDraining publishes the drain-mode gauge.
func (m *Metrics) SetDraining(on bool) {
	if on {
		m.draining.Store(1)
	} else {
		m.draining.Store(0)
	}
}

func (m *Metrics) DialogStarted() { m.dialogs.Add(1) }
func (m *Metrics) DialogEnded()   { m.dialogs.Add(-1) }

// MediaStarted counts a confirmed session and registers its counters as
// live: key identifies the session and stats reads its atomic counters.
func (m *Metrics) MediaStarted(webrtc bool, key any, stats func() media.Stats) {
	m.mediaSessions.Add(1)
	if webrtc {
		m.webrtcSessions.Add(1)
	}
	m.mediaMu.Lock()
	if m.liveMedia == nil {
		m.liveMedia = map[any]func() media.Stats{}
	}
	m.liveMedia[key] = stats
	m.mediaMu.Unlock()
}

// MediaEnded moves a finished session from live to the process totals and
// drops the gauges. The final counters are read again under mediaMu, after
// the session closed: counters only grow, so the folded value is never below
// what an earlier scrape saw live and the totals never go backwards.
func (m *Metrics) MediaEnded(webrtc bool, key any, stats func() media.Stats) {
	m.mediaSessions.Add(-1)
	if webrtc {
		m.webrtcSessions.Add(-1)
	}
	m.mediaMu.Lock()
	defer m.mediaMu.Unlock()
	if _, ok := m.liveMedia[key]; !ok {
		return
	}
	delete(m.liveMedia, key)
	st := stats()
	m.rtpRejectedPublic.Add(st.A.RTPRejected)
	m.rtpRejectedPrivate.Add(st.B.RTPRejected)
	t := st.Total()
	m.rtpPacketsRx.Add(t.RTPPacketsRx)
	m.rtpPacketsTx.Add(t.RTPPacketsTx)
	m.rtpBytesRx.Add(t.RTPBytesRx)
	m.rtpBytesTx.Add(t.RTPBytesTx)
}

// rtpTotals is the finished sessions' totals plus the live sessions'
// current counters, sampled now.
func (m *Metrics) rtpTotals() (t media.LegStats, rejectedPublic, rejectedPrivate uint64) {
	m.mediaMu.Lock()
	defer m.mediaMu.Unlock()
	rejectedPublic, rejectedPrivate = m.rtpRejectedPublic.Load(), m.rtpRejectedPrivate.Load()
	t = media.LegStats{
		RTPPacketsRx: m.rtpPacketsRx.Load(),
		RTPPacketsTx: m.rtpPacketsTx.Load(),
		RTPBytesRx:   m.rtpBytesRx.Load(),
		RTPBytesTx:   m.rtpBytesTx.Load(),
	}
	for _, stats := range m.liveMedia {
		st := stats()
		rejectedPublic += st.A.RTPRejected
		rejectedPrivate += st.B.RTPRejected
		l := st.Total()
		t.RTPPacketsRx += l.RTPPacketsRx
		t.RTPPacketsTx += l.RTPPacketsTx
		t.RTPBytesRx += l.RTPBytesRx
		t.RTPBytesTx += l.RTPBytesTx
	}
	return t, rejectedPublic, rejectedPrivate
}

// WebRTCFailure classifies a browser-leg failure as ICE or DTLS, so an
// operator can tell "the browser never reached us" from "it reached us and
// the handshake failed" — very different problems.
func (m *Metrics) WebRTCFailure(err error) {
	if err == nil {
		return
	}
	switch {
	case errors.Is(err, media.ErrDTLSHandshake), errors.Is(err, media.ErrFingerprintMismatch):
		m.dtlsFailures.Add(1)
	default:
		// ICE is the catch-all: media.ErrICEFailed, ErrWebRTCNotReady, and
		// a leg closed before it established all mean the browser's media
		// never reached us.
		m.iceFailures.Add(1)
	}
}

// Snapshot is the flat view the admin API and the Prometheus exporter
// render.
type Snapshot struct {
	ActiveRegistrations  int64
	ActiveSubscriptions  int64
	ActiveDialogs        int64
	ActiveSessions       int64
	ActiveMediaSessions  int64
	ActiveWebRTCSessions int64

	// Draining is true while the edge refuses new carrier calls (drain.go).
	Draining bool

	RegistrationTotal   uint64
	RegistrationFailure uint64
	// RegisterAuthFailures is the failed REGISTER credential attempts
	// struck against their source (shield.register_ban).
	RegisterAuthFailures uint64
	// RegisterUnanswered and RegisterBreakerRejects: see Metrics.
	RegisterUnanswered     uint64
	RegisterBreakerRejects uint64

	RequestsIn   map[string]uint64
	ResponsesOut map[string]uint64

	RTPPacketsRx uint64
	RTPPacketsTx uint64
	RTPBytesRx   uint64
	RTPBytesTx   uint64
	// RTPRejectedPublic and RTPRejectedPrivate count RTP packets the media
	// latch refused on the public (side A) and private (side B) plane.
	RTPRejectedPublic  uint64
	RTPRejectedPrivate uint64

	MediaPortAllocationFailures uint64
	WebRTCICEFailures           uint64
	WebRTCDTLSFailures          uint64
	HandlerPanics               uint64

	// ParseFailures is keyed by upper-case transport (or OTHER); every
	// transport is present, zero or not.
	ParseFailures map[string]uint64

	// UpgradeFailures counts WebSocket upgrades sipgo rejected, keyed like
	// ParseFailures.
	UpgradeFailures map[string]uint64

	// PeerErrors counts sipgo transport and transaction errors triggered by a
	// remote peer, keyed by kind (peerErrorKindLabels); every kind is present,
	// zero or not.
	PeerErrors map[string]uint64

	// AdmissionDrops is keyed by drop reason (dropReasonLabels); every
	// reason is present, zero or not.
	AdmissionDrops map[string]uint64

	// StructureDrops is keyed by structural cap (fsip.Limit's String: via,
	// route, record_route, header_line, headers); every cap is present, zero
	// or not.
	StructureDrops map[string]uint64

	// CallsEnded is keyed by end reason (endReasonLabels), InviteRejects by
	// reject reason (inviteRejectLabels); every reason is present, zero or
	// not.
	CallsEnded    map[string]uint64
	InviteRejects map[string]uint64
	// InviteFailures is keyed "leg/direction/class" (failLegLabels,
	// failDirLabels, failClassLabels); every combination is present.
	InviteFailures map[string]uint64

	// RegisterBindingRejects is keyed by reason (bindingRejectLabels); every
	// reason is present, zero or not.
	RegisterBindingRejects map[string]uint64

	// CredentialMismatches is keyed by method (credMethodLabels); every
	// method is present, zero or not.
	CredentialMismatches map[string]uint64

	// AckMissed is the 2xx ACKs that never came, keyed by the plane that
	// owed them ("public", "private"); both are always present.
	AckMissed map[string]uint64

	// StreamConnections is the open stream connections by lower-case
	// transport (tcp, tls, ws, wss), every one present. StreamRefused is
	// keyed by refusal reason and StreamClosed by policy-close reason, every
	// reason present.
	StreamConnections map[string]int64
	StreamRefused     map[string]uint64
	StreamClosed      map[string]uint64

	// CarrierRequests is keyed "carrier/direction/method".
	CarrierRequests map[string]uint64

	// CarrierRegistrations is the live registration count per carrier.
	CarrierRegistrations map[string]int64
}

func (m *Metrics) Snapshot() Snapshot {
	rtp, rejPub, rejPriv := m.rtpTotals()
	s := Snapshot{
		ActiveRegistrations:    m.registrations.Load(),
		ActiveSubscriptions:    m.subscriptions.Load(),
		ActiveDialogs:          m.dialogs.Load(),
		ActiveSessions:         m.sessions.Load(),
		ActiveMediaSessions:    m.mediaSessions.Load(),
		ActiveWebRTCSessions:   m.webrtcSessions.Load(),
		Draining:               m.draining.Load() == 1,
		RegistrationTotal:      m.registrationTotal.Load(),
		RegistrationFailure:    m.registrationFailure.Load(),
		RegisterAuthFailures:   m.registerAuthFailures.Load(),
		RegisterUnanswered:     m.registerUnanswered.Load(),
		RegisterBreakerRejects: m.registerBreakerRejects.Load(),
		RequestsIn:             map[string]uint64{},
		ResponsesOut:           map[string]uint64{},
		RTPPacketsRx:           rtp.RTPPacketsRx,
		RTPPacketsTx:           rtp.RTPPacketsTx,
		RTPBytesRx:             rtp.RTPBytesRx,
		RTPBytesTx:             rtp.RTPBytesTx,
		RTPRejectedPublic:      rejPub,
		RTPRejectedPrivate:     rejPriv,

		MediaPortAllocationFailures: m.portFailures.Load(),
		HandlerPanics:               m.handlerPanics.Load(),
		WebRTCICEFailures:           m.iceFailures.Load(),
		WebRTCDTLSFailures:          m.dtlsFailures.Load(),
		AdmissionDrops:              map[string]uint64{},
		StructureDrops:              map[string]uint64{},
		CallsEnded:                  map[string]uint64{},
		InviteRejects:               map[string]uint64{},
		InviteFailures:              map[string]uint64{},
		RegisterBindingRejects:      map[string]uint64{},
		CredentialMismatches:        map[string]uint64{},
		AckMissed:                   map[string]uint64{},
		ParseFailures:               map[string]uint64{},
		UpgradeFailures:             map[string]uint64{},
		PeerErrors:                  map[string]uint64{},
		CarrierRequests:             map[string]uint64{},
		CarrierRegistrations:        map[string]int64{},
		StreamConnections:           map[string]int64{},
		StreamRefused:               map[string]uint64{},
		StreamClosed:                map[string]uint64{},
	}
	for i, t := range streamTransports {
		s.StreamConnections[t] = m.streamConns[i].Load()
	}
	for r := range m.streamRefused {
		s.StreamRefused[streamRefusalLabels[r]] = m.streamRefused[r].Load()
	}
	for r := 1; r < len(m.streamClosed); r++ {
		s.StreamClosed[streamCloseLabels[r]] = m.streamClosed[r].Load()
	}
	m.carrierRegsMu.Lock()
	for k, v := range m.carrierRegs {
		s.CarrierRegistrations[k] = v
	}
	m.carrierRegsMu.Unlock()
	m.carrierReqs.Range(func(k, v any) bool {
		s.CarrierRequests[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	for i := range m.parseFailures {
		label := metricOther
		if i < len(metricTransports) {
			label = metricTransports[i]
		}
		s.ParseFailures[label] = m.parseFailures[i].Load()
		s.UpgradeFailures[label] = m.upgradeFailures[i].Load()
	}
	for i, label := range peerErrorKindLabels {
		s.PeerErrors[label] = m.peerErrors[i].Load()
	}
	for r := range m.admissionDrops {
		s.AdmissionDrops[dropReasonLabels[r]] = m.admissionDrops[r].Load()
	}
	for l := fsip.LimitNone + 1; l < fsip.NumLimits; l++ {
		s.StructureDrops[l.String()] = m.structureDrops[l].Load()
	}
	for r := range m.callsEnded {
		s.CallsEnded[endReasonLabels[r]] = m.callsEnded[r].Load()
	}
	for p := range m.ackMissed {
		s.AckMissed[plane(p).String()] = m.ackMissed[p].Load()
	}
	for r := range m.inviteRejects {
		s.InviteRejects[inviteRejectLabels[r]] = m.inviteRejects[r].Load()
	}
	for l := range m.inviteFailures {
		for d := range m.inviteFailures[l] {
			for c := range m.inviteFailures[l][d] {
				s.InviteFailures[failLegLabels[l]+"/"+failDirLabels[d]+"/"+failClassLabels[c]] = m.inviteFailures[l][d][c].Load()
			}
		}
	}
	for r := range m.registerBindingRejects {
		s.RegisterBindingRejects[bindingRejectLabels[r]] = m.registerBindingRejects[r].Load()
	}
	for c := range m.credentialMismatches {
		s.CredentialMismatches[credMethodLabels[c]] = m.credentialMismatches[c].Load()
	}
	for i := range m.requestsIn {
		method := metricOther
		if i < len(metricMethods) {
			method = string(metricMethods[i])
		}
		for j := range m.requestsIn[i] {
			n := m.requestsIn[i][j].Load()
			if n == 0 {
				continue // as before: a label pair appears once it is counted
			}
			transport := metricOther
			if j < len(metricTransports) {
				transport = metricTransports[j]
			}
			s.RequestsIn[method+"/"+transport] = n
		}
	}
	m.responsesOut.Range(func(k, v any) bool {
		s.ResponsesOut[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	return s
}
