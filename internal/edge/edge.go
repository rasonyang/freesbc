package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/hep"
	"github.com/freesbc/freesbc/internal/media"
	"github.com/freesbc/freesbc/internal/shield"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Server is the edge proxy: public SIP listeners, one or more upstream
// FreeSWITCHes, a registration binding table and the media plane that
// anchors every call.
type Server struct {
	store *config.Store
	log   *slog.Logger

	// boot is the snapshot the plane was built from (store.Current() in
	// New). Restart-only settings are read from it and never from the
	// store: the listener set, the TLS certificate file paths, the media
	// planes. The shield reads its hot settings from the store itself;
	// edge.switch, edge.switch_carrier_port, edge.carriers and
	// edge.carrier_sources are applied by a reload through PrepareReload.
	// Written once in New.
	boot *config.Config

	// tls holds the top-level tls pair shared by the edge's tls and wss
	// listeners and the remote admin HTTPS listener (tlsholder.go); nil
	// when the top-level tls section is absent. tlsCheckEvery overrides
	// tlsCheckInterval in tests when non-zero.
	tls           *tlsHolder
	tlsCheckEvery time.Duration

	// privAddr is the private SIP socket: Config.PrivateAddr, unless a test
	// overrode it with WithPrivateAddr. Written once in New.
	privAddr netip.AddrPort
	// shared is true when the private socket IS the public udp listener
	// (the single-IP layout: private.ip equals public.bind, one socket at
	// private.ip:<edge.listen.udp>). Run then binds that one socket, with no private
	// BPF filter, and the read filter tells the two sides apart by the
	// source IP alone (trusted). It is derived from the bound addresses, so
	// a test that points the private socket at the public one gets the mode
	// too. Written once in New.
	shared bool

	topo *topology

	// pool is the switch pool (topology.go): edge.switch and
	// edge.switch_carrier_port, and the nodes a reload removed that are
	// still in use. A reload (swapSwitches) and the retiring sweep
	// (sweepRetiring) store a new one under poolMu; readers load it
	// (switches) without a lock.
	pool   atomic.Pointer[switchPool]
	poolMu sync.Mutex
	// retireIdle is when sweepRetiring first found each retiring node, past
	// its grace, unused, with no use found since; guarded by poolMu.
	retireIdle map[string]time.Time

	// cancelLingers counts INVITE and re-INVITE transactions held in the
	// background for a late final (lingerForFinal, maxCancelLingers).
	cancelLingers atomic.Int64

	// carriers is the carrier directory: what edge.carriers and
	// edge.carrier_sources say (carrierView) and what they resolve to, one
	// snapshot behind an atomic pointer that a reload swaps (carrierdns.go).
	// Its clamp reads the switch pool (isSwitchIP). carrierConns dials and
	// pools the tcp and tls connections to carriers (carrierconn.go). Both
	// are written once in New.
	carriers     *carrierDirectory
	carrierConns *carrierConns

	// carrierRegs holds the switch's live registrations at carriers
	// (carrierreg.go), by token. Separate from loc, the client table.
	carrierRegs *carrierRegTable

	pubPool  *media.PlanePool
	privPool *media.PlanePool
	identity *media.DTLSIdentity

	loc     *Location
	dialogs *dialogTable

	// draining refuses new carrier calls and carrier OPTIONS (drain.go). Runtime state
	// only: never in config, and a restart starts not draining.
	drain drainState
	// subs is the SUBSCRIBE dialog records (subscribe.go); subWarn spaces
	// the WARN of a subscription cap reject.
	subs    *subTable
	subWarn subCapWarner
	// afterSubBegin is a test seam, called between the insertion of a
	// subscription record and the re-check of its binding.
	afterSubBegin atomic.Pointer[func()]
	metrics       *Metrics

	// upstreamCooldown is the passive health penalty of the switch nodes
	// (see cooldown.go).
	upstreamCooldown *cooldownTable

	srv    *sipgo.Server
	client *sipgo.Client

	shield   *shield.Shield
	shieldMu sync.RWMutex // guards the assignment in Run against ShieldStats

	// marker stamps requests that reach the trusted private bind and
	// recognises the stamp again in guard. It is the only carrier of "which local socket did this arrive on"; see
	// arrival.go. Created in New, never replaced.
	marker *arrivalMarker

	// hep mirrors SIP signaling to HOMER; nil when the hep section is off
	// (hepmirror.go). Written once in New.
	hep *hepMirror

	// prov records INVITE responses in wire order, to replay provisionals
	// sipgo's per-response goroutines let a 200 overtake (prov.go).
	prov provTable

	webrtcEnabled bool

	// rtpTimeout is the media silence timeout in nanoseconds: the
	// rtpSilenceTimeout constant unless a test shortened it with
	// setRTPTimeout. Pools read it for every new session.
	rtpTimeout atomic.Int64

	// iceDisconnectedTimeout and iceFailedTimeout override the ICE
	// connection-state timers for new browser legs (nanoseconds). Zero
	// means the production iceDisconnectedTimeout and iceFailedTimeout
	// constants in internal/media; only tests set them with setICETimeout.
	iceDisconnectedTimeout atomic.Int64
	iceFailedTimeout       atomic.Int64

	// inviteBackstop, when non-zero, replaces inviteTimeout as the INVITE
	// backstop (nanoseconds). Only tests set it: the 5-minute default is
	// otherwise untestable.
	inviteBackstop atomic.Int64

	// ackWait, when non-zero, replaces ackTimeout as how long an answer
	// owed in an ACK or PRACK may stay outstanding (nanoseconds). Only
	// tests set it.
	ackWait atomic.Int64

	// byeWait, when non-zero, replaces shutdownByeWait (nanoseconds). Only
	// tests set it.
	byeWait atomic.Int64

	// ackMiss keeps the recent 2xx ACK misses (ack.go).
	ackMiss ackMissTracker

	// ready is closed once every listener is bound and served, and every
	// UDP listener is in sipgo's connection pool (see awaitUDPServing).
	// Ready reports it; it is also the happens-before edge the tests use to
	// read srv and client safely.
	ready chan struct{}

	// early counts, per public source IP, the INVITEs this proxy has taken
	// media for and not yet seen answered (see admitEarly).
	earlyMu sync.Mutex
	early   map[netip.Addr]int

	// inviteLimiter is the global new-INVITE bucket behind
	// shield.invite_rate_limit; capWarn rate-limits the WARN of each
	// admission-control reject (invite.go beginDialog).
	inviteLimiter *shield.Limiter
	capWarn       capWarner

	// dropWarned limits admission-drop WARNs to one per source IP and
	// reason; enumLimit is the REGISTER enumeration limit (admission.go).
	dropWarned *warnOnce
	// dropSummary accumulates admission drops, struck malformed reads and
	// struck connections between two summary WARNs (admissionSummaryEvery).
	dropSummary *dropSummary
	// credWarn limits the WARN for refused call-path credentials
	// (credentialcheck.go).
	credWarn credWarner
	// structWarn limits the WARN for public messages dropped over a
	// structural cap (structcap.go) the same way.
	structWarn credWarner
	// unroutable rate-limits the WARN for a response dropped because its
	// top Via is not FreeSBC's (logUnroutable).
	unroutable unroutableLog
	enumLimit  *enumLimiter
	// regGuard remembers the challenges relayed to public REGISTER
	// sources, so failed credential attempts can be struck (regguard.go).
	regGuard *regGuard

	// streams counts open tcp/tls/ws/wss connections for the caps; streamLim
	// is the bounds they live under (stream.go). Tests shorten streamLim
	// before Run.
	streams   *streamTable
	streamLim streamLimits
	// fwd maps a ws/wss connection from a same-host proxy to the client
	// address it reported; isLocal says what a local address is
	// (forwarded.go).
	fwd     *forwardTable
	isLocal func(netip.Addr) bool
	// ack2xxWait bounds drainAcks after a 2xx (ack2xxDrainWait); tests
	// shorten it before Run.
	ack2xxWait time.Duration
}

const (
	// rtpSilenceTimeout tears a call down after this much RTP silence. For
	// a plain call, and for a browser call whose ICE checks still answer, it
	// is the automatic reclaim of a confirmed call whose media stopped.
	rtpSilenceTimeout = 5 * time.Minute

	// switchCooldown is how long a switch node that answered nothing is
	// skipped in favour of its alternatives (passive; see cooldown.go).
	switchCooldown = 30 * time.Second

	// ack2xxDrainWait is how long drainAcks waits, after a 2xx final, for
	// an ACK that reuses the INVITE branch. Such an ACK follows the 2xx by
	// one round trip; sipgo keeps the transaction for Timer L (32 s), and
	// waiting all of it held one goroutine per INVITE for 32 s (#170).
	ack2xxDrainWait = 8 * time.Second
)

// Option customises New.
type Option func(*options)

type options struct {
	privateAddr   netip.AddrPort
	isLocal       func(netip.Addr) bool
	hep           *hep.Sender
	tlsCheckEvery time.Duration
}

// WithPrivateAddr overrides the private SIP socket, which is otherwise the
// Config.PrivateAddr (private.ip:5060, or private.ip:<edge.listen.udp> in the
// single-IP layout). It is a TEST SEAM: tests run the whole topology on one
// host and need to separate the private socket from the switch and the
// public side by port. The address is used for both the bind and the
// advertised side, and its IP replaces private.ip for media.
func WithPrivateAddr(a netip.AddrPort) Option {
	return func(o *options) { o.privateAddr = a }
}

// WithTLSCheckInterval overrides how often the background TLS check re-reads
// the top-level tls files from disk (tlsCheckInterval). It is a TEST SEAM.
func WithTLSCheckInterval(d time.Duration) Option {
	return func(o *options) { o.tlsCheckEvery = d }
}

// withLocalAddrs overrides what counts as a local address for the same-host
// proxy rule (forwarded.go). It is a TEST SEAM: the suite runs on loopback,
// where every client is local, and needs a source that is not.
func withLocalAddrs(isLocal func(netip.Addr) bool) Option {
	return func(o *options) { o.isLocal = isLocal }
}

// udpMTUOnce raises sipgo's UDP send ceiling, once per process.
var udpMTUOnce sync.Once

// raiseUDPSendLimit lifts the size at which sipgo refuses to send a SIP
// message over UDP.
//
// sipgo defaults to UDPMTUSize=1500 and refuses anything above
// UDPMTUSize-200, i.e. 1300 bytes. That is a faithful reading of RFC 3261
// §18.1.1 ("larger than 1300 bytes and the path MTU is unknown ... MUST be
// sent using a congestion-controlled transport"), and it is unusable here:
// a perfectly ordinary FreeSWITCH INVITE — five codecs, the usual Allow /
// Supported / User-Agent set, and the proxy's own Via and two
// Record-Routes on top — clears 1300 bytes easily. Verified against a live
// FreeSWITCH: every inbound call failed with "size of packet larger than
// MTU" before this.
//
// The RFC's remedy is to switch to TCP, which is not available: the
// upstream transport is UDP by design in this phase, and a UDP phone
// cannot be switched either. So FreeSBC does what every production SIP
// element does on UDP — send the datagram and let IP fragmentation carry
// it — while keeping a real ceiling rather than none: 8 KiB is far above
// any legitimate SIP message and far below anything that could be used to
// amplify traffic.
//
// This is a process-wide setting in sipgo with no per-user-agent override.
func raiseUDPSendLimit() {
	udpMTUOnce.Do(func() {
		if sip.UDPMTUSize < 8192 {
			sip.UDPMTUSize = 8192
		}
	})
}

// New builds the proxy from the current config. It binds nothing; Run
// does that. It loads the tls carriers' certificate files, so a missing or
// malformed one fails it, naming the carrier.
func New(store *config.Store, log *slog.Logger, opts ...Option) (*Server, error) {
	cfg := store.Current()
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	priv := cfg.PrivateAddr()
	if o.privateAddr.IsValid() {
		priv = o.privateAddr
	}
	view, err := newCarrierView(cfg.CarrierList(), cfg.CarrierSourceNets())
	if err != nil {
		return nil, err
	}
	topo := buildTopology(cfg, priv)
	pool := newSwitchPool(switchEndpoints(cfg), nil)
	shared := cfg.Edge.Listen.UDP != 0 &&
		netip.AddrPortFrom(cfg.PublicBind().Unmap(), uint16(cfg.Edge.Listen.UDP)) == netip.AddrPortFrom(priv.Addr().Unmap(), priv.Port())
	marker, err := newArrivalMarker()
	if err != nil {
		return nil, err
	}
	raiseUDPSendLimit()
	var mirror *hepMirror
	if o.hep != nil {
		mirror = &hepMirror{sender: o.hep, redact: cfg.HEPRedact(), bind: cfg.PublicBind(), pub: cfg.PublicIP(),
			advPorts: hepAdvPorts(cfg)}
		installHEPTracer()
	}
	s := &Server{
		hep:              mirror,
		store:            store,
		boot:             cfg,
		privAddr:         priv,
		shared:           shared,
		log:              slog.New(newRedactHandler(log.Handler())).With("component", "proxy"),
		topo:             topo,
		carrierRegs:      newCarrierRegTable(),
		loc:              NewLocation(),
		metrics:          NewMetrics(),
		upstreamCooldown: newCooldownTable(),
		marker:           marker,
		ready:            make(chan struct{}),
		early:            map[netip.Addr]int{},
		dropWarned:       newWarnOnce(maxWarnedSources),
		dropSummary:      &dropSummary{},
		enumLimit:        newEnumLimiter(),
		regGuard:         newRegGuard(),
		inviteLimiter:    shield.NewLimiter(),
		webrtcEnabled:    cfg.WebRTC(),
		streams:          newStreamTable(),
		fwd:              newForwardTable(),
		isLocal:          o.isLocal,
		streamLim:        defaultStreamLimits(),
		ack2xxWait:       ack2xxDrainWait,
		tlsCheckEvery:    o.tlsCheckEvery,
	}
	s.tls = newTLSHolder(cfg.TLS, s.log)
	if s.isLocal == nil {
		s.isLocal = snapshotLocalAddrs().isLocal
	}
	s.pool.Store(pool)
	if mirror != nil && shared {
		mirror.toSwitch = s.isSwitchIP
	}
	s.carriers = newCarrierDirectory(cfg, view, priv.Addr(), s.isSwitchIP, log.With("component", "carriers"))
	s.carrierConns = newCarrierConns(s, cfg.PublicBind())
	s.rtpTimeout.Store(int64(rtpSilenceTimeout))
	s.pubPool, s.privPool = newMediaPools(cfg, topo, priv, s.log, s.mediaTimeout)
	s.dialogs = newDialogTable(s.metrics, s.log)
	s.subs = newSubTable(s.metrics)
	// A subscription belongs to a registration binding: when the binding
	// goes (un-REGISTER, WebSocket close, expiry) its records go too.
	s.loc.SetOnRemove(s.subs.dropTokens)
	s.dialogs.onMediaEnd = s.byeBothEnds
	if s.webrtcEnabled {
		s.identity, err = media.ProcessDTLSIdentity()
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// PrepareReload is config.Watch's pre-publish hook, which app wires: it
// readies the edge for a candidate config whose edge.switch,
// edge.switch_carrier_port, edge.carriers or edge.carrier_sources differ from
// the ones it runs (issues #424, #425). It checks the four keys together
// against the restart-only settings the process started with
// (config.ValidateReload: a node at the private socket fails there), fails
// new switch nodes saved together with a move of the private socket
// (config.ValidateSwitchSocket) and, in the single-IP layout, a literal
// carrier or carrier source at a retiring node's IP (checkRetiringCarriers),
// and builds the new carrier view, loading every tls carrier's certificate
// files. It changes nothing: an error fails the reload and the edge keeps
// its switches and carriers. apply, called once the config is
// published, swaps the switch pool (swapSwitches), adds the side a first tcp
// or tls carrier needs and swaps the carrier view in, so a new out-of-dialog
// request follows them at once. Nothing live is torn down: a dialog keeps
// what it was routed by, a removed node retires while it is in use, and a
// removed carrier's connection and registrations end on their own. apply is
// nil when none of the keys changed.
func (s *Server) PrepareReload(next *config.Config) (apply func(), err error) {
	cur := s.carriers.snapshot()
	carriers := !slices.Equal(cur.carriers, next.CarrierList()) || !slices.Equal(cur.extra, next.CarrierSourceNets())
	nodes := switchEndpoints(next)
	// Only the watcher changes the live nodes, so they cannot change
	// between here and apply.
	switches := !maps.Equal(s.switches().nodes, nodes)
	if !carriers && !switches {
		return nil, nil
	}
	if err := config.ValidateReload(s.boot, next); err != nil {
		return nil, err
	}
	if switches {
		if err := config.ValidateSwitchSocket(s.boot, next); err != nil {
			return nil, err
		}
	}
	if err := s.checkRetiringCarriers(nodes, next); err != nil {
		return nil, err
	}
	var view *carrierView
	if carriers {
		if view, err = newCarrierView(next.CarrierList(), next.CarrierSourceNets()); err != nil {
			// It names the files: a path written with ${VAR} must not echo
			// its expanded value into the reload status (/api/status, the
			// config_reload_failed condition).
			return nil, errors.New(next.RedactEnv(err.Error()))
		}
	}
	return func() {
		// The switches first: the carrier view's new DNS names are then
		// resolved against the new pool's clamp.
		if switches {
			s.swapSwitches(nodes)
		}
		if view != nil {
			s.topo.addCarrierSides(view.carriers)
			s.carriers.swap(view)
			s.log.Info("carriers reloaded", "carriers", len(view.carriers), "carrier_sources", len(view.extra))
		}
	}, nil
}

// mediaTimeout is the RTP silence timeout for a new media session.
func (s *Server) mediaTimeout() time.Duration { return time.Duration(s.rtpTimeout.Load()) }

// setRTPTimeout shortens the RTP silence timeout. Tests only: the
// production value is the rtpSilenceTimeout constant.
func (s *Server) setRTPTimeout(d time.Duration) { s.rtpTimeout.Store(int64(d)) }

// setICETimeout shortens the ICE disconnected and failed timeouts for new
// browser legs. Tests only: the production values are the
// iceDisconnectedTimeout and iceFailedTimeout constants in
// internal/media.
func (s *Server) setICETimeout(disconnected, failed time.Duration) {
	s.iceDisconnectedTimeout.Store(int64(disconnected))
	s.iceFailedTimeout.Store(int64(failed))
}

// iceTimeouts returns the test overrides for new browser legs; zero means
// the production defaults in internal/media.
func (s *Server) iceTimeouts() (disconnected, failed time.Duration) {
	return time.Duration(s.iceDisconnectedTimeout.Load()), time.Duration(s.iceFailedTimeout.Load())
}

// inviteBudget is the INVITE backstop: inviteTimeout unless a test
// shortened it.
func (s *Server) inviteBudget() time.Duration {
	if d := s.inviteBackstop.Load(); d > 0 {
		return time.Duration(d)
	}
	return inviteTimeout
}

// ackTimeout is how long FreeSBC waits for the answer it owes the callee
// (offerless INVITE or re-INVITE, answer in the ACK): RFC 3261 Timer H,
// the time after which the callee gives up on the ACK itself.
const ackTimeout = 32 * time.Second

// ackBudget is ackTimeout unless a test shortened it.
func (s *Server) ackBudget() time.Duration {
	if d := s.ackWait.Load(); d > 0 {
		return time.Duration(d)
	}
	return ackTimeout
}

// Metrics exposes the proxy's counters.
func (s *Server) Metrics() *Metrics { return s.metrics }

// ActiveCalls is the number of proxied dialogs currently tracked.
func (s *Server) ActiveCalls() int { return s.dialogs.count() }

// Registrations is one page of the live client bindings, optionally
// filtered by user, with the total matching. See Location.Registrations.
func (s *Server) Registrations(user string, limit, offset int) ([]RegistrationInfo, int) {
	return s.loc.Registrations(user, limit, offset)
}

// CarrierRegistrations lists the switch's live registrations at carriers.
func (s *Server) CarrierRegistrations() []CarrierRegistrationInfo {
	return s.carrierRegs.snapshot()
}

// SwitchNodes reports the passive health of every configured switch node,
// sorted by address, then of every retiring one (removed by a reload and
// still in use), sorted by address and marked Retiring.
func (s *Server) SwitchNodes() []SwitchNodeInfo {
	p, now := s.switches(), time.Now()
	out := s.upstreamCooldown.snapshot(p.names, now)
	for _, n := range s.upstreamCooldown.snapshot(p.retiringNames(), now) {
		n.Retiring = true
		out = append(out, n)
	}
	return out
}

// Carriers reports the resolution state of every configured carrier, sorted
// by name.
func (s *Server) Carriers() []CarrierInfo { return s.carriers.snapshotInfo() }

// SetDraining enters (on) or leaves (!on) drain mode and reports whether the
// state changed. See drain.go.
func (s *Server) SetDraining(on bool) (changed bool) {
	changed = s.drain.set(on)
	if changed {
		s.metrics.SetDraining(on)
		if on {
			s.log.Info("edge drain entered", "active_calls", s.ActiveCalls())
		} else {
			s.log.Info("edge drain left", "active_calls", s.ActiveCalls())
		}
	}
	return changed
}

// DrainState reports whether the edge is draining and, if so, since when
// (the zero time otherwise).
func (s *Server) DrainState() (draining bool, since time.Time) { return s.drain.get() }

// Calls lists the confirmed dialogs ActiveCalls counts, for the admin call
// list.
func (s *Server) Calls() []CallRecord { return s.dialogs.calls() }

// PortStats is the RTP port usage of the public and private media pools
// together: pairs allocated and pairs the two ranges hold. With a shared
// socket both pools bind the one address over the one range, so the range
// is counted once: a call still holds two pairs, but the total is the
// range's own pair count.
func (s *Server) PortStats() (inUse, total int) {
	pu, pt := s.pubPool.Stats()
	qu, qt := s.privPool.Stats()
	if s.shared {
		return pu + qu, pt
	}
	return pu + qu, pt + qt
}

// ShieldStats is the shield's drop counters for the admin API. It is the
// zero value until Run has created the shield.
func (s *Server) ShieldStats() shield.Stats {
	s.shieldMu.RLock()
	sh := s.shield
	s.shieldMu.RUnlock()
	if sh == nil {
		return shield.Stats{DropsByReason: map[string]int64{}}
	}
	return sh.Stats()
}

// Bans is one page of the shield's live bans, the total, and the cumulative
// ban additions refused at the table cap. Before Run has created the shield
// it is an empty page.
func (s *Server) Bans(limit, offset int) (page []shield.BanInfo, total int, addsRejected int64) {
	s.shieldMu.RLock()
	sh := s.shield
	s.shieldMu.RUnlock()
	if sh == nil {
		return []shield.BanInfo{}, 0, 0
	}
	page, total = sh.Bans(limit, offset)
	return page, total, sh.Stats().BanAddsRejected
}

// Offenders is the shield's sources with strikes in an open window, most
// strikes first, and their total; empty before Run has created the shield.
func (s *Server) Offenders(limit int) (top []shield.OffenderInfo, total int) {
	sh := s.currentShield()
	if sh == nil {
		return []shield.OffenderInfo{}, 0
	}
	return sh.Offenders(limit)
}

// Listeners is the listener set Run binds, as transport://host:port, from
// the startup snapshot (the set is restart-only).
func (s *Server) Listeners() []string {
	var out []string
	for _, l := range s.publicListeners() {
		name := l.transport + "://" + l.addr
		if s.shared && l.transport == "udp" {
			// The private socket is this listener: one socket, listed once.
			name += " (public and private)"
		}
		out = append(out, name)
	}
	if !s.shared {
		out = append(out, "udp://"+s.privAddr.String()+" (private)")
	}
	return out
}

// UseTLS ensures the top-level tls pair is loaded, records user as a listener
// using it (e.g. "tls", "wss", "admin"), and returns the GetCertificate
// callback that serves the current pair. Safe for concurrent calls at startup.
func (s *Server) UseTLS(user string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	if s.tls == nil {
		return nil, fmt.Errorf("%s needs the top-level tls cert and key", user)
	}
	return s.tls.use(user)
}

// TLSCert returns the served leaf of the top-level tls pair, when it was
// loaded, which listeners use it, and the cached outcome of the last periodic
// disk check. Leaf is nil when no listener has loaded the pair.
func (s *Server) TLSCert() TLSCertInfo {
	if s.tls == nil {
		return TLSCertInfo{}
	}
	return s.tls.info()
}

// CheckTLS runs one check of the top-level tls files on disk and swaps the
// served pair if the certificate chain changed and loaded cleanly. Safe to
// call directly in tests without waiting for tlsCheckInterval.
func (s *Server) CheckTLS() {
	if s.tls != nil {
		s.tls.check()
	}
}

// ListenerInfo is one bound socket and the address FreeSBC advertises for
// it. They differ on a public listener behind NAT (public.bind against
// public.ip, the edge.listen port against edge.advertise's); the private
// socket advertises its bind. Shared marks the one udp socket that serves
// both sides in the single-IP layout: it is not Private (it is a public
// listener, and the only udp socket), and it advertises the public address.
type ListenerInfo struct {
	Transport  string
	Bind       string
	Advertised string
	Private    bool
	Shared     bool
}

// ListenerInfos is Listeners with the advertised address beside each bound
// one, from the startup snapshot. With a shared socket there is no separate
// private entry: the udp listener carries Shared instead.
func (s *Server) ListenerInfos() []ListenerInfo {
	var out []ListenerInfo
	for _, l := range s.publicListeners() {
		out = append(out, ListenerInfo{Transport: l.transport, Bind: l.addr, Advertised: s.advertisedAddr(l),
			Shared: s.shared && l.transport == "udp"})
	}
	if s.shared {
		return out
	}
	return append(out, ListenerInfo{Transport: "udp", Bind: s.privAddr.String(), Advertised: s.privAddr.String(), Private: true})
}

// advertisedAddr is public.ip with the listener's advertised port.
func (s *Server) advertisedAddr(l bound) string {
	return netip.AddrPortFrom(s.boot.PublicIP(), uint16(s.boot.AdvertisedPort(l.transport))).String()
}

type bound struct {
	transport string
	addr      string
}

// publicListeners is the public socket set, udp, tcp, tls, ws then wss, on
// public.bind.
func (s *Server) publicListeners() []bound {
	bind := s.boot.PublicBind()
	var out []bound
	for _, tr := range config.Transports {
		if port := s.boot.Edge.Listen.Port(tr); port != 0 {
			out = append(out, bound{tr, netip.AddrPortFrom(bind, uint16(port)).String()})
		}
	}
	return out
}

// localInterface returns the name of the interface that owns ip. It is the
// one lookup behind CheckLocalAddr and the private socket's ingress filter
// (privateSocketFilter): both need the interface, and private.ip must be
// assigned to a local interface for either to mean anything. An IPv4
// loopback address inside a loopback interface's prefix counts as owned by
// that interface when the kernel accepts a bind to it: Linux routes all of
// 127.0.0.0/8 to lo, so 127.0.0.3 needs no alias there, while macOS refuses
// the bind until `ifconfig lo0 alias` adds it.
func localInterface(ip netip.Addr) (string, bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false, err
	}
	want := ip.Unmap()
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue // an interface that cannot list its addresses has none to match
		}
		for _, a := range addrs {
			p, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if got, ok := netip.AddrFromSlice(p.IP); ok && got.Unmap() == want {
				return iface.Name, true, nil
			}
		}
	}
	if !want.Is4() || !want.IsLoopback() {
		return "", false, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, ok := a.(*net.IPNet); ok && p.Contains(want.AsSlice()) {
				pc, err := net.ListenPacket("udp4", netip.AddrPortFrom(want, 0).String())
				if err != nil {
					return "", false, nil // the kernel refuses it: not ours
				}
				pc.Close()
				return iface.Name, true, nil
			}
		}
	}
	return "", false, nil
}

// CheckLocalAddr is the rule behind run and `freesbc check --local-addresses`.
// It fails unless ip is assigned to a local interface, or is an IPv4 loopback
// address the kernel binds without an alias (any 127/8 address on Linux): a
// bind to anything else fails late and obscurely, and an address that is not
// ours would be advertised to peers that can never reach it. It returns the
// interface that owns ip. It binds no configured port and contacts no peer;
// an unaliased 127/8 address is probed with a bind on an ephemeral port.
func CheckLocalAddr(key string, ip netip.Addr) (iface string, err error) {
	name, ok, err := localInterface(ip)
	if err != nil {
		return "", fmt.Errorf("proxy: list local addresses: %w", err)
	}
	if !ok {
		if ip.Unmap().Is4() && ip.IsLoopback() {
			return "", fmt.Errorf("proxy: %s %s is not assigned to any local interface and the kernel refuses to bind it (on macOS: sudo ifconfig lo0 alias %s up)", key, ip, ip.Unmap())
		}
		return "", fmt.Errorf("proxy: %s %s is not assigned to any local interface", key, ip)
	}
	return name, nil
}

// pruneExpiredRegistrations drops lapsed client bindings, publishes the
// live-binding gauge and returns how many went.
func (s *Server) pruneExpiredRegistrations() int {
	n := s.loc.Prune()
	s.metrics.SetRegistrations(s.loc.Count())
	return n
}

// Ready reports whether Run has bound every socket and is serving it.
func (s *Server) Ready() bool {
	select {
	case <-s.ready:
		return true
	default:
		return false
	}
}

// Run binds every listener and blocks until ctx is cancelled. It returns
// the first fatal bind error, or nil on clean shutdown.
//
// Shutdown is graceful: new dialogs are refused (503 + Retry-After), both
// ends of every confirmed call get a BYE while the listeners are still open
// (byeOnShutdown), Run waits at most shutdownByeWait for the answers, and
// only then closes the sockets and ends what is left. Early dialogs get no
// CANCEL; they end with the rest.
func (s *Server) Run(ctx context.Context) error {
	if _, err := CheckLocalAddr("public.bind", s.boot.PublicBind()); err != nil {
		return err
	}
	if _, err := CheckLocalAddr("private.ip", s.privAddr.Addr()); err != nil {
		return err
	}
	// Every sipgo record goes through sipgoHandler: a failed parse would
	// otherwise log the raw message at Error (sipgolog.go).
	sipgoLog := slog.New(newSipgoHandler(s.log.Handler(), sipgoCounts{
		parseFailed:   s.metrics.ParseFailed,
		upgradeFailed: s.metrics.UpgradeFailed,
		peerError:     s.metrics.PeerError,
	})).With("caller", "sipgo")
	ua, err := sipgo.NewUA(
		sipgo.WithUserAgentTransportLayerOptions(
			sip.WithTransportLayerLogger(sipgoLog),
			// The edge proxy accepts traffic from anywhere — phones and
			// browsers have no fixed address — so there is no source-IP
			// allowlist on the public sockets. The filter enforces two
			// things that do not depend on knowing the sender: a hard size
			// cap before the parser touches anything, and the private
			// socket's own trust boundary. Who may push an out-of-dialog
			// INVITE or a REGISTER into the switch is decided after
			// parsing, per request type (admission.go).
			sip.WithTransportLayerReadFilter(s.readFilter()),
		),
		sipgo.WithUserAgentTransactionLayerOptions(sip.WithTransactionLayerLogger(sipgoLog)),
		// sipgo never dials a TLS connection to a carrier (carrierconn.go
		// does, with the carrier's own settings). Should it ever try, in a
		// race with a connection that just closed, an empty root set makes
		// the handshake fail closed.
		sipgo.WithUserAgenTLSConfig(&tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}),
	)
	if err != nil {
		return fmt.Errorf("proxy: sipgo ua: %w", err)
	}
	defer ua.Close()
	// After the transaction layer's own handler, in the read goroutine: see
	// provTable.
	ua.TransportLayer().OnMessage(s.prov.observe)

	srv, err := sipgo.NewServer(ua, sipgo.WithServerLogger(sipgoLog))
	if err != nil {
		return fmt.Errorf("proxy: sipgo server: %w", err)
	}
	s.srv = srv
	client, err := sipgo.NewClient(ua)
	if err != nil {
		return fmt.Errorf("proxy: sipgo client: %w", err)
	}
	defer client.Close()
	s.client = client

	// A rate-limited socket is vouched for (shield.AllowRate's per-socket
	// floor) when it is a live registration binding's exact transport and
	// source, or exactly a resolved edge.carriers address on that transport.
	sh := shield.New(s.store, s.log,
		func(ip netip.Addr) bool { return s.carriers.snapshot().isSource(ip) },
		func(transport string, src netip.AddrPort) bool {
			return s.loc.HasSource(transport, src) || s.carriers.snapshot().isAddress(src, transport)
		})
	defer sh.Close()
	s.shieldMu.Lock()
	s.shield = sh
	s.shieldMu.Unlock()

	// Requests are dispatched by sipgo's Server. Its handleRequest ends in
	// ServerTx.TerminateGracefully, which since v1.6.0 returns at once for
	// a finalised unreliable transaction and leaves it to its timers, so a
	// finished transaction parks no goroutine (issue #170;
	// TestServerTxDoesNotParkGoroutines guards it).
	srv.OnRegister(s.guard(s.onRegister))
	srv.OnInvite(s.guard(s.onInvite))
	srv.OnAck(s.guard(s.onAck))
	srv.OnCancel(s.guard(s.onCancel))
	srv.OnBye(s.guard(s.onInDialog))
	srv.OnInfo(s.guard(s.onInDialog))
	srv.OnPrack(s.guard(s.onPrackUpdate))
	srv.OnUpdate(s.guard(s.onPrackUpdate))
	srv.OnNotify(s.guard(s.onInDialog))
	srv.OnSubscribe(s.guard(s.onSubscribe))
	srv.OnRefer(s.guard(s.onInDialog))
	srv.OnMessage(s.guard(s.onMessage))
	srv.OnOptions(s.guard(s.onOptions))
	srv.OnNoRoute(s.guard(s.onNoRoute))

	listenCtx, listenCancel := context.WithCancel(context.Background())
	defer listenCancel()

	// With a shared socket the public udp listener is the private socket
	// too: one bind, and no private BPF filter (openListener), because
	// public traffic arrives on the same NIC.
	listeners := s.publicListeners()
	if !s.shared {
		listeners = append(listeners, bound{"udp-private", s.privAddr.String()})
	}

	// The tracer finds this server's outbound sockets by local address. Every
	// bound socket is registered before it can send, and removed when Run
	// returns. The private socket reports its own address; public ones are
	// mapped to public.ip behind 1:1 NAT inside capture.
	for _, l := range listeners {
		if ap, err := netip.ParseAddrPort(l.addr); err == nil {
			defer s.hep.route(ap)()
		}
	}

	// Bind every socket SYNCHRONOUSLY before serving any of them. Binding
	// inside the serving goroutines would make a bind failure racy to
	// report and would leave callers with no way to know when the proxy is
	// actually reachable — ready below is only honest if every socket is
	// already open when it is closed.
	opened := make([]listener, 0, len(listeners))
	for _, l := range listeners {
		ln, err := s.openListener(l.transport, l.addr)
		if err != nil {
			for _, o := range opened {
				o.Close()
			}
			return fmt.Errorf("proxy listen %s://%s: %w", l.transport, l.addr, err)
		}
		opened = append(opened, ln)
	}
	// The connections FreeSBC dials to tcp and tls carriers enter sipgo
	// through listeners of their own (carrierconn.go).
	opened = append(opened, s.carrierConns.listeners()...)

	errs := make(chan error, len(opened))
	var wg sync.WaitGroup
	for _, ln := range opened {
		ln := ln
		go func() { <-listenCtx.Done(); ln.Close() }()
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ln.Serve(s.srv.TransportLayer()); err != nil && listenCtx.Err() == nil {
				errs <- fmt.Errorf("proxy serve %s: %w", ln.Describe(), err)
			}
		}()
	}
	// Ready must mean "a request can be sent from every socket". sipgo
	// adds a UDP listener to its connection pool only inside ServeUDP, on
	// the goroutine just started; until then a request pinned to that
	// listener's address (every forward: see prepareForward) misses the
	// pool, and sipgo binds a second socket there — "address already in
	// use", a 503 to the first callers after a restart.
	if err := s.awaitUDPServing(ctx, opened, errs); err != nil {
		listenCancel()
		wg.Wait()
		s.dialogs.closeAll()
		s.subs.closeAll()
		return err
	}
	var advertised, binds []string
	for _, l := range s.publicListeners() {
		advertised = append(advertised, l.transport+"://"+s.advertisedAddr(l))
		binds = append(binds, l.transport+"://"+l.addr)
	}
	s.log.Info("edge proxy listening",
		"public_listeners", len(s.publicListeners()),
		// Equal outside NAT. Behind it clients are told advertised, and the
		// router must forward each to its bind.
		"advertised", advertised,
		"bind", binds,
		"private", s.privAddr.String(),
		// True when the private socket is the public udp listener: the
		// switch is then told apart by its source IP (readFilter).
		"shared_socket", s.shared,
		"switches", len(s.switches().names),
		"switch_nodes", strings.Join(s.switches().names, ","),
		// The INVITE admission posture (admission.go): edge.carrier_sources
		// and literal-IP edge.carriers. Empty means only registered clients
		// may place calls on a public listener.
		"carrier_sources", s.carriers.snapshot().sourcesString(),
		"max_sessions", s.sessionLimit(s.store.Current()),
		"invite_rate_limit", s.store.Current().Shield.InviteRateLimit,
		"register_ban", s.store.Current().Shield.RegisterBan,
		"register_ban_aor", s.store.Current().Shield.RegisterBanAOR,
		"admission_ban", s.store.Current().Shield.AdmissionBan,
		"register_ban_long", s.store.Current().Shield.RegisterBanLong,
		"register_ban_aor_long", s.store.Current().Shield.RegisterBanAORLong,
		"admission_ban_long", s.store.Current().Shield.AdmissionBanLong,
		"webrtc", s.webrtcEnabled)

	close(s.ready)

	// Registration bindings whose client vanished without un-registering
	// must not outlive their registrar-granted expiry.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-listenCtx.Done():
				return
			case <-t.C:
				if n := s.pruneExpiredRegistrations(); n > 0 {
					s.log.Debug("pruned expired registration bindings", "count", n)
				}
				if n := s.subs.prune(time.Now()); n > 0 {
					s.log.Debug("pruned expired subscriptions", "count", n)
				}
				if n := s.carrierRegs.prune(); n > 0 {
					s.log.Debug("pruned expired carrier registrations", "count", n)
				}
				s.publishCarrierRegistrations()
				s.sweepRetiring(time.Now())
			}
		}
	}()

	// One WARN a minute summarising the admission drops of that minute.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(admissionSummaryEvery)
		defer t.Stop()
		for {
			select {
			case <-listenCtx.Done():
				return
			case <-t.C:
				if msg, ok := s.dropSummary.take(admissionSummaryEvery); ok {
					s.log.Warn(msg)
				}
			}
		}
	}()

	// The carrier directory resolves DNS-name carriers in the background; a
	// resolver that is down at startup delays those carriers, nothing else.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.carriers.Run(listenCtx)
	}()

	// Re-read the top-level tls files periodically so a renewed cert/key pair
	// is applied without a restart, even when admin is off or admin is the
	// only TLS user.
	if s.tls != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.tls.run(listenCtx, s.tlsCheckEvery)
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errs:
	}
	// Shutdown. First close the dialog table, while the listeners are
	// still up: an INVITE handler still in flight can then open no dialog
	// and attach no media (it answers 503, and a session it already
	// allocated is closed by attach), so nothing is allocated after this
	// point or outlives Run (audit P2-EDG-027). Then end every confirmed
	// call with a BYE to both ends, still over the open listeners and
	// stream connections, and wait at most shutdownByeWait for the answers
	// (byeOnShutdown). Then close the listeners and wait for them, and end
	// every dialog left (early ones, which get no CANCEL): every media
	// session is torn down explicitly, so no socket, port reservation or
	// relay goroutine outlives Run (docs/design.md §4.5). A second signal
	// during the wait ends the process (withSignals, cmd/freesbc).
	s.dialogs.close()
	s.subs.close()
	s.byeOnShutdown()
	listenCancel()
	wg.Wait()
	s.dialogs.closeAll()
	s.subs.closeAll()
	return runErr
}

// shutdownByeWait bounds how long a graceful shutdown waits for the BYEs it
// sends to both ends of every confirmed call to be answered, before the
// listeners close. It is fixed, not scaled with the number of calls: every
// BYE goes out at once, and an end that has not answered by then is left to
// its own timers.
const shutdownByeWait = 2 * time.Second

// byeBudget is shutdownByeWait unless a test changed it.
func (s *Server) byeBudget() time.Duration {
	if d := s.byeWait.Load(); d > 0 {
		return time.Duration(d)
	}
	return shutdownByeWait
}

// byeOnShutdown ends every confirmed call with reason shutdown and sends a
// BYE to both of its ends (byeBothEnds), then returns once every BYE is
// answered or has failed, or after byeBudget, whichever comes first. Run
// calls it after closing the dialog table, so no new call can begin
// meanwhile, and before the listeners close, so each BYE leaves by the
// socket or stream connection its end is reached on. Early dialogs are left
// to closeAll and get no CANCEL; a call answered during the wait is ended
// there too, without a BYE.
func (s *Server) byeOnShutdown() {
	up := s.dialogs.confirmedDialogs()
	if len(up) == 0 {
		return
	}
	wait := s.byeBudget()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var wg sync.WaitGroup
	n := 0
	for _, d := range up {
		// A BYE or a timer may have ended the call since the list was
		// taken; only the end that wins sends the BYEs.
		if d.end(endShutdown) {
			s.byeBothEndsUntil(ctx, &wg, d, endShutdown)
			n++
		}
	}
	s.log.Info("shutting down: sent BYE to both ends of every call", "calls", n, "wait", wait)
	wg.Wait()
	if ctx.Err() != nil {
		s.log.Info("shutting down: stopped waiting for BYE answers", "wait", wait)
	}
}

// udpServingTimeout bounds how long Run waits for sipgo to pool its UDP
// listeners. It takes microseconds; the bound only turns a wedged serving
// goroutine into a startup error instead of a proxy that never gets ready.
const udpServingTimeout = 5 * time.Second

// awaitUDPServing returns once every UDP listener in opened is in the sipgo
// transport's connection pool, keyed by the socket's real local address as
// ServeUDP keys it. WS/WSS listeners need no wait: nothing is ever sent
// pinned to their address. It returns early with a listener's serve error,
// or nil when ctx ends (Run then shuts down as usual).
func (s *Server) awaitUDPServing(ctx context.Context, opened []listener, errs <-chan error) error {
	tl := s.srv.TransportLayer()
	deadline := time.NewTimer(udpServingTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for _, ln := range opened {
		if ln.packet == nil {
			continue
		}
		addr := ln.packet.LocalAddr().String()
		for {
			if c, err := tl.GetConnection("udp", addr); err == nil && c != nil {
				break
			}
			select {
			case <-tick.C:
			case err := <-errs:
				return err
			case <-ctx.Done():
				return nil
			case <-deadline.C:
				return fmt.Errorf("proxy serve %s: not serving after %s", ln.Describe(), udpServingTimeout)
			}
		}
	}
	return nil
}

// listener is one bound socket, separated from serving it so Run can bind
// everything up front and report a failure before claiming to listen.
type listener struct {
	transport string
	addr      string
	packet    net.PacketConn // udp
	stream    net.Listener   // tcp / tls / ws / wss (a *streamListener)
}

func (l listener) Describe() string { return l.transport + "://" + l.addr }

func (l listener) Close() {
	if l.packet != nil {
		_ = l.packet.Close()
	}
	if l.stream != nil {
		_ = l.stream.Close()
	}
}

// Serve drives the socket through sipgo's transport layer until it closes.
//
// This deliberately bypasses sipgo's ListenAndServe wrappers, because the edge hands sipgo listeners it wraps
// itself (streamListener, dialListener), which ListenAndServe* cannot take.
// It also keeps the shutdown race out: through v1.5.0 those wrappers closed
// their internal listener from an unsynchronised variable written by Serve
// and read by a separate shutdown goroutine, which the race detector flags on
// every graceful shutdown; v1.6.0 fixed that (watchContext is started after
// the listener exists), so only the wrapping reason remains. Owning the
// handle here also gives a clean happens-before edge: it is fully
// constructed before any goroutine that closes it exists.
func (l listener) Serve(tl *sip.TransportLayer) error {
	switch l.transport {
	case "udp", "udp-private":
		return tl.ServeUDP(l.packet)
	case "tcp":
		return tl.ServeTCP(l.stream)
	case "tls":
		return tl.ServeTLS(l.stream)
	case "ws":
		return tl.ServeWS(l.stream)
	case "wss":
		return tl.ServeWSS(l.stream)
	}
	return fmt.Errorf("proxy: unsupported transport %q", l.transport)
}

// openListener binds one socket.
func (s *Server) openListener(transport, addr string) (listener, error) {
	l := listener{transport: transport, addr: addr}
	switch transport {
	case "udp", "udp-private":
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return l, err
		}
		lc := net.ListenConfig{}
		// Only a separate private socket gets the ingress filter. The shared
		// socket (transport "udp") never does: public traffic arrives on the
		// same NIC, so filtering to the interface that owns the address
		// would filter nothing, and a switch on another interface or on
		// loopback would be dropped.
		if transport == "udp-private" {
			// Filter the trusted socket's receive path down to the
			// interface that owns private.ip. Linux's weak host model
			// otherwise delivers a datagram addressed to private.ip and
			// sent into the public NIC to this socket, where a spoofed
			// switch source is believed (issue #90). The filter drops it
			// before FreeSBC ever sees it and leaves the send path alone;
			// docs/edge.md states the topology requirement.
			ifname, ok, err := localInterface(s.privAddr.Addr())
			if err != nil {
				return l, fmt.Errorf("private.ip: list local addresses: %w", err)
			}
			if !ok {
				return l, fmt.Errorf("private.ip %s is not assigned to any local interface", s.privAddr.Addr())
			}
			control, err := privateSocketFilter(ifname)
			if err != nil {
				return l, fmt.Errorf("private socket filter on %s: %w", ifname, err)
			}
			lc.Control = control
			if lc.Control == nil {
				s.log.Warn("private socket not filtered to its interface; the weak-host fix is Linux-only",
					"private", s.privAddr.String(), "interface", ifname)
			}
		}
		pc, err := lc.ListenPacket(context.Background(), "udp", ua.String())
		if err != nil {
			return l, err
		}
		sizeUDPSocket(s.log, pc)
		l.packet = pc
		return l, nil
	case "tcp", "ws":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return l, err
		}
		l.stream = s.newStreamListener(ln, transport, nil)
		return l, nil
	case "tls", "wss":
		// validate guarantees tls is set whenever tls or wss is.
		if s.tls == nil {
			return l, fmt.Errorf("%s needs the top-level tls cert and key", transport)
		}
		getCert, err := s.UseTLS(transport)
		if err != nil {
			return l, fmt.Errorf("%s certificate: %w", transport, err)
		}
		// Leave Certificates empty so Go calls GetCertificate even when a
		// client sends no SNI.
		tlsConf := &tls.Config{GetCertificate: getCert, MinVersion: tls.VersionTLS12}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return l, err
		}
		l.stream = s.newStreamListener(ln, transport, tlsConf)
		return l, nil
	default:
		return l, fmt.Errorf("unsupported transport %q", transport)
	}
}

// maxMessageSize caps an inbound read before the parser sees it (spec
// §16): one UDP datagram or one WebSocket frame. It is fsip.MaxReadSize,
// which sits below sipgo's read buffer so the cap can actually fire; see
// its comment for why that matters. A tcp or tls read is a chunk of a byte
// stream, not a message, so it is not capped here: dropping a chunk would
// corrupt the framing. The stream connection (stream.go) bounds the message
// instead and closes the connection.
const maxMessageSize = fsip.MaxReadSize

// readFilter is the transport-layer trust boundary. It runs before the SIP
// parser on every read. The size cap and the rule that a filter must never
// return an error live in fsip.ReadFilter; what is here is the proxy's own
// trust decision.
//
// There are two kinds of socket. The private bind is TRUSTED: it speaks
// to FreeSWITCH only, so a read from any other IP is dropped before it can
// become a request, and a request from an upstream IP is stamped with the
// arrival marker (see arrival.go) so guard can tell it reached that socket.
// Every other read is PUBLIC and gets no stamp, whoever it claims to be from.
// Trust is keyed on the local socket alone: there is no table of "known
// FreeSWITCH source addresses", so a datagram that reaches a public
// listener from FreeSWITCH's own address and port is a public datagram.
//
// The one exception is the shared socket (Server.shared, the single-IP
// layout), where the private socket is the public udp listener and the local
// socket cannot tell the sides apart. A datagram there is trusted if and only
// if its source IP is a switch node's (an edge.switch address, or a retiring
// node's while it is in use: switchPool.fromUpstream); every other source is
// a public read in full: banned-source check, rate token, malformed scan and
// admission, exactly as on any public listener. trusted is the only place
// that returns arrPrivate, and in shared mode it does so only after that
// source check, so no path, including the string fallback, trusts a
// non-switch source. A forged switch source IP that reaches the socket is
// believed, and FreeSBC does not defend against it (docs/edge.md,
// "Single-IP host behind a 1:1 NAT").
func (s *Server) readFilter() sip.TransportReadFilter {
	privateAddr := s.privAddr.String()
	// onPrivateSocket reports whether a read arrived on the private bind.
	// That socket is UDP only; a stream read on the same port number is a
	// public client in a different port space. It is fsip.SameListener
	// against the private bind, without the string round trip for the
	// *net.UDPAddr every UDP read carries. It says nothing about the source.
	onPrivateSocket := func(info sip.TransportReadProps) bool {
		if info.LocalAddr == nil || !strings.EqualFold(info.Transport, "udp") {
			return false
		}
		if ap, ok := udpAddrPort(info.LocalAddr); ok && s.privAddr.IsValid() {
			return sameListenerAddr(ap, s.privAddr)
		}
		return fsip.SameListener(info.Transport, info.LocalAddr.String(), "udp", privateAddr)
	}
	// fromSwitch reports whether the read's source IP is a switch node's,
	// live or retiring, in p, the pool taken once for the read.
	fromSwitch := func(p *switchPool, info sip.TransportReadProps) bool {
		if ap, ok := udpAddrPort(info.RemoteAddr); ok {
			return p.fromUpstream(ap.Addr())
		}
		ip, ok := fsip.AddrOf(info.RemoteAddr)
		return ok && p.fromUpstream(ip)
	}
	// trusted names the trusted socket a read arrived on, or arrPublic.
	// With a separate private socket the socket decides, and accept then
	// drops a non-switch source on it. With the shared socket the socket is
	// not enough: the source must be a switch too, else the read is public.
	trusted := func(p *switchPool, info sip.TransportReadProps) arrival {
		if !onPrivateSocket(info) {
			return arrPublic
		}
		if s.shared && !fromSwitch(p, info) {
			return arrPublic
		}
		return arrPrivate
	}
	// accept is the trust decision for a read under the size cap; a is
	// trusted(p, info).
	accept := func(p *switchPool, info sip.TransportReadProps, a arrival) bool {
		if a != arrPublic {
			// Only an upstream IP may speak on a trusted socket. Anything
			// else is misrouted or hostile. (On the shared socket trusted
			// has checked this already; it is asked again here so that no
			// arrival other than arrPublic can pass without it.)
			return fromSwitch(p, info)
		}
		// A public read. A source the shield has banned gets nothing back
		// at all: guard would drop its requests silently, but sipgo answers
		// some messages on its own before any handler runs — a stateless
		// 400 to a malformed request, a 200 to a CANCEL that matches a
		// transaction — so the ban is enforced here, before parsing. There
		// is no FreeSWITCH exemption: FreeSWITCH does not use a public
		// listener, so a public read from its address is just a public read.
		s.shieldMu.RLock()
		sh := s.shield
		s.shieldMu.RUnlock()
		if sh != nil && info.RemoteAddr != nil {
			if ap, ok := readAddrPort(info.RemoteAddr); ok {
				// DropBanned counts the read as a "banned" shield drop:
				// it never reaches guard, so CheckScanner cannot.
				cl := s.clientAP(info.Transport, ap)
				if sh.DropBanned(cl, info.Transport) {
					// A stream from a banned source is closed on its next
					// read, so a ban also ends connections opened before it.
					s.closeStream(info.Transport, info.RemoteAddr.String())
					return false
				}
				// The rate token is charged here, once per datagram or
				// frame, parsable or not: a malformed flood must not reach
				// the parser (and sipgo's failure log) for free. guard
				// charges nothing. Over the limit is a silent drop.
				//
				// A tcp or tls read is a chunk, and dropping one would
				// desynchronise the stream, so the connection charges
				// those per message it sees start instead and closes
				// when the budget is gone (streamConn.observe).
				if !fsip.IsByteStream(info.Transport) && !sh.AllowRateFor(cl.Addr(), ap, info.Transport) {
					return false
				}
			}
		}
		return true
	}
	// The size cap alone: accept runs below, with the arrival computed once
	// per read.
	base := fsip.ReadFilter(maxMessageSize, nil)
	return func(info sip.TransportReadProps, data []byte) ([]byte, error) {
		out, err := base(info, data)
		if len(out) == 0 || err != nil {
			return out, err
		}
		p := s.switches()
		a := trusted(p, info)
		if !accept(p, info, a) {
			return nil, nil
		}
		// Mirror to HOMER what the shield accepted, before the arrival
		// stamp: the per-process secret must never leave the process.
		s.hep.inbound(info, out, fsip.IsByteStream(info.Transport))
		if a != arrPublic {
			return s.marker.stamp(a, out), nil
		}
		// A datagram or frame sipgo's parser is certain to reject strikes its
		// source (issue #190). It still goes on to sipgo, whose parse failure
		// log and metric stay the record of the failure.
		if !fsip.IsByteStream(info.Transport) && info.RemoteAddr != nil && fsip.Malformed(out) {
			s.malformedStrike(info)
		}
		// A REGISTER whose credential retry reuses a challenged branch is
		// answered by sipgo from its transaction, never by a handler, so
		// it is counted here (regguard.go).
		if s.registerReplayRead(info, out) {
			return nil, nil
		}
		return out, nil
	}
}

// readAddrPort is netip.ParseAddrPort(a.String()), the address of a read,
// without the string round trip for the *net.UDPAddr and *net.TCPAddr
// sipgo's transports report. The result is the same: String prints an
// IPv4-mapped address in dotted form, so it parses unmapped, and Unmap
// does that here. A zone, an out-of-range port or any other net.Addr type
// takes the string path, so nothing but the cost changes.
func readAddrPort(a net.Addr) (netip.AddrPort, bool) {
	if ap, ok := udpAddrPort(a); ok {
		return ap, true
	}
	if t, ok := a.(*net.TCPAddr); ok && t != nil && t.Zone == "" && t.Port >= 0 && t.Port <= 0xffff {
		if ip, ok := netip.AddrFromSlice(t.IP); ok {
			return netip.AddrPortFrom(ip.Unmap(), uint16(t.Port)), true
		}
		return netip.AddrPort{}, false
	}
	if a == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap, err == nil
}

// udpAddrPort is readAddrPort's fast path for a *net.UDPAddr: ok is false
// when a is not one it can convert exactly (nil, zoned, an out-of-range
// port, an IP of neither 4 nor 16 bytes), and the caller then falls back
// to the string form.
func udpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	u, ok := a.(*net.UDPAddr)
	if !ok || u == nil || u.Zone != "" || u.Port < 0 || u.Port > 0xffff {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(u.Port)), true
}

// sameListenerAddr is fsip.SameListener's address rule (sameAddr) on parsed
// addresses: the same port, and the same host or a wildcard on either side.
func sameListenerAddr(local, bind netip.AddrPort) bool {
	if local.Port() != bind.Port() {
		return false
	}
	return local.Addr() == bind.Addr() || local.Addr().IsUnspecified() || bind.Addr().IsUnspecified()
}

// guard wraps every handler with the panic umbrella and the security
// plane. A panic anywhere in handler code kills only this request, never
// the process, leaves a forensic trace and is counted
// (freesbc_sip_handler_panics_total), so it cannot pass unnoticed. The
// requester is answered 500 only when it has not already had a final
// response: a transaction finalises once, and a 500 after, say, a relayed
// 200 would only be counted, never delivered.
// The transport source address is parsed ONCE here and handed to the
// handler with the request's arrival: a request whose source cannot be
// parsed is dropped before anything else looks at it, and the handlers that
// need either (the REGISTER binding, the INVITE plane dispatch) do not
// re-derive them.
//
// The arrival marker is read and stripped FIRST, for every request on every
// transport, before anything can copy, log or forward the headers.
func (s *Server) guard(next handler) func(*sip.Request, sip.ServerTransaction) {
	return func(req *sip.Request, stx sip.ServerTransaction) {
		growStack()
		req, arr := s.marker.take(req)
		tx := &finalTracker{ServerTransaction: stx}
		if req.Method == sip.INVITE {
			// Registered first, so it runs last, after the panic path.
			defer s.drainAcks(tx)
		}
		defer func() {
			if r := recover(); r != nil {
				s.metrics.HandlerPanicked()
				s.log.Error("proxy handler panic",
					"panic", r, "stack", string(debug.Stack()),
					"method", req.Method.String(), "sip_call_id", fsip.CallID(req))
				if !tx.finalised.Load() && req.Method != sip.ACK {
					s.respond(req, tx, sip.NewResponseFromRequest(req, 500, "Server Internal Error", nil))
				}
			}
		}()
		src, ok := fsip.SourceAddrPort(req)
		if !ok {
			return
		}
		// FreeSWITCH is not subject to the public abuse plane: it is the
		// element the proxy exists to serve, and rate-limiting it would
		// turn a busy switch into a dropped call. That exemption belongs
		// to the trusted sockets, and only to them.
		if arr == arrPublic {
			network := sip.NetworkToLower(req.Transport())
			// The rate token was already charged by the read filter; a
			// parsable request costs one token end to end.
			csrc := s.clientAP(network, src)
			if s.shield.CheckScanner(csrc, fsip.UserAgent(req), network) == shield.Drop {
				if s.shield.BannedFrom(csrc, network) {
					s.closeStream(network, req.Source())
				}
				return // silent
			}
			// Over a structural cap: dropped silently and struck, like a
			// malformed read (structcap.go).
			if s.requestOverCap(req, network, src) {
				return
			}
		}
		// Counted after the shield: a dropped flood is the shield's to
		// account for, not a request the proxy handled.
		s.metrics.RequestIn(req.Method.String(), req.Transport())
		next(req, tx, inbound{src: src, arr: arr})
	}
}

// growStackFrame is the frame growStack occupies (issue #173). A handler
// goroutine starts on a small stack (2 KiB once the runtime's adaptive
// start has settled) and the INVITE, ACK and BYE paths, through the relay
// and the SDP code, run it past 8 KiB, so it used to be grown and copied
// several times, the later copies deep in the call with many frames to
// move. A frame this size, entered at the top of guard while the stack is
// still shallow, makes the runtime grow it straight to 16 KiB in one cheap
// copy. The measured paths fit in that (BenchmarkEdgeCallParallel shows no
// stack growth inside guard after growStack); a rarer, deeper one grows
// once more, as it did before. A larger frame would land every handler,
// a REGISTER or an OPTIONS included, on 32 KiB.
const growStackFrame = 12 << 10

// growSink keeps growStack's frame from being optimised away: the pad is
// indexed by a value the compiler cannot know. Its value means nothing; it
// is atomic only because every handler goroutine writes it.
var growSink atomic.Uint32

// growStack grows the calling goroutine's stack once, while it is shallow
// (issue #173). Its frame is growStackFrame bytes, so the prologue's stack
// check makes the runtime grow the stack before the body runs; the grown
// stack is kept when it returns, and the handler's deep frames then fit
// without another copy. It must not be inlined: the pad would then stay in
// guard's frame for the whole request and push every handler frame 12 KiB
// deeper.
//
//go:noinline
func growStack() {
	var pad [growStackFrame]byte
	i := growSink.Load() % growStackFrame
	pad[i] = 1
	growSink.Store(uint32(pad[(i+1)%growStackFrame]))
}

// drainAcks reads the ACKs sipgo hands an INVITE server transaction.
// sipgo routes an ACK that matches the transaction's key (same top Via
// branch and sent-by) to the transaction, not to the ACK handler; it then
// parks a goroutine until somebody reads tx.Acks() or the transaction ends,
// and logs "ACK missed" at Warn when it ends first. That is every non-2xx
// final (the hop-by-hop ACK reuses the INVITE branch, RFC 3261 §17.1.1.3),
// including the 487 sipgo sends on a CANCEL, and also the 2xx ACK of a
// client that wrongly reuses the INVITE branch.
//
// A non-2xx ACK is absorbed: the edge's own client transaction toward the
// far end already ACKs that hop. A 2xx ACK is the end-to-end one, so it is
// forwarded as any other ACK is. The goroutine ends with the transaction
// (sipgo's Timer H or I after a non-2xx, at once on a reliable transport),
// which Done() reports on every path, so it cannot leak. After a 2xx it
// ends at ack2xxWait instead, well before Timer L (32 s): a branch-reusing
// ACK later than that reaches no handler and sipgo logs "ACK missed".
func (s *Server) drainAcks(tx *finalTracker) {
	acks, done := tx.Acks(), tx.Done()
	go func() {
		var bound <-chan time.Time
		if st := tx.final.Load(); st >= 200 && st < 300 {
			t := time.NewTimer(s.ack2xxWait)
			defer t.Stop()
			bound = t.C
		}
		for {
			select {
			case ack := <-acks:
				s.onTxAck(ack, tx)
			case <-done:
				return
			case <-bound:
				return
			}
		}
	}()
}

// onTxAck handles one ACK that sipgo matched to an INVITE transaction.
func (s *Server) onTxAck(ack *sip.Request, tx *finalTracker) {
	if st := tx.final.Load(); st >= 200 && st < 300 {
		s.log.Debug("ACK to 2xx reused the INVITE branch; forwarding", "sip_call_id", fsip.CallID(ack))
		s.guard(s.onAck)(ack, tx.ServerTransaction)
		return
	}
	// Only the call and the status are logged, never headers (the request
	// still carries the internal arrival marker).
	s.log.Debug("ACK to a non-2xx final absorbed",
		"sip_call_id", fsip.CallID(ack), "status", tx.final.Load())
}

// closeStream hard-closes the tcp/tls/ws/wss connection from raddr, if
// there is one, when its source is banned (P2-SHD-006): a verdict alone
// would leave the client a socket whose every later message is still read
// and parsed. sipgo's read loop then sees the error and drops the
// connection from its pool. Closing sends nothing, so the ban stays silent.
// UDP has no connection and is left alone.
func (s *Server) closeStream(network, raddr string) {
	network = sip.NetworkToLower(network)
	if s.srv == nil || network == "udp" {
		return
	}
	if c, err := s.srv.TransportLayer().GetConnection(network, raddr); err == nil {
		_ = c.Close()
	}
}

// finalTracker is the server transaction guard hands a handler: it
// records whether a final response has gone out on it (and which), which
// is what the panic path and drainAcks need to know.
type finalTracker struct {
	sip.ServerTransaction
	finalised atomic.Bool
	final     atomic.Int32 // status of the final response, 0 until sent
}

func (t *finalTracker) Respond(res *sip.Response) error {
	if res.StatusCode >= 200 {
		t.final.Store(int32(res.StatusCode))
		t.finalised.Store(true)
	}
	return t.ServerTransaction.Respond(res)
}

// inbound is what guard hands a handler besides the request: the parsed
// transport source it has already validated, and the socket class the
// request arrived on (see arrival.go).
type inbound struct {
	src netip.AddrPort
	arr arrival
}

// private reports whether the request reached the private bind: it is
// FreeSWITCH talking to its own edge proxy. This is the direction switch
// every handler uses.
func (in inbound) private() bool { return in.arr == arrPrivate }

// handler is a guarded request handler: sipgo's shape plus the inbound
// facts guard has already established.
type handler func(*sip.Request, sip.ServerTransaction, inbound)

// onOptions answers a keepalive locally. An OPTIONS ping is a liveness
// check on FreeSBC itself; forwarding every phone's keepalive upstream
// would multiply load on FreeSWITCH for no information gain.
//
// From the switch an OPTIONS is classified by its Request-URI like every
// other out-of-dialog request (classifySwitchRequest): addressed to
// FreeSBC itself or to a registered client's token it is answered here; to
// a carrier it is proxied to it (optionsToCarrier); to anything else, 404.
// A token with no live binding is 404 too, as an INVITE to it is. A public
// OPTIONS is answered here only when admitted (issue #188): its source is a
// live registration or a carrier source (admitPublicInvite), or it carries a
// To tag naming a live dialog. Any other source is dropped silently
// (options_not_admitted, a strike like any non-enumeration drop), so a
// scanner learns neither liveness nor the method list. Admission is decided
// before drain, so a stranger gets silence while draining too.
//
// While draining (drain.go) the carrier-facing answers become 503 +
// Retry-After, so a trunk health check sees the node leave: an out-of-dialog
// OPTIONS from a carrier source (a source that is also a live registration
// is a client), and from the switch one naming FreeSBC itself or a carrier
// host (the latter is not proxied). Client OPTIONS, live tokens and
// in-dialog OPTIONS are unchanged. These are not INVITE rejects and have no
// metric of their own; the response counters see the 503.
func (s *Server) onOptions(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	outOfDialog := fsip.ToTag(req) == ""
	draining := outOfDialog && s.drain.on()
	if !in.private() && !s.admitPublicLocal(req, in.src, dropOptions) {
		return
	}
	if in.private() && outOfDialog {
		snap := s.carriers.snapshot()
		switch kind, name := s.classifySwitchRequest(snap, req); kind {
		case targetCarrier:
			if draining {
				s.rejectOptionsDraining(req, tx)
				return
			}
			s.optionsToCarrier(req, tx, snap, name)
			return
		case targetNotFound:
			s.reject(req, tx, 404, "Not Found")
			return
		case targetClient:
			if _, ok := s.bindingForRequest(req); !ok {
				s.reject(req, tx, 404, "Not Found")
				return
			}
		case targetSelf:
			if draining {
				s.rejectOptionsDraining(req, tx)
				return
			}
		}
	} else if draining && !in.private() {
		if _, ok := s.carrierFallback(s.carriers.snapshot(), req); ok {
			s.rejectOptionsDraining(req, tx)
			return
		}
	}
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	res.AppendHeader(sip.NewHeader("Allow", strings.Join(allowedMethods, ", ")))
	s.respond(req, tx, res)
}

// rejectOptionsDraining answers an OPTIONS 503 + Retry-After while draining.
func (s *Server) rejectOptionsDraining(req *sip.Request, tx sip.ServerTransaction) {
	res := sip.NewResponseFromRequest(req, 503, "Service Unavailable", nil)
	res.AppendHeader(sip.NewHeader("Retry-After", strconv.Itoa(drainRetryAfter)))
	s.respond(req, tx, res)
}

// allowedMethods is what FreeSBC advertises it will proxy.
var allowedMethods = []string{"INVITE", "ACK", "CANCEL", "BYE", "PRACK", "UPDATE", "OPTIONS", "INFO", "NOTIFY", "SUBSCRIBE", "REFER", "MESSAGE", "REGISTER"}

// onNoRoute answers any method the proxy does not handle. A public request
// is answered 405 + Allow only when admitted (issue #406): its source is a
// live registration or a carrier source, or it carries a To tag naming a
// live dialog (admitPublicLocal). Any other public source is dropped
// silently (method_not_admitted, a strike like any non-enumeration drop),
// so a scanner learns neither liveness nor the method list. Requests on the
// private socket keep the 405.
func (s *Server) onNoRoute(req *sip.Request, tx sip.ServerTransaction, in inbound) {
	if !in.private() && !s.admitPublicLocal(req, in.src, dropMethodNotAdmitted) {
		return
	}
	s.respond(req, tx, methodNotAllowed(req))
}

// methodNotAllowed is the 405 naming the methods the proxy does handle.
func methodNotAllowed(req *sip.Request) *sip.Response {
	res := sip.NewResponseFromRequest(req, 405, "Method Not Allowed", nil)
	res.AppendHeader(sip.NewHeader("Allow", strings.Join(allowedMethods, ", ")))
	return res
}

// respond sends a locally generated response back to the requester.
//
// The destination is the request's transport source, not anything in the
// Via: that is symmetric response routing (RFC 3581), which is what makes
// a response reach a phone behind NAT at all.
func (s *Server) respond(req *sip.Request, tx sip.ServerTransaction, res *sip.Response) {
	res.SetDestination(req.Source())
	s.metrics.ResponseOut(res.StatusCode)
	if err := tx.Respond(res); err != nil {
		s.log.Debug("respond", "err", err, "code", res.StatusCode, "sip_call_id", fsip.CallID(req))
	}
}

// reject is respond for an error status.
func (s *Server) reject(req *sip.Request, tx sip.ServerTransaction, code int, reason string) {
	s.respond(req, tx, sip.NewResponseFromRequest(req, code, reason, nil))
}
