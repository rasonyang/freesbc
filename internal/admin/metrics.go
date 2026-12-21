package admin

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// collector samples the live Deps on each scrape — no duplicated state.
type collector struct {
	deps     Deps
	audit    *auditLog
	tlsRec   func() *tlsRecord // nil result: no certificate loaded; cached disk status, never reads files
	health   *healthTracker
	authFail *prometheus.Desc
	healthSt *prometheus.Desc
	// descriptors
	activeCalls *prometheus.Desc
	portsInUse  *prometheus.Desc
	portsTotal  *prometheus.Desc
	dropsTotal  *prometheus.Desc
	shieldBans  *prometheus.Desc
	banRejected *prometheus.Desc
	buildInfo   *prometheus.Desc
	tlsExpiry   *prometheus.Desc
	udpRcvbuf   *prometheus.Desc
	udpInErrors *prometheus.Desc
	udpSockDrop *prometheus.Desc
	udpSockRxQ  *prometheus.Desc
	tlsDiffers  *prometheus.Desc

	// Edge-proxy plane (nil-safe: Deps.Proxy is nil when no stats
	// source is wired, and Collect skips the whole block then).
	proxyRegs        *prometheus.Desc
	proxySubs        *prometheus.Desc
	proxyDialogs     *prometheus.Desc
	proxyMedia       *prometheus.Desc
	proxyWebRTC      *prometheus.Desc
	proxyRegTotal    *prometheus.Desc
	proxyRegFailure  *prometheus.Desc
	proxyRegAuth     *prometheus.Desc
	proxyRegUnans    *prometheus.Desc
	proxyRegBrk      *prometheus.Desc
	proxyReqIn       *prometheus.Desc
	proxyResOut      *prometheus.Desc
	proxyRTPPktRx    *prometheus.Desc
	proxyRTPPktTx    *prometheus.Desc
	proxyRTPRejected *prometheus.Desc
	proxyRTPByteRx   *prometheus.Desc
	proxyRTPByteTx   *prometheus.Desc
	proxyPortFail    *prometheus.Desc
	proxyICEFail     *prometheus.Desc
	proxyDTLSFail    *prometheus.Desc
	proxyPanics      *prometheus.Desc
	proxySessions    *prometheus.Desc
	proxyDraining    *prometheus.Desc
	proxyAdmission   *prometheus.Desc
	proxyStructDrop  *prometheus.Desc
	proxyCallsEnded  *prometheus.Desc
	proxyAckMissed   *prometheus.Desc
	proxyRejects     *prometheus.Desc
	proxyInviteFail  *prometheus.Desc
	proxyBindRej     *prometheus.Desc
	proxyCredMism    *prometheus.Desc
	proxyParseFail   *prometheus.Desc
	proxyUpgradeFail *prometheus.Desc
	proxyPeerErr     *prometheus.Desc
	proxyStreams     *prometheus.Desc
	proxyStreamRef   *prometheus.Desc
	proxyStreamCls   *prometheus.Desc
	proxyCarrierReq  *prometheus.Desc
	proxyCarrierReg  *prometheus.Desc

	hepSent    *prometheus.Desc
	hepDropped *prometheus.Desc
	hepErrors  *prometheus.Desc

	restartRequired *prometheus.Desc
	reloadFailed    *prometheus.Desc
}

func newCollector(deps Deps, audit *auditLog, health *healthTracker, tlsRec func() *tlsRecord) *collector {
	return &collector{
		deps:        deps,
		audit:       audit,
		health:      health,
		tlsRec:      tlsRec,
		healthSt:    prometheus.NewDesc("freesbc_admin_health_status", "Overall health from the admin conditions view: 0 ok, 1 degraded, 2 critical.", nil, nil),
		tlsDiffers:  prometheus.NewDesc("freesbc_tls_cert_disk_differs", "1 when the cert file on disk (checked every 10 minutes) holds a different certificate chain than the one being served and the pair could not be loaded; 0 otherwise (including after a successful reload, or when the cert file cannot be read or parsed); absent when no certificate is loaded.", nil, nil),
		tlsExpiry:   prometheus.NewDesc("freesbc_tls_cert_expiry_timestamp_seconds", "Not-after of the served top-level tls leaf certificate as Unix seconds; updates on reload; absent when none is loaded.", []string{"path"}, nil),
		authFail:    prometheus.NewDesc("freesbc_admin_auth_failures_total", "Admin API authentication failures, by reason (bad_credentials, rate_limited).", []string{"reason"}, nil),
		activeCalls: prometheus.NewDesc("freesbc_active_calls", "Currently active bridged calls.", nil, nil),
		portsInUse:  prometheus.NewDesc("freesbc_media_ports_in_use", "RTP port pairs in use.", nil, nil),
		portsTotal:  prometheus.NewDesc("freesbc_media_ports_total", "RTP port pairs the range can hold.", nil, nil),
		dropsTotal:  prometheus.NewDesc("freesbc_shield_drops_total", "Total shield drops by reason.", []string{"reason"}, nil),
		shieldBans:  prometheus.NewDesc("freesbc_shield_bans", "Live (unexpired) shield bans per table: ip (every transport), udp_ip (the IP, UDP only), udp_socket. Each table is capped at 65536.", []string{"kind"}, nil),
		banRejected: prometheus.NewDesc("freesbc_shield_ban_adds_rejected_total", "Bans refused because the table was at its 65536 cap, per table.", []string{"kind"}, nil),
		udpRcvbuf:   prometheus.NewDesc("freesbc_udp_receive_buffer_errors_total", "Kernel UDP datagrams dropped on a full socket receive buffer (RcvbufErrors, IPv4 + IPv6), for the whole network namespace: every UDP socket in it, not only FreeSBC's. Read at scrape time; Linux only.", nil, nil),
		udpInErrors: prometheus.NewDesc("freesbc_udp_in_errors_total", "Kernel UDP receive errors (InErrors, IPv4 + IPv6; includes the receive buffer drops), for the whole network namespace: every UDP socket in it, not only FreeSBC's. Read at scrape time; Linux only.", nil, nil),
		udpSockDrop: prometheus.NewDesc("freesbc_udp_socket_drops_total", "Datagrams the kernel dropped on one of FreeSBC's UDP SIP sockets (the drops column of /proc/net/udp and udp6: mostly a full receive buffer), by socket (public: the edge.listen.udp listener; private: private.ip:5060 in the two-address layout; shared: the one socket that is both when private.ip equals public.bind). Read at scrape time; Linux only.", []string{"socket"}, nil),
		udpSockRxQ:  prometheus.NewDesc("freesbc_udp_socket_rx_queue_bytes", "Bytes waiting in the kernel receive queue of one of FreeSBC's UDP SIP sockets at scrape time (rx_queue of /proc/net/udp and udp6), by socket (public, private, shared). Linux only.", []string{"socket"}, nil),
		buildInfo:   prometheus.NewDesc("freesbc_build_info", "Build info; always 1.", []string{"version"}, nil),

		hepSent:    prometheus.NewDesc("freesbc_hep_packets_sent_total", "SIP messages written to the HOMER collector as HEP packets; absent when the hep section is off.", nil, nil),
		hepDropped: prometheus.NewDesc("freesbc_hep_packets_dropped_total", "SIP messages not mirrored because the HEP send queue was full or closed.", nil, nil),
		hepErrors:  prometheus.NewDesc("freesbc_hep_errors_total", "HEP packets lost, by kind (write: dial or write failure; encode: refused as oversize or unaddressable).", []string{"kind"}, nil),

		restartRequired: prometheus.NewDesc("freesbc_config_restart_required", "Restart-only config keys changed on disk and not applied until restart.", nil, nil),
		reloadFailed:    prometheus.NewDesc("freesbc_config_reload_failed", "1 while the last config reload failed and the previous config is still active, else 0.", nil, nil),

		proxyRegs:       prometheus.NewDesc("freesbc_active_registrations", "Registration bindings the edge proxy currently holds.", nil, nil),
		proxySubs:       prometheus.NewDesc("freesbc_edge_subscriptions", "SUBSCRIBE dialogs the edge routes NOTIFYs for, pending or active.", nil, nil),
		proxyDialogs:    prometheus.NewDesc("freesbc_active_sip_dialogs", "Dialogs the edge proxy is currently on the path of.", nil, nil),
		proxySessions:   prometheus.NewDesc("freesbc_edge_sessions", "Calls holding a session slot, ringing or up; the number shield.max_sessions caps.", nil, nil),
		proxyDraining:   prometheus.NewDesc("freesbc_edge_draining", "1 while the edge is in drain mode and refuses new carrier calls, else 0.", nil, nil),
		proxyMedia:      prometheus.NewDesc("freesbc_active_media_sessions", "Media sessions the edge proxy is anchoring.", nil, nil),
		proxyWebRTC:     prometheus.NewDesc("freesbc_active_webrtc_sessions", "Anchored media sessions whose public leg is WebRTC.", nil, nil),
		proxyRegTotal:   prometheus.NewDesc("freesbc_registration_total", "Registrations accepted by the upstream registrar through the proxy.", nil, nil),
		proxyRegFailure: prometheus.NewDesc("freesbc_registration_failure_total", "Registrations that failed at or through the proxy.", nil, nil),
		proxyRegAuth:    prometheus.NewDesc("freesbc_edge_register_auth_failures_total", "Failed REGISTER credential attempts struck against their source (shield.register_ban).", nil, nil),
		proxyRegUnans:   prometheus.NewDesc("freesbc_edge_register_unanswered_total", "REGISTER attempts a switch node answered with nothing.", nil, nil),
		proxyRegBrk:     prometheus.NewDesc("freesbc_edge_register_breaker_rejects_total", "REGISTERs answered 503 locally because every switch node's REGISTER breaker was open.", nil, nil),
		// method and transport are bounded sets; a Call-ID label here would
		// create a permanent series per call.
		proxyReqIn:       prometheus.NewDesc("freesbc_sip_requests_total", "SIP requests received by the edge proxy.", []string{"method", "transport"}, nil),
		proxyResOut:      prometheus.NewDesc("freesbc_sip_responses_total", "SIP responses sent by the edge proxy, by status class.", []string{"class"}, nil),
		proxyRTPPktRx:    prometheus.NewDesc("freesbc_rtp_packets_rx_total", "RTP packets received across all media sessions, finished and live.", nil, nil),
		proxyRTPPktTx:    prometheus.NewDesc("freesbc_rtp_packets_tx_total", "RTP packets sent across all media sessions, finished and live.", nil, nil),
		proxyRTPRejected: prometheus.NewDesc("freesbc_rtp_packets_rejected_total", "RTP packets the media latch refused, by plane (public: the client or carrier; private: the switch), finished and live sessions.", []string{"plane"}, nil),
		proxyRTPByteRx:   prometheus.NewDesc("freesbc_rtp_bytes_rx_total", "RTP bytes received across all media sessions, finished and live.", nil, nil),
		proxyRTPByteTx:   prometheus.NewDesc("freesbc_rtp_bytes_tx_total", "RTP bytes sent across all media sessions, finished and live.", nil, nil),
		proxyPortFail:    prometheus.NewDesc("freesbc_media_port_allocation_failure_total", "Calls rejected because a media port pool was exhausted.", nil, nil),
		proxyICEFail:     prometheus.NewDesc("freesbc_webrtc_ice_failure_total", "WebRTC legs that never completed ICE.", nil, nil),
		proxyDTLSFail:    prometheus.NewDesc("freesbc_webrtc_dtls_failure_total", "WebRTC legs that failed the DTLS handshake or fingerprint check.", nil, nil),
		proxyPanics:      prometheus.NewDesc("freesbc_sip_handler_panics_total", "Edge SIP handler panics recovered (each one lost a request).", nil, nil),
		proxyParseFail:   prometheus.NewDesc("freesbc_sip_parse_failures_total", "Reads the SIP parser rejected (malformed messages), by transport; the payload is never logged.", []string{"transport"}, nil),
		proxyUpgradeFail: prometheus.NewDesc("freesbc_sip_upgrade_failures_total", "WebSocket connections closed because the request was not a valid upgrade, by transport (WS, WSS); the request is never logged.", []string{"transport"}, nil),
		proxyPeerErr:     prometheus.NewDesc("freesbc_sip_peer_errors_total", "SIP transport and transaction errors triggered by a remote peer and rewritten by sipgoHandler, by kind (stream_read, keepalive_pong, request_tx, stateless_400, response_tx); request text is never logged.", []string{"kind"}, nil),
		proxyAdmission:   prometheus.NewDesc("freesbc_edge_admission_drops_total", "Public requests the edge proxy dropped silently by admission, by reason.", []string{"reason"}, nil),
		proxyStructDrop:  prometheus.NewDesc("freesbc_edge_structure_drops_total", "Public requests and responses the edge proxy dropped silently for exceeding a structural cap, by limit (via, route, record_route, header_line, headers).", []string{"limit"}, nil),
		proxyCallsEnded:  prometheus.NewDesc("freesbc_edge_calls_ended_total", "Confirmed calls that ended, by reason.", []string{"reason"}, nil),
		proxyAckMissed:   prometheus.NewDesc("freesbc_edge_ack_missed_total", "2xx ACKs that never arrived, by the plane that owed them.", []string{"plane"}, nil),
		proxyStreams:     prometheus.NewDesc("freesbc_edge_stream_connections", "Open public stream connections (tcp, tls, ws, wss), by transport.", []string{"transport"}, nil),
		proxyStreamRef:   prometheus.NewDesc("freesbc_edge_stream_refused_total", "Stream connections refused at accept, by reason (global_cap, ip_cap, banned, rate).", []string{"reason"}, nil),
		proxyStreamCls:   prometheus.NewDesc("freesbc_edge_stream_closed_total", "Stream connections closed by policy, by reason (idle, slow, oversize, malformed, handshake, rate, no_pong).", []string{"reason"}, nil),
		proxyRejects:     prometheus.NewDesc("freesbc_edge_invite_rejects_total", "Out-of-dialog INVITEs the edge answered with a final response itself, by reason.", []string{"reason"}, nil),
		proxyInviteFail:  prometheus.NewDesc("freesbc_edge_invite_failures_total", "Out-of-dialog INVITEs that ended without a confirmed dialog, by far-end leg, direction and failure class (a caller's own CANCEL is not counted).", []string{"leg", "direction", "class"}, nil),
		proxyCredMism:    prometheus.NewDesc("freesbc_edge_credential_mismatch_total", "Public INVITE, MESSAGE and SUBSCRIBE refused 403 because a credential named a username no binding at the source had proved, by method.", []string{"method"}, nil),
		proxyBindRej:     prometheus.NewDesc("freesbc_edge_register_binding_rejected_total", "2xx REGISTER answers that recorded no binding because the request did not prove its Contact, credential or AoR, by reason.", []string{"reason"}, nil),
		// carrier is a configured name or "unknown"; direction and method
		// are bounded sets.
		proxyCarrierReq: prometheus.NewDesc("freesbc_edge_carrier_requests_total", "SIP requests of the carrier path, by carrier, direction (inbound: carrier to switch, outbound: switch to carrier) and method.", []string{"carrier", "direction", "method"}, nil),
		proxyCarrierReg: prometheus.NewDesc("freesbc_edge_carrier_registrations", "Live carrier registrations (switch to carrier) the edge holds, by carrier.", []string{"carrier"}, nil),
	}
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.activeCalls
	ch <- c.portsInUse
	ch <- c.portsTotal
	ch <- c.dropsTotal
	ch <- c.shieldBans
	ch <- c.banRejected
	ch <- c.buildInfo
	ch <- c.authFail
	ch <- c.tlsExpiry
	ch <- c.tlsDiffers
	ch <- c.restartRequired
	ch <- c.reloadFailed
	ch <- c.healthSt
	ch <- c.udpRcvbuf
	ch <- c.udpInErrors
	ch <- c.udpSockDrop
	ch <- c.udpSockRxQ
	ch <- c.hepSent
	ch <- c.hepDropped
	ch <- c.hepErrors
	for _, d := range []*prometheus.Desc{
		c.proxyRegs, c.proxySubs, c.proxyDialogs, c.proxySessions, c.proxyDraining, c.proxyMedia, c.proxyWebRTC,
		c.proxyRegTotal, c.proxyRegFailure, c.proxyRegAuth, c.proxyRegUnans, c.proxyRegBrk, c.proxyReqIn, c.proxyResOut,
		c.proxyRTPPktRx, c.proxyRTPPktTx, c.proxyRTPRejected, c.proxyRTPByteRx, c.proxyRTPByteTx,
		c.proxyPortFail, c.proxyICEFail, c.proxyDTLSFail, c.proxyPanics,
		c.proxyAdmission, c.proxyStructDrop, c.proxyCallsEnded, c.proxyAckMissed, c.proxyRejects, c.proxyInviteFail, c.proxyBindRej, c.proxyCredMism, c.proxyParseFail, c.proxyUpgradeFail, c.proxyPeerErr, c.proxyStreams, c.proxyStreamRef, c.proxyStreamCls, c.proxyCarrierReq, c.proxyCarrierReg,
	} {
		ch <- d
	}
}

// shieldBanKinds are the three ban tables, as GET /api/shield/bans names them.
var shieldBanKinds = []string{"ip", "udp_ip", "udp_socket"}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	g := func(d *prometheus.Desc, v float64, lv ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, lv...)
	}
	if c.deps.ActiveCalls != nil {
		g(c.activeCalls, float64(c.deps.ActiveCalls()))
	} else {
		g(c.activeCalls, 0)
	}
	var inUse, total int
	if c.deps.Ports != nil {
		inUse, total = c.deps.Ports()
	}
	g(c.portsInUse, float64(inUse))
	g(c.portsTotal, float64(total))
	var st ShieldStats
	if c.deps.Shield != nil {
		st = c.deps.Shield()
	}
	for reason, n := range st.DropsByReason {
		ch <- prometheus.MustNewConstMetric(c.dropsTotal, prometheus.CounterValue, float64(n), reason)
	}
	for _, kind := range shieldBanKinds {
		g(c.shieldBans, float64(st.BansByKind[kind]), kind)
		ch <- prometheus.MustNewConstMetric(c.banRejected, prometheus.CounterValue, float64(st.BanAddsRejectedByKind[kind]), kind)
	}
	g(c.buildInfo, 1, c.deps.Version)
	if u, ok := readUDPStats(); ok {
		ch <- prometheus.MustNewConstMetric(c.udpRcvbuf, prometheus.CounterValue, float64(u.RcvbufErrors))
		ch <- prometheus.MustNewConstMetric(c.udpInErrors, prometheus.CounterValue, float64(u.InErrors))
	}
	c.collectUDPSockets(ch)
	g(c.healthSt, healthLevel(healthStatus(c.health.evaluate())))
	fails := c.audit.failures()
	for _, reason := range authFailureReasons {
		ch <- prometheus.MustNewConstMetric(c.authFail, prometheus.CounterValue, float64(fails[reason]), string(reason))
	}

	if rec := c.tlsRec(); rec != nil {
		g(c.tlsExpiry, float64(rec.leaf.NotAfter.Unix()), rec.certFile)
		differs := 0.0
		if rec.diskDiffers {
			differs = 1
		}
		g(c.tlsDiffers, differs)
	}

	if c.deps.Reload != nil {
		rs := c.deps.Reload()
		failed := 0.0
		if rs.LastError != "" {
			failed = 1
		}
		g(c.restartRequired, float64(len(rs.RestartRequired)))
		g(c.reloadFailed, failed)
	}

	if c.deps.HEP != nil {
		if h := c.deps.HEP(); h != nil {
			ch <- prometheus.MustNewConstMetric(c.hepSent, prometheus.CounterValue, float64(h.Sent))
			ch <- prometheus.MustNewConstMetric(c.hepDropped, prometheus.CounterValue, float64(h.Dropped))
			ch <- prometheus.MustNewConstMetric(c.hepErrors, prometheus.CounterValue, float64(h.WriteErrors), "write")
			ch <- prometheus.MustNewConstMetric(c.hepErrors, prometheus.CounterValue, float64(h.EncodeErrors), "encode")
		}
	}

	if c.deps.Proxy == nil {
		return // no edge stats wired
	}
	p := c.deps.Proxy()
	counter := func(d *prometheus.Desc, v float64, lv ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, v, lv...)
	}
	g(c.proxyRegs, float64(p.ActiveRegistrations))
	g(c.proxySubs, float64(p.ActiveSubscriptions))
	g(c.proxyDialogs, float64(p.ActiveDialogs))
	g(c.proxySessions, float64(p.ActiveSessions))
	draining := 0.0
	if p.Draining {
		draining = 1
	}
	g(c.proxyDraining, draining)
	g(c.proxyMedia, float64(p.ActiveMediaSessions))
	g(c.proxyWebRTC, float64(p.ActiveWebRTCSessions))
	counter(c.proxyRegTotal, float64(p.RegistrationTotal))
	counter(c.proxyRegFailure, float64(p.RegistrationFailure))
	counter(c.proxyRegAuth, float64(p.RegisterAuthFailures))
	counter(c.proxyRegUnans, float64(p.RegisterUnanswered))
	counter(c.proxyRegBrk, float64(p.RegisterBreakerRejects))
	for k, v := range p.RequestsIn {
		method, transport, _ := strings.Cut(k, "/")
		counter(c.proxyReqIn, float64(v), method, transport)
	}
	for class, v := range p.ResponsesOut {
		counter(c.proxyResOut, float64(v), class)
	}
	counter(c.proxyRTPPktRx, float64(p.RTPPacketsRx))
	counter(c.proxyRTPPktTx, float64(p.RTPPacketsTx))
	counter(c.proxyRTPRejected, float64(p.RTPRejectedPublic), "public")
	counter(c.proxyRTPRejected, float64(p.RTPRejectedPrivate), "private")
	counter(c.proxyRTPByteRx, float64(p.RTPBytesRx))
	counter(c.proxyRTPByteTx, float64(p.RTPBytesTx))
	counter(c.proxyPortFail, float64(p.PortAllocationFailures))
	counter(c.proxyICEFail, float64(p.ICEFailures))
	counter(c.proxyDTLSFail, float64(p.DTLSFailures))
	counter(c.proxyPanics, float64(p.HandlerPanics))
	for transport, v := range p.ParseFailures {
		counter(c.proxyParseFail, float64(v), transport)
	}
	for transport, v := range p.UpgradeFailures {
		counter(c.proxyUpgradeFail, float64(v), transport)
	}
	for kind, v := range p.PeerErrors {
		counter(c.proxyPeerErr, float64(v), kind)
	}
	for transport, v := range p.StreamConnections {
		g(c.proxyStreams, float64(v), transport)
	}
	for reason, v := range p.StreamRefused {
		counter(c.proxyStreamRef, float64(v), reason)
	}
	for reason, v := range p.StreamClosed {
		counter(c.proxyStreamCls, float64(v), reason)
	}
	for reason, v := range p.AdmissionDrops {
		counter(c.proxyAdmission, float64(v), reason)
	}
	for limit, v := range p.StructureDrops {
		counter(c.proxyStructDrop, float64(v), limit)
	}
	for reason, v := range p.CallsEnded {
		counter(c.proxyCallsEnded, float64(v), reason)
	}
	for plane, v := range p.AckMissed {
		counter(c.proxyAckMissed, float64(v), plane)
	}
	for reason, v := range p.InviteRejects {
		counter(c.proxyRejects, float64(v), reason)
	}
	for k, v := range p.InviteFailures {
		if parts := strings.SplitN(k, "/", 3); len(parts) == 3 {
			counter(c.proxyInviteFail, float64(v), parts[0], parts[1], parts[2])
		}
	}
	for reason, v := range p.RegisterBindingRejects {
		counter(c.proxyBindRej, float64(v), reason)
	}
	for method, v := range p.CredentialMismatches {
		counter(c.proxyCredMism, float64(v), method)
	}
	for name, n := range p.CarrierRegistrations {
		g(c.proxyCarrierReg, float64(n), name)
	}
	for k, v := range p.CarrierRequests {
		parts := strings.SplitN(k, "/", 3)
		if len(parts) == 3 {
			counter(c.proxyCarrierReq, float64(v), parts[0], parts[1], parts[2])
		}
	}
}

// udpSocketLabels lists the udp sockets to read and the socket label of each:
// "private" for a separate switch-facing socket, "shared" for the one socket
// that serves both sides (private.ip equal to public.bind), else "public".
func udpSocketLabels(infos []Listener) ([]netip.AddrPort, map[netip.AddrPort]string) {
	var want []netip.AddrPort
	label := map[netip.AddrPort]string{}
	for _, l := range infos {
		if l.Transport != "udp" {
			continue
		}
		ap, err := netip.ParseAddrPort(l.Bind)
		if err != nil {
			continue
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if _, dup := label[ap]; dup {
			continue // one series per address; a duplicate would fail the scrape
		}
		socket := "public"
		switch {
		case l.Private:
			socket = "private"
		case l.Shared:
			socket = "shared"
		}
		want = append(want, ap)
		label[ap] = socket
	}
	return want, label
}

// collectUDPSockets exports the kernel drop count and receive queue of the
// UDP SIP sockets the edge bound (Deps.ListenerInfos: the public udp
// listener and the private socket). A socket missing from /proc/net/udp{,6}
// exports nothing, and so does every socket off Linux.
func (c *collector) collectUDPSockets(ch chan<- prometheus.Metric) {
	if c.deps.ListenerInfos == nil {
		return
	}
	want, label := udpSocketLabels(c.deps.ListenerInfos())
	stats, ok := readUDPSockets(want)
	if !ok {
		return
	}
	for _, ap := range want {
		st, found := stats[ap]
		if !found {
			continue
		}
		ch <- prometheus.MustNewConstMetric(c.udpSockDrop, prometheus.CounterValue, float64(st.Drops), label[ap])
		ch <- prometheus.MustNewConstMetric(c.udpSockRxQ, prometheus.GaugeValue, float64(st.RxQueue), label[ap])
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	s.registry().ServeHTTP(w, r)
}

// registry builds the private Prometheus registry on first use (Go runtime
// metrics + the freesbc collector) and returns an http.Handler for it.
func (s *Server) registry() http.Handler {
	s.metricsOnce.Do(func() {
		reg := prometheus.NewRegistry()
		reg.MustRegister(collectors.NewGoCollector())
		// Linux-only series (cpu, memory, fds) are absent elsewhere.
		reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
		reg.MustRegister(newCollector(s.deps, &s.audit, &s.health, s.tlsRecord))
		s.metricsHandler = promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	})
	return s.metricsHandler
}
