package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// testServerWithMetrics returns a test server whose Deps are overridden with
// known values for exercising /metrics exposition.
func testServerWithMetrics(t *testing.T, activeCalls, portsInUse, portsTotal int, shield ShieldStats) *Server {
	t.Helper()
	deps := emptyDeps()
	deps.ActiveCalls = func() int { return activeCalls }
	deps.Ports = func() (int, int) { return portsInUse, portsTotal }
	deps.Shield = func() ShieldStats { return shield }
	return newTestServer(t, deps)
}

func TestMetricsExposition(t *testing.T) {
	// deps with known values
	s := testServerWithMetrics(t /*activeCalls*/, 3 /*ports*/, 2, 4,
		ShieldStats{DropsByReason: map[string]int64{"rate": 7, "scanner": 0, "banned": 0},
			BansByKind:            map[string]int{"ip": 4, "udp_ip": 0},
			BanAddsRejectedByKind: map[string]int64{"udp_socket": 9}})
	body := authGET(t, s, "/metrics")
	str := string(body)
	for _, want := range []string{
		"freesbc_active_calls 3",
		"freesbc_media_ports_in_use 2",
		"freesbc_media_ports_total 4",
		`freesbc_shield_drops_total{reason="rate"} 7`,
		`freesbc_shield_bans{kind="ip"} 4`,
		`freesbc_shield_bans{kind="udp_ip"} 0`,
		`freesbc_shield_bans{kind="udp_socket"} 0`,
		`freesbc_shield_ban_adds_rejected_total{kind="ip"} 0`,
		`freesbc_shield_ban_adds_rejected_total{kind="udp_ip"} 0`,
		`freesbc_shield_ban_adds_rejected_total{kind="udp_socket"} 9`,
	} {
		if !strings.Contains(str, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, str)
		}
	}
}

// The stream connection gauge and its refusal and close counters render one
// series per transport and reason, zeros included.
func TestMetricsStreamConnections(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{
			StreamConnections: map[string]int64{"tcp": 3, "tls": 0},
			StreamRefused:     map[string]uint64{"ip_cap": 5, "global_cap": 0},
			StreamClosed:      map[string]uint64{"idle": 2, "slow": 0},
		}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_stream_connections{transport="tcp"} 3`,
		`freesbc_edge_stream_connections{transport="tls"} 0`,
		`freesbc_edge_stream_refused_total{reason="ip_cap"} 5`,
		`freesbc_edge_stream_refused_total{reason="global_cap"} 0`,
		`freesbc_edge_stream_closed_total{reason="idle"} 2`,
		`freesbc_edge_stream_closed_total{reason="slow"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, body)
		}
	}
}

// The end-reason and reject counters render one series per reason, zeros
// included, so a rate() has a baseline from the first scrape.
func TestMetricsCallEndAndRejectCounters(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{
			CallsEnded:             map[string]uint64{"bye_caller": 2, "rtp_silence": 0},
			InviteRejects:          map[string]uint64{"early_cap": 1, "port_exhausted": 0, "session_cap": 3, "invite_rate": 0},
			InviteFailures:         map[string]uint64{"carrier/outbound/4xx": 2, "switch/inbound/timeout": 0},
			RegisterBindingRejects: map[string]uint64{"no_contact": 2, "no_auth": 0, "auth_aor_mismatch": 1},
			CredentialMismatches:   map[string]uint64{"INVITE": 4, "MESSAGE": 0},
			ActiveSessions:         4, ActiveSubscriptions: 7,
		}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_calls_ended_total{reason="bye_caller"} 2`,
		`freesbc_edge_calls_ended_total{reason="rtp_silence"} 0`,
		`freesbc_edge_register_binding_rejected_total{reason="no_contact"} 2`,
		`freesbc_edge_register_binding_rejected_total{reason="no_auth"} 0`,
		`freesbc_edge_register_binding_rejected_total{reason="auth_aor_mismatch"} 1`,
		`freesbc_edge_credential_mismatch_total{method="INVITE"} 4`,
		`freesbc_edge_credential_mismatch_total{method="MESSAGE"} 0`,
		`freesbc_edge_invite_rejects_total{reason="early_cap"} 1`,
		`freesbc_edge_invite_rejects_total{reason="port_exhausted"} 0`,
		`freesbc_edge_invite_rejects_total{reason="session_cap"} 3`,
		`freesbc_edge_invite_rejects_total{reason="invite_rate"} 0`,
		`freesbc_edge_invite_failures_total{class="4xx",direction="outbound",leg="carrier"} 2`,
		`freesbc_edge_invite_failures_total{class="timeout",direction="inbound",leg="switch"} 0`,
		"freesbc_edge_sessions 4",
		"freesbc_edge_subscriptions 7",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, body)
		}
	}
}

// freesbc_edge_structure_drops_total renders one series per limit, zeros
// included.
func TestMetricsStructureDrops(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{StructureDrops: map[string]uint64{"via": 2, "route": 0, "record_route": 0,
			"header_line": 3, "headers": 5}}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_structure_drops_total{limit="via"} 2`,
		`freesbc_edge_structure_drops_total{limit="route"} 0`,
		`freesbc_edge_structure_drops_total{limit="record_route"} 0`,
		`freesbc_edge_structure_drops_total{limit="header_line"} 3`,
		`freesbc_edge_structure_drops_total{limit="headers"} 5`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, body)
		}
	}
}

// The counter is there before the first case, and has no labels.
func TestMetricsMediaNeverLatched(t *testing.T) {
	deps := emptyDeps()
	for _, n := range []uint64{0, 2} {
		deps.Proxy = func() ProxyStats { return ProxyStats{MediaNeverLatched: n} }
		if want := fmt.Sprintf("\nfreesbc_edge_media_never_latched_total %d\n", n); !strings.Contains(string(authGET(t, newTestServer(t, deps), "/metrics")), want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
}

// freesbc_edge_ack_missed_total exports both planes, including from zero.
func TestMetricsAckMissedCounters(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{AckMissed: map[string]uint64{"public": 0, "private": 0}}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_ack_missed_total{plane="public"} 0`,
		`freesbc_edge_ack_missed_total{plane="private"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	deps.Proxy = func() ProxyStats {
		return ProxyStats{AckMissed: map[string]uint64{"public": 5, "private": 1}}
	}
	body = string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_ack_missed_total{plane="public"} 5`,
		`freesbc_edge_ack_missed_total{plane="private"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
}

// The certificate expiry gauge carries not-after as Unix seconds under the
// cert file path, and is absent when no certificate is loaded.
func TestMetricsTLSCertExpiry(t *testing.T) {
	notAfter := time.Now().Add(40 * 24 * time.Hour).Truncate(time.Second)
	cert, key := writeTLSPair(t, t.TempDir(), "m.example.test", notAfter, false)
	body := string(authGET(t, tlsServer(t, cert, key), "/metrics"))
	want := fmt.Sprintf("freesbc_tls_cert_expiry_timestamp_seconds{path=%q} %s", cert, strconv.FormatFloat(float64(notAfter.Unix()), 'g', -1, 64))
	if !strings.Contains(body, want) {
		t.Errorf("/metrics missing %q\n---\n%s", want, body)
	}
	if body := string(authGET(t, testServer(t), "/metrics")); strings.Contains(body, "freesbc_tls_cert_expiry_timestamp_seconds") {
		t.Errorf("gauge exported with no certificate loaded")
	}
}

// The config reload gauges are exported when Deps.Reload is wired and
// absent when it is not.
func TestMetricsConfigReload(t *testing.T) {
	deps := emptyDeps()
	deps.Reload = func() config.ReloadStatus {
		return config.ReloadStatus{RestartRequired: []string{"public", "rtp"}, LastError: "boom"}
	}
	str := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{"freesbc_config_restart_required 2", "freesbc_config_reload_failed 1"} {
		if !strings.Contains(str, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	deps.Reload = func() config.ReloadStatus { return config.ReloadStatus{} }
	str = string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{"freesbc_config_restart_required 0", "freesbc_config_reload_failed 0"} {
		if !strings.Contains(str, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	str = string(authGET(t, testServer(t), "/metrics"))
	if strings.Contains(str, "freesbc_config_") {
		t.Error("config gauges exported with no Reload dep")
	}
}

// The process collector is registered next to the Go collector. Its series
// beyond process_start_time_seconds are Linux-only, so only that one is
// required everywhere.
func TestMetricsProcessCollector(t *testing.T) {
	str := string(authGET(t, testServer(t), "/metrics"))
	for _, want := range []string{"go_goroutines", "process_start_time_seconds"} {
		if !strings.Contains(str, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	if runtime.GOOS == "linux" {
		for _, want := range []string{"process_cpu_seconds_total", "process_resident_memory_bytes", "process_open_fds"} {
			if !strings.Contains(str, want) {
				t.Errorf("/metrics missing %q", want)
			}
		}
	}
}

func pprofServer(t *testing.T, on bool) *Server {
	t.Helper()
	s := testServer(t)
	s.cfg.Pprof = on
	return s
}

func TestPprofOffIs404(t *testing.T) {
	s := pprofServer(t, false)
	rr := httptest.NewRecorder()
	req := newReq("GET", "/debug/pprof/", nil)
	req.SetBasicAuth("admin", "secret")
	s.handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("pprof off: got %d want 404", rr.Code)
	}
}

func TestPprofOnNeedsAuth(t *testing.T) {
	s := pprofServer(t, true)
	rr := httptest.NewRecorder()
	s.handler().ServeHTTP(rr, newReq("GET", "/debug/pprof/", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("pprof without creds: got %d want 401", rr.Code)
	}
	if body := string(authGET(t, s, "/debug/pprof/")); !strings.Contains(body, "goroutine") {
		t.Errorf("pprof index lacks goroutine profile: %s", body)
	}
	if body := authGET(t, s, "/debug/pprof/cmdline"); len(body) == 0 {
		t.Error("pprof cmdline empty")
	}
	if body := authGET(t, s, "/debug/pprof/heap?debug=1"); len(body) == 0 {
		t.Error("pprof heap empty")
	}
}

// The HEP counters render only when the mirror is configured.
func TestMetricsHEP(t *testing.T) {
	deps := emptyDeps()
	if body := string(authGET(t, newTestServer(t, deps), "/metrics")); strings.Contains(body, "freesbc_hep_") {
		t.Errorf("hep series exported with no hep wired")
	}
	deps = emptyDeps()
	deps.HEP = func() *HEPStats { return &HEPStats{Sent: 7, Dropped: 2, WriteErrors: 3, EncodeErrors: 1} }
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		"freesbc_hep_packets_sent_total 7",
		"freesbc_hep_packets_dropped_total 2",
		`freesbc_hep_errors_total{kind="write"} 3`,
		`freesbc_hep_errors_total{kind="encode"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, body)
		}
	}
}

// The WebSocket upgrade failure counter is exported per transport from
// ProxyStats.
func TestMetricsUpgradeFailures(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{UpgradeFailures: map[string]uint64{"WS": 0, "WSS": 3}}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_sip_upgrade_failures_total{transport="WS"} 0`,
		`freesbc_sip_upgrade_failures_total{transport="WSS"} 3`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
}

// The peer-triggered sipgo error counter is exported per kind from ProxyStats,
// including zero values.
func TestMetricsPeerErrors(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{PeerErrors: map[string]uint64{
			"stream_read":    0,
			"keepalive_pong": 2,
			"request_tx":     5,
			"stateless_400":  1,
			"response_tx":    0,
		}}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_sip_peer_errors_total{kind="stream_read"} 0`,
		`freesbc_sip_peer_errors_total{kind="keepalive_pong"} 2`,
		`freesbc_sip_peer_errors_total{kind="request_tx"} 5`,
		`freesbc_sip_peer_errors_total{kind="stateless_400"} 1`,
		`freesbc_sip_peer_errors_total{kind="response_tx"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
}

// freesbc_rtp_packets_rejected_total exports both planes, including from zero.
func TestMetricsRTPRejectedCounters(t *testing.T) {
	for name, st := range map[string]ProxyStats{
		"zero":  {},
		"fills": {RTPRejectedPublic: 290, RTPRejectedPrivate: 3},
	} {
		deps := emptyDeps()
		deps.Proxy = func() ProxyStats { return st }
		body := string(authGET(t, newTestServer(t, deps), "/metrics"))
		pub, priv := "0", "0"
		if name == "fills" {
			pub, priv = "290", "3"
		}
		for _, want := range []string{
			`freesbc_rtp_packets_rejected_total{plane="public"} ` + pub,
			`freesbc_rtp_packets_rejected_total{plane="private"} ` + priv,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: /metrics missing %q", name, want)
			}
		}
	}
}

// freesbc_edge_admission_drops_total exports every reason from ProxyStats,
// including zero values.
func TestMetricsAdmissionDrops(t *testing.T) {
	deps := emptyDeps()
	deps.Proxy = func() ProxyStats {
		return ProxyStats{AdmissionDrops: map[string]uint64{
			"invite_not_admitted":  2,
			"options_not_admitted": 0,
			"method_not_admitted":  0,
		}}
	}
	body := string(authGET(t, newTestServer(t, deps), "/metrics"))
	for _, want := range []string{
		`freesbc_edge_admission_drops_total{reason="invite_not_admitted"} 2`,
		`freesbc_edge_admission_drops_total{reason="options_not_admitted"} 0`,
		`freesbc_edge_admission_drops_total{reason="method_not_admitted"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\n---\n%s", want, body)
		}
	}
}
