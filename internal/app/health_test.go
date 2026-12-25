package app

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/edge"
)

type healthClock struct{ t time.Time }

func (c *healthClock) now() time.Time { return c.t }

func newTestHealth() (*healthSource, *healthClock) {
	clk := &healthClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	return &healthSource{now: clk.now}, clk
}

// find returns the condition with the given id.
func find(t *testing.T, conds []admin.HealthCondition, id string) (admin.HealthCondition, bool) {
	t.Helper()
	for _, c := range conds {
		if c.ID == id {
			return c, true
		}
	}
	return admin.HealthCondition{}, false
}

func ids(conds []admin.HealthCondition) []string {
	out := []string{}
	for _, c := range conds {
		out = append(out, c.ID)
	}
	slices.Sort(out)
	return out
}

func nodeInfo(addr string, cooling bool) edge.SwitchNodeInfo {
	n := edge.SwitchNodeInfo{Address: addr, State: edge.NodeHealthy}
	if cooling {
		n.State = edge.NodeCoolingDown
	}
	return n
}

func TestHealthSwitchCooldown(t *testing.T) {
	h, _ := newTestHealth()
	nodes := func(a, b bool) healthInputs {
		return healthInputs{Switch: []edge.SwitchNodeInfo{nodeInfo("10.0.0.1:5060", a), nodeInfo("10.0.0.2:5060", b)}}
	}
	if got := h.derive(nodes(false, false)); len(got) != 0 {
		t.Fatalf("healthy = %v", ids(got))
	}
	got := h.derive(nodes(true, false))
	c, ok := find(t, got, "switch_cooldown:10.0.0.1:5060")
	if !ok || len(got) != 1 || c.Severity != admin.HealthDegraded {
		t.Fatalf("one node cooling = %+v, want one degraded condition", got)
	}
	got = h.derive(nodes(true, true))
	if len(got) != 2 {
		t.Fatalf("all cooling = %v", ids(got))
	}
	for _, c := range got {
		if c.Severity != admin.HealthCritical {
			t.Errorf("%s = %s, want critical when every node is cooling", c.ID, c.Severity)
		}
	}
	if got := h.derive(nodes(false, true)); len(got) != 1 || got[0].Severity != admin.HealthDegraded {
		t.Errorf("after the first recovered = %+v", got)
	}
	// A single-node pool that cools is every node.
	one := healthInputs{Switch: []edge.SwitchNodeInfo{nodeInfo("10.0.0.1:5060", true)}}
	if got := h.derive(one); len(got) != 1 || got[0].Severity != admin.HealthCritical {
		t.Errorf("single node cooling = %+v, want critical", got)
	}
	one.Switch[0] = nodeInfo("10.0.0.1:5060", false)
	if got := h.derive(one); len(got) != 0 {
		t.Errorf("single node recovered = %v", ids(got))
	}

	// A retiring node (issue #425) that cools is reported, marked, and is
	// not counted among the nodes new requests use: the live node alone
	// cooling is every node, and the retiring one stays degraded.
	retiring := nodeInfo("10.0.0.9:5060", true)
	retiring.Retiring = true
	pool := healthInputs{Switch: []edge.SwitchNodeInfo{nodeInfo("10.0.0.1:5060", false), retiring}}
	got = h.derive(pool)
	if c, ok := find(t, got, "switch_cooldown:10.0.0.9:5060"); !ok || len(got) != 1 || c.Severity != admin.HealthDegraded ||
		!strings.Contains(c.Message, "retiring switch node 10.0.0.9:5060") {
		t.Fatalf("retiring node cooling = %+v, want one degraded condition naming it retiring", got)
	}
	pool.Switch[0] = nodeInfo("10.0.0.1:5060", true)
	got = h.derive(pool)
	if c, ok := find(t, got, "switch_cooldown:10.0.0.1:5060"); !ok || len(got) != 2 || c.Severity != admin.HealthCritical {
		t.Errorf("the one live node cooling beside a retiring one = %+v, want it critical", got)
	}
	if c, ok := find(t, got, "switch_cooldown:10.0.0.9:5060"); !ok || c.Severity != admin.HealthDegraded {
		t.Errorf("retiring node = %+v, want degraded", c)
	}
}

func TestHealthCarrierDNS(t *testing.T) {
	h, _ := newTestHealth()
	addrs := func(n int) []edge.CarrierAddress {
		out := []edge.CarrierAddress{}
		for i := 0; i < n; i++ {
			out = append(out, edge.CarrierAddress{Address: "192.0.2.1:5060", InUse: i == 0})
		}
		return out
	}
	with := func(failing bool, n int) healthInputs {
		return healthInputs{Carriers: []edge.CarrierInfo{{Name: "acme", Failing: failing, LastError: "resolver down", Addresses: addrs(n)}}}
	}
	if got := h.derive(with(false, 2)); len(got) != 0 {
		t.Fatalf("healthy = %v", ids(got))
	}
	got := h.derive(with(true, 2))
	if c, ok := find(t, got, "carrier_dns:acme"); !ok || c.Severity != admin.HealthDegraded || c.Detail != "resolver down" {
		t.Fatalf("stale set = %+v, want degraded with the error", got)
	}
	got = h.derive(with(true, 0))
	if c, ok := find(t, got, "carrier_dns:acme"); !ok || c.Severity != admin.HealthCritical {
		t.Fatalf("no address = %+v, want critical", got)
	}
	if got := h.derive(with(false, 1)); len(got) != 0 {
		t.Errorf("recovered = %v", ids(got))
	}
}

// config_reload_failed is raised by a failed reload (the error is in the
// message, since the previous snapshot keeps running) and cleared by the
// next good one.
func TestHealthConfigReloadFailed(t *testing.T) {
	h, _ := newTestHealth()
	if got := h.derive(healthInputs{Reload: config.ReloadStatus{RestartRequired: []string{}}}); len(got) != 0 {
		t.Fatalf("clean = %v", ids(got))
	}
	failed := config.ReloadStatus{LastError: "edge.switch: bad address", LastErrorAt: time.Unix(1000, 0)}
	got := h.derive(healthInputs{Reload: failed})
	c, ok := find(t, got, "config_reload_failed")
	if !ok || len(got) != 1 || c.Severity != admin.HealthDegraded || !strings.Contains(c.Message, "edge.switch: bad address") {
		t.Fatalf("failed reload = %+v", got)
	}
	if got := h.derive(healthInputs{Reload: config.ReloadStatus{LastOK: time.Unix(2000, 0)}}); len(got) != 0 {
		t.Errorf("after a good reload = %v", ids(got))
	}
}

// config_restart_required lists the pending restart-only keys and clears
// once none is pending.
func TestHealthConfigRestartRequired(t *testing.T) {
	h, _ := newTestHealth()
	got := h.derive(healthInputs{Reload: config.ReloadStatus{RestartRequired: []string{"edge.listen", "rtp"}}})
	c, ok := find(t, got, "config_restart_required")
	if !ok || len(got) != 1 || c.Severity != admin.HealthDegraded ||
		!strings.Contains(c.Detail, "edge.listen") || !strings.Contains(c.Detail, "rtp") {
		t.Fatalf("pending keys = %+v", got)
	}
	if got := h.derive(healthInputs{Reload: config.ReloadStatus{RestartRequired: []string{}}}); len(got) != 0 {
		t.Errorf("after restart = %v", ids(got))
	}
}

// rtp_ports raises degraded at portsDegradedPercent (90%) and clears only
// below portsClearPercent (80%); critical raises at 100% and steps down to
// degraded only below portsCriticalClearPercent (95%).
func TestHealthRTPPorts(t *testing.T) {
	h, _ := newTestHealth()
	steps := []struct {
		name      string
		inUse     int
		total     int
		want      admin.HealthSeverity // "" means no condition
		exhausted bool                 // message contains "exhausted"
	}{
		// Raise: on a fresh source, 89 is absent; 90 raises degraded.
		{"fresh below raise", 89, 100, "", false},
		{"raise degraded at 90%", 90, 100, admin.HealthDegraded, false},
		// No flap at 90: stays degraded across 89/91 oscillations.
		{"hover 89% stays degraded", 89, 100, admin.HealthDegraded, false},
		{"hover 91% stays degraded", 91, 100, admin.HealthDegraded, false},
		{"hover 89% again stays degraded", 89, 100, admin.HealthDegraded, false},
		{"hover 91% again stays degraded", 91, 100, admin.HealthDegraded, false},
		// Clear: 80 is not below 80; 79 clears; 89 stays absent until 90.
		{"80% boundary stays degraded", 80, 100, admin.HealthDegraded, false},
		{"79% clears", 79, 100, "", false},
		{"89% after clear stays absent", 89, 100, "", false},
		// No flap at 100: stays critical down to 95, steps down at 94.
		{"100% raises critical", 100, 100, admin.HealthCritical, true},
		{"99% stays critical without exhausted text", 99, 100, admin.HealthCritical, false},
		{"100% again critical with exhausted text", 100, 100, admin.HealthCritical, true},
		{"99% again stays critical", 99, 100, admin.HealthCritical, false},
		{"95% boundary stays critical", 95, 100, admin.HealthCritical, false},
		{"94% steps down to degraded", 94, 100, admin.HealthDegraded, false},
		// Straight from critical to cleared below 80%.
		{"back to 100% critical", 100, 100, admin.HealthCritical, true},
		{"79% clears directly from critical", 79, 100, "", false},
		// Zero total is absent and resets state, so 85/100 afterwards is absent.
		{"raise degraded before zero-total reset", 90, 100, admin.HealthDegraded, false},
		{"zero total is absent and resets state", 0, 0, "", false},
		{"85% after reset stays absent", 85, 100, "", false},
		// Small pool (total 10): 9 raises degraded, 8 holds, 7 clears.
		{"small pool 9/10 raises degraded", 9, 10, admin.HealthDegraded, false},
		{"small pool 8/10 stays degraded", 8, 10, admin.HealthDegraded, false},
		{"small pool 7/10 clears", 7, 10, "", false},
	}
	for i, tc := range steps {
		got := h.derive(healthInputs{PortsInUse: tc.inUse, PortsTotal: tc.total})
		c, ok := find(t, got, "rtp_ports")
		if tc.want == "" {
			if ok {
				t.Fatalf("step %d (%s, %d/%d) = %+v, want absent", i, tc.name, tc.inUse, tc.total, c)
			}
			continue
		}
		if !ok || c.Severity != tc.want {
			t.Fatalf("step %d (%s, %d/%d) = %+v (ok=%v), want %q", i, tc.name, tc.inUse, tc.total, c, ok, tc.want)
		}
		if c.Detail != "" {
			t.Errorf("step %d (%s, %d/%d): Detail = %q, want empty", i, tc.name, tc.inUse, tc.total, c.Detail)
		}
		hasExhausted := strings.Contains(c.Message, "exhausted")
		if hasExhausted != tc.exhausted {
			t.Errorf("step %d (%s, %d/%d): Message = %q, exhausted = %v, want %v", i, tc.name, tc.inUse, tc.total, c.Message, hasExhausted, tc.exhausted)
		}
		if !tc.exhausted && !strings.Contains(c.Message, "% used") {
			t.Errorf("step %d (%s, %d/%d): Message = %q, want %% used format", i, tc.name, tc.inUse, tc.total, c.Message)
		}
	}
}

// shield_ban_cap is raised when the counter rises and cleared after it
// has stood still for banCapQuiet; a further rise restarts the wait.
func TestHealthShieldBanCap(t *testing.T) {
	h, clk := newTestHealth()
	active := func(n int64) bool {
		_, ok := find(t, h.derive(healthInputs{BanRejected: n}), "shield_ban_cap")
		return ok
	}
	if active(0) {
		t.Fatal("raised with a zero counter")
	}
	clk.t = clk.t.Add(5 * time.Second)
	if !active(3) {
		t.Fatal("not raised when the counter rose")
	}
	clk.t = clk.t.Add(banCapQuiet - time.Second)
	if !active(3) {
		t.Fatal("cleared before the counter was quiet for banCapQuiet")
	}
	clk.t = clk.t.Add(2 * time.Second) // 61 s without a rise
	if active(3) {
		t.Fatal("not cleared after banCapQuiet without a rise")
	}
	clk.t = clk.t.Add(time.Hour)
	if active(3) {
		t.Fatal("raised again with no new rejection")
	}
	if !active(4) {
		t.Fatal("not raised by a new rejection")
	}
	clk.t = clk.t.Add(banCapQuiet - time.Second)
	if !active(5) { // rises again: the wait restarts
		t.Fatal("not still raised")
	}
	clk.t = clk.t.Add(banCapQuiet - time.Second)
	if !active(5) {
		t.Fatal("cleared early although the counter rose within banCapQuiet")
	}
	clk.t = clk.t.Add(2 * time.Second)
	if active(5) {
		t.Fatal("not cleared")
	}
}

func TestHealthAdminPlainRemote(t *testing.T) {
	tls := &config.TLSConfig{Cert: "c", Key: "k"}
	for _, tc := range []struct {
		name string
		cfg  *config.AdminConfig
		tls  *config.TLSConfig
		want bool
	}{
		{"no admin", nil, nil, false},
		{"loopback plain", &config.AdminConfig{Listen: "127.0.0.1:8080"}, nil, false},
		{"v6 loopback plain", &config.AdminConfig{Listen: "[::1]:8080"}, nil, false},
		{"remote plain", &config.AdminConfig{Listen: "10.0.0.5:8080"}, nil, true},
		{"remote allowed without tls", &config.AdminConfig{Listen: "10.0.0.5:8080", AllowRemote: true}, nil, true},
		{"remote with tls", &config.AdminConfig{Listen: "10.0.0.5:8080", AllowRemote: true}, tls, false},
	} {
		if got := adminPlainRemote(tc.cfg, tc.tls); got != tc.want {
			t.Errorf("%s: adminPlainRemote = %v, want %v", tc.name, got, tc.want)
		}
		h, _ := newTestHealth()
		c, ok := find(t, h.derive(healthInputs{AdminPlainRemote: tc.want}), "admin_plain_remote")
		if ok != tc.want || ok && c.Severity != admin.HealthCritical {
			t.Errorf("%s: condition = %+v, %v", tc.name, c, ok)
		}
	}
}

// adminDeps wires Health to a real edge: a fresh edge-only plane has no
// active condition.
func TestAdminDepsHealthWired(t *testing.T) {
	cfg, err := config.Parse([]byte(edgeOnlyYAML))
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv, err := edge.New(config.NewStore(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)),
		edge.WithPrivateAddr(netip.MustParseAddrPort("127.0.0.1:10054")))
	if err != nil {
		t.Fatal(err)
	}
	deps := adminDeps(edgeSrv, "test", cfg, config.NewStore(cfg))
	if deps.Health == nil {
		t.Fatal("Deps.Health is nil")
	}
	if got := deps.Health(); len(got) != 0 {
		t.Errorf("fresh edge reports conditions %v", ids(got))
	}
}

// ack_missed:<plane> is raised at ackMissThreshold misses within the
// window the edge counts over, names the advertised endpoint, and clears
// once the window holds fewer.
func TestHealthAckMissed(t *testing.T) {
	h, _ := newTestHealth()
	conds := func(public, private int) []admin.HealthCondition {
		return h.derive(healthInputs{AckMisses: []edge.AckMiss{
			{Plane: "public", Recent: public, Endpoint: "sip:203.0.113.7:5060"},
			{Plane: "private", Recent: private, Endpoint: "sip:10.77.0.2:5060"},
		}})
	}
	if _, ok := find(t, conds(ackMissThreshold-1, ackMissThreshold-1), "ack_missed:public"); ok {
		t.Fatal("raised below the threshold")
	}
	c, ok := find(t, conds(ackMissThreshold, 0), "ack_missed:public")
	if !ok {
		t.Fatal("public not raised at the threshold")
	}
	if c.Severity != admin.HealthDegraded || !strings.Contains(c.Message, "sip:203.0.113.7:5060") {
		t.Errorf("public condition = %+v", c)
	}
	if _, ok := find(t, conds(ackMissThreshold, 0), "ack_missed:private"); ok {
		t.Error("private raised by public misses")
	}
	c, ok = find(t, conds(0, ackMissThreshold+2), "ack_missed:private")
	if !ok || !strings.Contains(c.Message, "sip:10.77.0.2:5060") {
		t.Errorf("private condition = %+v, raised %v", c, ok)
	}
	if _, ok := find(t, conds(0, 0), "ack_missed:private"); ok {
		t.Error("not cleared when the window holds none")
	}
}

// A drained node (issue #443) raises no condition and is not one of "every
// node": the undrained ones cooling is critical, however the drained one is.
func TestHealthSwitchCooldownDrained(t *testing.T) {
	h, _ := newTestHealth()
	pool := func(live, drained bool) healthInputs {
		d := nodeInfo("10.0.0.2:5060", drained)
		d.Draining = true
		return healthInputs{Switch: []edge.SwitchNodeInfo{nodeInfo("10.0.0.1:5060", live), d}}
	}
	if got := h.derive(pool(false, true)); len(got) != 0 {
		t.Errorf("only the drained node cooling = %+v, want no condition", got)
	}
	for _, drainedCools := range []bool{false, true} {
		got := h.derive(pool(true, drainedCools))
		if c, ok := find(t, got, "switch_cooldown:10.0.0.1:5060"); !ok || len(got) != 1 || c.Severity != admin.HealthCritical ||
			!strings.Contains(c.Detail, "not drained") {
			t.Errorf("the undrained node cooling (drained cooling: %v) = %+v, want it alone and critical", drainedCools, got)
		}
	}
}
