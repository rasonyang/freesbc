package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

const diagHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// diagStub is what a stub process reports to diag. The zero value of each
// member reports nothing wrong.
type diagStub struct {
	reload   config.ReloadStatus
	health   []admin.HealthCondition
	nodes    []admin.SwitchNode
	carriers []admin.Carrier
	proxy    admin.ProxyStats
	shield   admin.ShieldStats
	ports    int
}

// serveDiag serves d as the process running cfg.
func serveDiag(t *testing.T, cfg string, d diagStub) (sock string) {
	t.Helper()
	sock = shortSocket(t)
	if d.reload.SHA256 == "" {
		d.reload.SHA256 = sumOf(t, cfg)
		d.reload.Watching = true
	}
	serveControl(t, cfg, sock, config.NewStore(&config.Config{}), admin.Deps{
		Version:       version,
		Ready:         func() bool { return true },
		Reload:        func() config.ReloadStatus { return d.reload },
		Ports:         func() (int, int) { return d.ports, 100 },
		ActiveCalls:   func() int { return 3 },
		DrainState:    func() (bool, time.Time) { return false, time.Time{} },
		SetDraining:   func(bool) bool { return false },
		Registrations: func(string, int, int) ([]admin.Registration, int) { return nil, 7 },
		Health:        func() []admin.HealthCondition { return d.health },
		SwitchNodes:   func() []admin.SwitchNode { return d.nodes },
		Carriers:      func() []admin.Carrier { return d.carriers },
		Proxy:         func() admin.ProxyStats { return d.proxy },
		Shield:        func() admin.ShieldStats { return d.shield },
	})
	return sock
}

// runDiag runs diag --json, which exits 0 with one line of at most 16 KiB.
func runDiag(t *testing.T, args ...string) (app.DiagResult, jsonEnvelope, string) {
	t.Helper()
	code, out, errOut := runCLI(append([]string{"diag", "--json"}, args...)...)
	if code != ExitOK || errOut != "" {
		t.Fatalf("diag %v: exit %d, stderr %q, stdout %s", args, code, errOut, out)
	}
	if len(out) > 16*1024 {
		t.Errorf("line is %d bytes, want at most 16 KiB", len(out))
	}
	env := parseJSONLine(t, out)
	if !env.OK || env.Command != "diag" {
		t.Fatalf("envelope %s", out)
	}
	var res app.DiagResult
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatalf("result %s: %v", env.Result, err)
	}
	var raw any
	if err := json.Unmarshal(env.Result, &raw); err != nil {
		t.Fatal(err)
	}
	checkLists(t, "result", raw)
	return res, env, out
}

// checkLists checks every list of the report: none is null, and each says
// truthfully whether it was cut.
func checkLists(t *testing.T, at string, v any) {
	t.Helper()
	switch v := v.(type) {
	case nil:
		t.Errorf("%s is null", at)
	case []any:
		for i, e := range v {
			checkLists(t, fmt.Sprintf("%s[%d]", at, i), e)
		}
	case map[string]any:
		if total, ok := v["total"]; ok && at != "result.runtime.ports" {
			items, isList := v["items"].([]any)
			if !isList || v["returned"] != float64(len(items)) || v["truncated"] != (float64(len(items)) < total.(float64)) {
				t.Errorf("%s: total %v, returned %v, truncated %v, %d items", at, total, v["returned"], v["truncated"], len(items))
			}
		}
		for k, e := range v {
			checkLists(t, at+"."+k, e)
		}
	}
}

func findingCodes(res app.DiagResult) []string {
	var out []string
	for _, f := range res.Findings.Items {
		out = append(out, f.Severity+" "+f.Code)
	}
	return out
}

func wantFindings(t *testing.T, res app.DiagResult, want ...string) {
	t.Helper()
	if got := findingCodes(res); !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v (%+v)", got, want, res.Findings.Items)
	}
}

func diagFile(t *testing.T, body string) string {
	t.Helper()
	return writeFile(t, t.TempDir(), "freesbc.yaml", body)
}

func TestDiagHealthy(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	res, env, _ := runDiag(t, "-c", cfg, "--socket", serveDiag(t, cfg, diagStub{}))
	wantFindings(t, res)
	if res.RuntimePart != app.DiagRuntimeComplete || res.Config.Problems.Total != 0 || len(env.Warnings) != 0 {
		t.Fatalf("%s", env.Result)
	}
	rt := res.Runtime
	if rt == nil || !rt.Ready || !rt.Reload.InSync || rt.ActiveCalls != 3 || *rt.Registrations != 7 || *rt.Draining ||
		rt.Health != "ok" || rt.TLS.Loaded || rt.Counters.Total != 0 || rt.SwitchNodes.Total != 0 || rt.Carriers.Total != 0 {
		t.Errorf("runtime = %s", env.Result)
	}
	if !strings.HasPrefix(string(env.Result), `{"findings":`) {
		t.Errorf("findings are not first: %.60s", env.Result)
	}
}

func TestDiagNoProcess(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	res, env, _ := runDiag(t, "-c", cfg)
	wantFindings(t, res, "critical not_running")
	wantNoSocketText(t, res.Findings.Items[0].Message, res.Findings.Items[0].Hint)
	if res.RuntimePart != app.DiagRuntimeMissing || res.Runtime != nil || strings.Contains(string(env.Result), `"runtime":`) {
		t.Errorf("%s", env.Result)
	}
	// Both paths of the rule, each with its reason.
	if len(res.Sockets.Items) != 2 || res.Sockets.Items[1].Path != filepath.Join(filepath.Dir(cfg), ".freesbc.yaml.sock") {
		t.Fatalf("sockets = %+v", res.Sockets)
	}
	for _, s := range res.Sockets.Items {
		if s.Code != app.CodeNotRunning || !strings.Contains(s.Message, s.Path) {
			t.Errorf("socket = %+v", s)
		}
	}
}

// One fact is one finding: a cooling node and a failing carrier are each in a
// section and in a health condition.
func TestDiagListsWhatIsWrong(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	now := time.Now()
	sock := serveDiag(t, cfg, diagStub{
		health: []admin.HealthCondition{
			{ID: "carrier_dns:acme", Severity: admin.HealthDegraded, Message: "carrier acme: DNS lookup failing", Detail: "no such host"},
			{ID: "switch_cooldown:10.77.0.10:5060", Severity: admin.HealthCritical, Message: "switch node cools down"},
		},
		nodes: []admin.SwitchNode{
			{Address: "10.77.0.10:5060", State: "cooling_down", CooldownRemaining: 20 * time.Second, LastFailure: now},
			{Address: "10.77.0.11:5060", State: "healthy"},
		},
		carriers: []admin.Carrier{
			{Name: "ok", Host: "192.0.2.9", Transport: "udp"},
			{Name: "acme", Host: "sip.acme.example", Transport: "udp", Failing: true, LastError: "no such host", ExpiresAt: now},
		},
		proxy:  admin.ProxyStats{AdmissionDrops: map[string]uint64{"not_registered": 4, "idle": 0}},
		shield: admin.ShieldStats{DropsByReason: map[string]int64{"scanner": 9}},
	})
	res, env, _ := runDiag(t, "-c", cfg, "--socket", sock)
	wantFindings(t, res, "critical switch_cooldown:10.77.0.10:5060", "degraded carrier_dns:acme")

	rt := res.Runtime
	if rt == nil || rt.SwitchNodes.Total != 1 || rt.SwitchNodes.Items[0].CooldownSeconds != 20 || rt.SwitchNodes.Items[0].LastFailure != now.UTC().Format(time.RFC3339) {
		t.Fatalf("switch nodes: %s", env.Result)
	}
	if rt.Carriers.Total != 1 || rt.Carriers.Items[0].Name != "acme" || rt.Carriers.Items[0].LastError != "no such host" {
		t.Errorf("carriers: %+v", rt.Carriers)
	}
	var counters []string
	for _, c := range rt.Counters.Items {
		for _, s := range c.Items {
			counters = append(counters, fmt.Sprint(c.Name, s.Labels, s.Value))
		}
	}
	want := []string{"freesbc_edge_admission_drops_totalmap[reason:not_registered] 4", "freesbc_shield_drops_totalmap[reason:scanner] 9"}
	if !slices.Equal(counters, want) {
		t.Errorf("counters = %v, want %v", counters, want)
	}
	// Times go to the second.
	for _, c := range rt.Conditions.Items {
		if _, err := time.Parse("2006-01-02T15:04:05Z", c.Since); err != nil {
			t.Errorf("since = %q", c.Since)
		}
	}
	if rt.Events.Total != 2 || rt.Events.Items[0].Event != "raised" || rt.Events.Items[0].Message == "" {
		t.Errorf("events = %+v", rt.Events)
	}
}

// Every list is at its maximum and the texts are long and grow in JSON. Text
// of the process is shown when it runs the file, and a pending restart, the
// one list that needs it, leaves it out.
func TestDiagStaysBounded(t *testing.T) {
	long := strings.Repeat("é\x01\"", 1024) // 4 KiB
	t.Run("text shown", func(t *testing.T) { diagStaysBounded(t, long, false) })
	t.Run("restart pending", func(t *testing.T) { diagStaysBounded(t, long, true) })
	// Text only JSONLine makes longer, not encoding/json.
	t.Run("unprintable text", func(t *testing.T) { diagStaysBounded(t, strings.Repeat("\u009b\U000e0001", 1024), false) })
}

func diagStaysBounded(t *testing.T, long string, restart bool) {
	var bad strings.Builder
	bad.WriteString("public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  listen: { udp: 5060 }\n  switch:\n")
	for i := range 30 {
		fmt.Fprintf(&bad, "    - switch%d.example.com:5060\n", i)
	}
	cfg := diagFile(t, bad.String())

	d := diagStub{
		reload: config.ReloadStatus{SHA256: sumOf(t, cfg), FailedSHA256: "b", Watching: true, LastError: "x", LastErrorAt: time.Now()},
		shield: admin.ShieldStats{DropsByReason: map[string]int64{}},
		proxy: admin.ProxyStats{
			AdmissionDrops: map[string]uint64{}, InviteRejects: map[string]uint64{}, InviteFailures: map[string]uint64{},
			CallsEnded: map[string]uint64{}, ParseFailures: map[string]uint64{}, PeerErrors: map[string]uint64{},
			RegisterBreakerRejects: 1, RegisterAuthFailures: 1, MediaNeverLatched: 1, RTPRejectedPublic: 1, RTPRejectedPrivate: 1,
		},
	}
	for i := range 30 {
		if restart {
			d.reload.RestartRequired = append(d.reload.RestartRequired, fmt.Sprintf("edge.key%d.%s", i, long))
		}
		d.reload.Problems = append(d.reload.Problems, config.Problem{Code: config.CodeInvalidConfig, Key: "tls", Message: long})
		d.health = append(d.health, admin.HealthCondition{ID: fmt.Sprintf("c%02d%s", i, long), Severity: admin.HealthDegraded, Message: long, Detail: long})
		d.nodes = append(d.nodes, admin.SwitchNode{Address: long, State: "cooling_down", LastFailure: time.Now()})
		d.carriers = append(d.carriers, admin.Carrier{Name: long, Host: long, Transport: "udp", Failing: true, LastError: long})
		label := fmt.Sprintf("r%02d%s", i, long)
		d.shield.DropsByReason[label] = 1
		d.proxy.AdmissionDrops[label] = 1
		d.proxy.InviteRejects[label] = 1
		d.proxy.InviteFailures[label+"/"+long+"/"+long] = 1
		d.proxy.CallsEnded[label] = 1
		d.proxy.ParseFailures[label] = 1
		d.proxy.PeerErrors[label] = 1
	}
	res, env, _ := runDiag(t, "-c", cfg, "--socket", serveDiag(t, cfg, d))
	rt := res.Runtime
	if res.RuntimePart != app.DiagRuntimeComplete || rt == nil {
		t.Fatalf("%.2000s", env.Result)
	}
	for name, total := range map[string][2]int{
		"findings": {res.Findings.Total, 30}, "problems": {res.Config.Problems.Total, 30},
		"reload problems": {rt.Reload.Problems.Total, 30},
		"conditions":      {rt.Conditions.Total, 30}, "events": {rt.Events.Total, 30},
		"switch nodes": {rt.SwitchNodes.Total, 30}, "carriers": {rt.Carriers.Total, 30},
		"counters": {rt.Counters.Total, 11},
	} {
		if total[0] < total[1] {
			t.Errorf("%s: total %d, want at least %d", name, total[0], total[1])
		}
	}
	if restart && (rt.Reload.RestartRequired.Total != 30 || rt.Reload.RestartRequired.Returned == 0) {
		t.Errorf("restart_required: %+v", rt.Reload.RestartRequired)
	}
	// Each list keeps evidence while it is cut.
	if res.Findings.Returned == 0 || res.Config.Problems.Returned == 0 || rt.Carriers.Returned == 0 || rt.Counters.Returned != 11 {
		t.Errorf("a list was emptied: %.2000s", env.Result)
	}
	for _, c := range rt.Counters.Items {
		if c.Returned == 0 {
			t.Errorf("%s has no series", c.Name)
		}
	}
	texts := []string{rt.Carriers.Items[0].LastError, res.Findings.Items[0].Message}
	if restart {
		texts = nil
	}
	for _, s := range texts {
		if len(s) > 200 || !strings.HasSuffix(s, "...") || strings.ContainsRune(s, '�') {
			t.Errorf("message is %d bytes: %q", len(s), s)
		}
	}
}

// A refused file is in the check result, in the reload problems and in the
// health condition; findings says it once.
func TestDiagBadFile(t *testing.T) {
	const bad = edgeConfig + "nosuchkey: 1\n"
	t.Run("running", func(t *testing.T) {
		cfg := diagFile(t, bad)
		sock := serveDiag(t, cfg, diagStub{
			reload: config.ReloadStatus{SHA256: "old", FailedSHA256: sumOf(t, cfg), Watching: true,
				LastError: "free text", LastErrorAt: time.Now(),
				Problems: []config.Problem{{Code: config.CodeUnknownKey, Line: 6, Message: `unknown field "nosuchkey"`}}},
			health: []admin.HealthCondition{{ID: "config_reload_failed", Severity: admin.HealthDegraded,
				Message: "the last config reload failed: free text"}},
		})
		res, _, out := runDiag(t, "-c", cfg, "--socket", sock)
		wantFindings(t, res, "degraded config_reload_failed")
		if strings.Contains(out, "free text") {
			t.Errorf("the condition's message is shown: %s", out)
		}
		if res.Config.Problems.Total != 1 || res.Runtime.Reload.Problems.Total != 1 || res.Runtime.Reload.InSync {
			t.Errorf("%+v %+v", res.Config, res.Runtime.Reload)
		}
	})
	t.Run("running, not yet refused", func(t *testing.T) {
		cfg := diagFile(t, edgeConfig)
		sock := serveDiag(t, cfg, diagStub{})
		writeFile(t, filepath.Dir(cfg), "freesbc.yaml", bad)
		res, _, _ := runDiag(t, "-c", cfg, "--socket", sock)
		wantFindings(t, res, "degraded unknown_key")
	})
	t.Run("no process", func(t *testing.T) {
		cfg := diagFile(t, bad)
		res, _, _ := runDiag(t, "-c", cfg)
		wantFindings(t, res, "critical not_running", "critical unknown_key")
		p := res.Config.Problems.Items
		if len(p) != 1 || p[0].Line != 6 {
			t.Errorf("problems = %+v", p)
		}
	})
}

func TestDiagNotInSync(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	sock := serveDiag(t, cfg, diagStub{reload: config.ReloadStatus{SHA256: "old"}})
	res, _, _ := runDiag(t, "-c", cfg, "--socket", sock)
	wantFindings(t, res, "degraded not_in_sync")
	if !strings.Contains(res.Findings.Items[0].Hint, "restart") {
		t.Errorf("hint of a file that is not watched = %q", res.Findings.Items[0].Hint)
	}
}

// Whatever diag cannot read is a finding, not an exit code.
func TestDiagCannotRead(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	sock := serveDiag(t, cfg, diagStub{})

	res, _, _ := runDiag(t, "-c", cfg+".missing", "--socket", sock)
	wantFindings(t, res, "critical read_failed", "degraded instance_mismatch")
	if res.RuntimePart != app.DiagRuntimeMissing {
		t.Errorf("runtime_part = %s", res.RuntimePart)
	}

	other := diagFile(t, edgeConfig)
	res, _, _ = runDiag(t, "-c", other, "--socket", sock)
	wantFindings(t, res, "degraded instance_mismatch")
	if !strings.Contains(res.Findings.Items[0].Message, cfg) {
		t.Errorf("the message does not name the file the process runs: %q", res.Findings.Items[0].Message)
	}

	res, _, _ = runDiag(t, "-c", cfg, "--socket", sock, "--env-file", cfg+".env")
	wantFindings(t, res, "degraded read_failed")
	if res.RuntimePart != app.DiagRuntimeComplete {
		t.Errorf("runtime_part = %s", res.RuntimePart)
	}

	t.Run("permission denied", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may connect anyway")
		}
		path := shortSocket(t)
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		res, _, _ := runDiag(t, "-c", cfg, "--socket", path)
		wantFindings(t, res, "degraded permission_denied")
	})
}

func TestDiagBadFlag(t *testing.T) {
	for _, args := range [][]string{{"diag", "--nosuch"}, {"diag", "extra"}, {"diag", "--timeout", "0"}, {"diag", "--wait", "1s"}} {
		code, out, _ := runCLI(append(args, "--json")...)
		env := parseJSONLine(t, out)
		if code != ExitUsage || env.Errors[0].Code != app.CodeUsage {
			t.Errorf("%v: exit %d, %s", args, code, out)
		}
	}
}

// A ${VAR} without a value is about this command: the runtime part runs.
func TestDiagUndefinedVariable(t *testing.T) {
	cfg := diagFile(t, strings.Replace(edgeConfig, "203.0.113.7", `"${DIAG_PUBLIC_IP}"`, 1))
	sock := serveDiag(t, cfg, diagStub{
		health: []admin.HealthCondition{{ID: "rtp_ports", Severity: admin.HealthDegraded, Message: "secret 203.0.113.7", Detail: "secret"}},
	})
	res, _, out := runDiag(t, "-c", cfg, "--socket", sock)
	wantFindings(t, res, "degraded rtp_ports", "degraded env_undefined")
	if f := res.Findings.Items[1]; !strings.Contains(f.Hint, "--env-file") {
		t.Errorf("hint = %q", f.Hint)
	}
	if res.RuntimePart != app.DiagRuntimeComplete || !res.Runtime.Reload.InSync {
		t.Errorf("runtime = %+v", res.Runtime)
	}
	// The process's text may hold the value this command does not know.
	if strings.Contains(out, "secret") {
		t.Errorf("text of the process is shown: %s", out)
	}
}

// Text of the process carries neither a password hash nor the value of a
// ${VAR}, in any spelling the process writes it in.
func TestDiagHidesSecrets(t *testing.T) {
	const withCarrier = edgeConfig + "  carriers:\n    acme: \"${DIAG_CARRIER}\"\nadmin:\n  listen: 127.0.0.1:8080\n  password_hash: \"${DIAG_HASH}\"\n"
	for name, tc := range map[string]struct {
		value, processSpells string
		body                 string
	}{
		"as written":   {"carrier.zzqx.example", "carrier.zzqx.example", withCarrier},
		"with a port":  {"carrier.zzqx.example:5061", "carrier.zzqx.example", withCarrier},
		"upper case":   {"Carrier.ZZQX.Example", "carrier.zzqx.example", withCarrier},
		"trailing dot": {"carrier.zzqx.example.:5061", "carrier.zzqx.example", withCarrier},
		"file not validating": {"Carrier.Zzqx.Example:5061", "carrier.zzqx.example",
			strings.Replace(withCarrier, "10.77.0.10:5060", "fs.example.com:5060", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DIAG_CARRIER", tc.value)
			t.Setenv("DIAG_HASH", diagHash)
			cfg := diagFile(t, tc.body)
			text := "lookup " + tc.processSpells + " failed " + diagHash
			sock := serveDiag(t, cfg, diagStub{
				health:   []admin.HealthCondition{{ID: "carrier_dns:acme", Severity: admin.HealthDegraded, Message: text, Detail: text}},
				carriers: []admin.Carrier{{Name: "acme", Host: tc.processSpells, Failing: true, LastError: text}},
			})
			for _, args := range [][]string{{"--json"}, nil} {
				code, out, errOut := runCLI(append([]string{"diag", "-c", cfg, "--socket", sock}, args...)...)
				if code != ExitOK {
					t.Fatalf("exit %d, %s", code, errOut)
				}
				for _, secret := range []string{"zzqx", "$2a$"} {
					if strings.Contains(strings.ToLower(out+errOut), secret) {
						t.Errorf("%v shows %q: %s", args, secret, out)
					}
				}
				if !strings.Contains(out, "lookup ${DIAG_CARRIER}") {
					t.Errorf("%v: no template in %s", args, out)
				}
			}
		})
	}
}

// Text of a process that may run other values than the file on disk holds is
// left out; codes and ids stay.
func TestDiagLeavesTextOut(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		loaded  bool
		restart []string
		partial bool
	}{
		"the reference was edited away":  {body: edgeConfig},
		"edited, and no longer decodes":  {body: edgeConfig + "nosuchkey: 1\n"},
		"loaded, a restart is pending":   {body: edgeConfig, loaded: true, restart: []string{"public.ip"}},
		"loaded, but not wholly applied": {body: edgeConfig, loaded: true, partial: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := diagFile(t, tc.body)
			const text = "old.zzqx.example 198.51.100.77"
			reload := config.ReloadStatus{SHA256: "previous", Watching: true, RestartRequired: tc.restart, LastError: text, LastErrorAt: time.Now(),
				Problems: []config.Problem{{Code: config.CodeInvalidConfig, Key: "tls", Line: 4, Message: text}}}
			if tc.loaded {
				reload.SHA256 = sumOf(t, cfg)
				if tc.partial {
					reload.FailedSHA256, reload.Partial = reload.SHA256, true
				}
			}
			sock := serveDiag(t, cfg, diagStub{
				reload:   reload,
				health:   []admin.HealthCondition{{ID: "ack_missed:public", Severity: admin.HealthDegraded, Message: text, Detail: text}},
				carriers: []admin.Carrier{{Name: "acme", Host: "old.zzqx.example", Failing: true, LastError: text}},
			})
			res, _, out := runDiag(t, "-c", cfg, "--socket", sock)
			if strings.Contains(out, "zzqx") || strings.Contains(out, "198.51.100.77") {
				t.Errorf("text of the process is shown: %s", out)
			}
			if !slices.Contains(findingCodes(res), "degraded ack_missed:public") {
				t.Errorf("findings = %v", findingCodes(res))
			}
			rt := res.Runtime
			if p := rt.Reload.Problems.Items; len(p) != 1 || p[0].Key != "tls" || p[0].Line != 4 || p[0].Message == "" {
				t.Errorf("reload problems = %+v", p)
			}
			if rt.Conditions.Items[0].ID != "ack_missed:public" || rt.Carriers.Items[0].Name != "acme" {
				t.Errorf("ids: %+v %+v", rt.Conditions, rt.Carriers)
			}
		})
	}
}

// An --env-file that was given and not read leaves no ${VAR} value known: the
// shell's need not be the process's.
func TestDiagEnvFileNotRead(t *testing.T) {
	bad := writeFile(t, t.TempDir(), "env", "not a line\n")
	for name, envFile := range map[string]string{"missing": bad + ".absent", "malformed": bad} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DIAG_CARRIER", "stale.zzqx.example")
			cfg := diagFile(t, edgeConfig+"  carriers:\n    acme: \"${DIAG_CARRIER}\"\n")
			const real = "real.zzqx.example"
			sock := serveDiag(t, cfg, diagStub{carriers: []admin.Carrier{{Name: "acme", Host: real, Failing: true, LastError: "lookup " + real}}})
			_, _, out := runDiag(t, "-c", cfg, "--socket", sock, "--env-file", envFile)
			if strings.Contains(out, "zzqx") {
				t.Errorf("a value is shown: %s", out)
			}
		})
	}
}

// config.problems is named as the reason only when the file was validated.
func TestDiagRefusedFileNotValidated(t *testing.T) {
	cfg := diagFile(t, edgeConfig+"  carriers:\n    acme: \"${DIAG_UNSET_HOST}\"\n")
	sum := sumOf(t, cfg)
	sock := serveDiag(t, cfg, diagStub{
		reload: config.ReloadStatus{SHA256: "previous", FailedSHA256: sum, Watching: true, LastError: "x", LastErrorAt: time.Now(),
			Problems: []config.Problem{{Code: config.CodeInvalidConfig, Key: "edge.carriers.acme", Message: "x"}}},
		health: []admin.HealthCondition{{ID: "config_reload_failed", Severity: admin.HealthDegraded, Message: "x"}},
	})
	res, _, _ := runDiag(t, "-c", cfg, "--socket", sock)
	wantFindings(t, res, "degraded config_reload_failed", "degraded env_undefined")
	msg := res.Findings.Items[0].Message
	if strings.Contains(msg, "config.problems") || !strings.Contains(msg, "runtime.reload.problems") {
		t.Errorf("message = %q", msg)
	}
}

// A reload the process refused over a file the config names leaves it running
// the bytes on disk, so their ${VAR} values are known.
func TestDiagReloadRefusedAgain(t *testing.T) {
	t.Setenv("DIAG_CARRIER", "sip.zzqx.example")
	cfg := diagFile(t, edgeConfig+"  carriers:\n    acme: \"${DIAG_CARRIER}\"\n")
	const text = "carrier sip.zzqx.example: ca_file cannot be read"
	sum := sumOf(t, cfg)
	sock := serveDiag(t, cfg, diagStub{
		reload: config.ReloadStatus{SHA256: sum, FailedSHA256: sum, Watching: true, LastError: text, LastErrorAt: time.Now(),
			Problems: []config.Problem{{Code: config.CodeInvalidConfig, Key: "edge.carriers.acme", Message: text}}},
		health: []admin.HealthCondition{{ID: "config_reload_failed", Severity: admin.HealthDegraded, Message: text}},
	})
	res, _, out := runDiag(t, "-c", cfg, "--socket", sock)
	wantFindings(t, res, "degraded config_reload_failed")
	if msg := res.Findings.Items[0].Message; !strings.Contains(msg, "could not load the config file again") {
		t.Errorf("message = %q", msg)
	}
	if p := res.Runtime.Reload.Problems.Items; len(p) != 1 || p[0].Message != "carrier ${DIAG_CARRIER}: ca_file cannot be read" {
		t.Errorf("reload problems = %+v", p)
	}
	if strings.Contains(out, "zzqx") {
		t.Errorf("the value is shown: %s", out)
	}
}

// A reload that failed on other bytes than those on disk does not stand for
// the file: what is wrong with it now is reported too.
func TestDiagEarlierReloadFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		body     string
		failed   string
		watching bool
		inSync   bool
		also     []string
		says     string
		hint     string
	}{
		"other bytes, watched":     {edgeConfig, "other", true, false, []string{"degraded not_in_sync"}, "earlier", "loads the file"},
		"other bytes, not watched": {edgeConfig, "other", false, false, []string{"degraded not_in_sync"}, "earlier", "restart"},
		"no hash, watched":         {edgeConfig, "", true, false, []string{"degraded not_in_sync"}, "could not read", "loads the file"},
		"no hash, not watched":     {edgeConfig, "", false, false, []string{"degraded not_in_sync"}, "could not read", "restart"},
		"no hash, in sync":         {edgeConfig, "", true, true, nil, "could not read", "owner and mode"},
		"the file is bad too":      {edgeConfig + "nosuchkey: 1\n", "other", true, false, []string{"degraded unknown_key"}, "earlier", ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := diagFile(t, tc.body)
			reload := config.ReloadStatus{SHA256: "previous", FailedSHA256: tc.failed, Watching: tc.watching,
				LastError: "x", LastErrorAt: time.Now()}
			if tc.inSync {
				reload.SHA256 = sumOf(t, cfg)
			}
			sock := serveDiag(t, cfg, diagStub{reload: reload,
				health: []admin.HealthCondition{{ID: "config_reload_failed", Severity: admin.HealthDegraded, Message: "x"}}})
			res, _, _ := runDiag(t, "-c", cfg, "--socket", sock)
			wantFindings(t, res, append([]string{"degraded config_reload_failed"}, tc.also...)...)
			f := res.Findings.Items
			if !strings.Contains(f[0].Message, tc.says) || !strings.Contains(f[len(f)-1].Hint, tc.hint) {
				t.Errorf("findings = %+v", f)
			}
			if got := strings.Contains(f[0].Hint, "owner and mode"); got != (tc.failed == "") {
				t.Errorf("hint = %q", f[0].Hint)
			}
		})
	}
}

// A process that accepts and never answers costs --timeout once for each
// socket path.
func TestDiagHungProcess(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg := writeFile(t, dir, "freesbc.yaml", edgeConfig)
	ln, err := net.Listen("unix", filepath.Join(dir, ".freesbc.yaml.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var (
		accepted atomic.Int32
		mu       sync.Mutex
		conns    []net.Conn
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	res, _, _ := runDiag(t, "-c", cfg, "--timeout", "300ms")
	wantFindings(t, res, "critical no_response")
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
	if len(res.Sockets.Items) != 2 || res.Sockets.Items[0].Code != app.CodeNotRunning || res.Sockets.Items[1].Code != app.CodeNoResponse {
		t.Errorf("sockets = %+v", res.Sockets.Items)
	}
}

// A process that goes away or stops answering halfway leaves an incomplete
// report, and nothing more is asked of it.
func TestDiagProcessGoesAway(t *testing.T) {
	for name, tc := range map[string]struct {
		finding string
		onDrain func(ln net.Listener)
		onPath  string
	}{
		"gone": {"critical not_running", func(ln net.Listener) { _ = ln.Close() }, "/api/drain"},
		"hung": {"critical no_response", nil, "/api/health"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := diagFile(t, edgeConfig)
			sock := shortSocket(t)
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			var (
				mu    sync.Mutex
				asked []string
			)
			release := make(chan struct{})
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked = append(asked, r.URL.Path)
				mu.Unlock()
				w.Header().Set("Connection", "close")
				switch r.URL.Path {
				case "/api/status":
					_ = json.NewEncoder(w).Encode(admin.StatusResponse{ConfigPath: cfg, Version: version, Ready: true,
						Reload: admin.StatusReload{SHA256: sumOf(t, cfg), Watching: true}})
					return
				case "/api/drain":
					_, _ = io.WriteString(w, `{"draining":true,"since":null,"active_calls":0}`)
				}
				if r.URL.Path == tc.onPath {
					if tc.onDrain != nil {
						tc.onDrain(ln)
						return
					}
					<-release
				}
			})}
			done := make(chan struct{})
			go func() { defer close(done); _ = srv.Serve(ln) }()
			t.Cleanup(func() { close(release); _ = srv.Close(); <-done })

			res, env, _ := runDiag(t, "-c", cfg, "--socket", sock, "--timeout", "300ms")
			wantFindings(t, res, tc.finding)
			if res.RuntimePart != app.DiagRuntimeIncomplete || res.Runtime == nil || !*res.Runtime.Draining {
				t.Fatalf("%s", env.Result)
			}
			// What was not read is left out, not shown as empty.
			for _, member := range []string{`"conditions"`, `"carriers"`, `"counters"`, `"tls"`, `"health"`} {
				if strings.Contains(string(env.Result), member) {
					t.Errorf("result has %s: %s", member, env.Result)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if last := asked[len(asked)-1]; last != tc.onPath {
				t.Errorf("asked %v, want nothing after %s", asked, tc.onPath)
			}
		})
	}
}

func TestDiagText(t *testing.T) {
	cfg := diagFile(t, edgeConfig)
	sock := serveDiag(t, cfg, diagStub{
		shield: admin.ShieldStats{DropsByReason: map[string]int64{"scanner": 9}},
		nodes:  []admin.SwitchNode{{Address: "10.77.0.10:5060", State: "cooling_down"}},
	})
	code, out, errOut := runCLI("diag", "-c", cfg, "--socket", sock)
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	for _, want := range []string{"findings:      none, FreeSBC sees nothing wrong\n", "0 problem(s)", "answers",
		"switch node:   10.77.0.10:5060 cooling down", "counter:       freesbc_shield_drops_total{reason=scanner} 9\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	code, out, _ = runCLI("diag", "-c", cfg)
	if code != ExitOK || !strings.Contains(out, "  critical  not_running: ") || !strings.Contains(out, "The report of the process is missing.") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}
