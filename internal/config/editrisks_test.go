package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// A risk is an instance, code and subject: an edit raises what it adds, not
// what the file already had.
func TestEditRisksRaisesNewInstancesOnly(t *testing.T) {
	saved := RiskRules
	t.Cleanup(func() { RiskRules = saved })
	RiskRules = []RiskRule{{Code: "source", Check: func(c *Config) []Risk {
		var out []Risk
		for _, s := range c.Edge.CarrierSources {
			out = append(out, Risk{Subject: s, Key: "edge.carrier_sources"})
		}
		return out
	}}}
	cfg := func(sources ...string) *Config {
		return &Config{Edge: EdgeConfig{CarrierSources: sources}}
	}
	subjects := func(old, next *Config) []string {
		raised, _ := EditRisks(old, next)
		var out []string
		for _, r := range raised {
			if r.Code != "source" {
				t.Errorf("raised %+v without the code of its rule", r)
			}
			out = append(out, r.Subject)
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		old, next *Config
		want      []string
	}{
		{"same", cfg("a", "b"), cfg("b", "a"), nil},
		{"one added", cfg("a"), cfg("a", "b"), []string{"b"}},
		{"one removed", cfg("a", "b"), cfg("a"), nil},
		{"old file did not validate", nil, cfg("a", "b"), []string{"a", "b"}},
	} {
		if got := subjects(tc.old, tc.next); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: raised %v, want %v", tc.name, got, tc.want)
		}
	}
}

func poolConfig(t *testing.T, pool string) *Config {
	t.Helper()
	c, err := Parse([]byte("public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  listen: { udp: 5060 }\n  switch: " + pool + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSwitchPublicAddressRisk(t *testing.T) {
	src, err := os.ReadFile("../../freesbc.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if raised, _ := EditRisks(nil, example); len(raised) != 0 {
		t.Errorf("the example raises %+v", raised)
	}
	private := poolConfig(t, `[10.0.0.1:5060, 172.16.0.1:5060, 192.168.0.1:5060, 100.64.0.1:5060, 127.0.0.1:5061, "[fd00::1]:5060", "[::1]:5061", "[::ffff:10.0.0.9]:5060"]`)
	if raised, _ := EditRisks(nil, private); len(raised) != 0 {
		t.Errorf("private nodes raise %+v", raised)
	}
	raised, _ := EditRisks(private, poolConfig(t, `[10.0.0.1:5060, 198.51.100.1:5060, "[2001:db8::1]:5060"]`))
	if len(raised) != 2 || raised[0].Code != "switch_public_address" || raised[0].Key != "edge.switch[1]" || raised[1].Subject != "[2001:db8::1]:5060" {
		t.Errorf("raised %+v", raised)
	}

	t.Setenv("SW", "[::ffff:198.51.100.1]:5060")
	next := poolConfig(t, `["${SW}"]`)
	raised, _ = EditRisks(private, next)
	if len(raised) != 1 {
		t.Fatalf("raised %+v", raised)
	}
	if msg := next.RedactEnv(raised[0].Message); !strings.HasPrefix(msg, "${SW} is not") || strings.Contains(msg, "198.51.100.1") {
		t.Errorf("the message shows the value of ${SW}: %s", msg)
	}
}

func TestSwitchPoolRehashWarning(t *testing.T) {
	t.Setenv("SW", "10.0.0.1:5060")
	old := poolConfig(t, "[10.0.0.1:5060, 10.0.0.2:5060]")
	drained := poolConfig(t, "[10.0.0.1:5060, 10.0.0.2:5060]\n  switch_drain: [10.0.0.2:5060]")
	for _, tc := range []struct {
		name, pool string
		old        *Config
		want       bool
	}{
		{"added", "[10.0.0.1:5060, 10.0.0.2:5060, 10.0.0.3:5060]", old, true},
		{"removed", "[10.0.0.1:5060]", old, true},
		{"swapped", "[10.0.0.1:5060, 10.0.0.3:5060]", old, true},
		{"node port", "[10.0.0.1:5060, 10.0.0.2:5070]", old, true},
		{"reordered", "[10.0.0.2:5060, 10.0.0.1:5060]", old, false},
		{"spelling", `["${SW}", "[::ffff:10.0.0.2]:5060"]`, old, false},
		{"carrier port", "[10.0.0.1:5060, 10.0.0.2:5060]\n  switch_carrier_port: 5080", old, false},
		{"added drained", "[10.0.0.1:5060, 10.0.0.2:5060, 10.0.0.3:5060]\n  switch_drain: [10.0.0.3:5060]", old, false},
		{"drained", "[10.0.0.1:5060, 10.0.0.2:5060]\n  switch_drain: [10.0.0.2:5060]", old, true},
		{"undrained", "[10.0.0.1:5060, 10.0.0.2:5060]", drained, true},
		{"drained removed", "[10.0.0.1:5060]", drained, false},
		{"drain swapped", "[10.0.0.1:5060, 10.0.0.2:5060]\n  switch_drain: [10.0.0.1:5060]", drained, true},
		{"drained spelling", "[10.0.0.1:5060, 10.0.0.2:5060]\n  switch_drain: ['[::ffff:10.0.0.2]:5060']", drained, false},
		{"no old config", "[10.0.0.3:5060]", nil, false},
	} {
		_, warnings := EditRisks(tc.old, poolConfig(t, tc.pool))
		if got := len(warnings) == 1; got != tc.want || len(warnings) > 1 {
			t.Errorf("%s: %+v", tc.name, warnings)
		} else if got && (warnings[0].Code != "switch_pool_rehash" || !strings.Contains(warnings[0].Message, "shared registration database")) {
			t.Errorf("%s: %+v", tc.name, warnings[0])
		}
	}
}
