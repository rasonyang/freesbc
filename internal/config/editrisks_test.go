package config

import (
	"reflect"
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
