package config

import (
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// restartOnly lists the settings a running process reads once, at startup,
// and never again: addresses, listener sets, the edge topology, the
// certificates loaded at bind and the admin listener. Every top-level
// section is restart-only except shield, and so is every edge key except
// switch and switch_carrier_port (issue #425) and carriers and
// carrier_sources (issue #424), which a reload applies (ValidateReload).
// Each entry names the config keys it covers and extracts a comparable value
// from a snapshot.
// docs/design.md §4.4 "What is hot vs restart-only" is the same table in
// prose; keep the two in step.
var restartOnly = []struct {
	key string
	get func(*Config) any
}{
	{"public", func(c *Config) any { return c.Public }},
	{"private", func(c *Config) any { return c.Private }},
	{"rtp", func(c *Config) any { return c.RTP }},
	{"tls", func(c *Config) any { return c.TLS }},
	{"edge.listen", func(c *Config) any { return c.Edge.Listen }},
	{"edge.advertise", func(c *Config) any { return c.Edge.Advertise }},
	{"edge.srtp", func(c *Config) any { return c.Edge.SRTP }},
	{"edge.allow_insecure_sdes", func(c *Config) any { return c.Edge.AllowInsecureSDES }},
	{"edge.allow_register_auth_mismatch", func(c *Config) any { return c.Edge.AllowRegisterAuthMismatch }},
	{"admin", func(c *Config) any { return c.Admin }},
	{"hep", func(c *Config) any { return c.HEP }},
}

// RestartOnlyChanges reports which restart-only settings differ between the
// snapshot the process started with and next, as the config keys an
// operator would edit, sorted. An empty result means next changes only hot
// settings (shield, edge.switch, edge.switch_carrier_port, edge.carriers,
// edge.carrier_sources).
//
// A reload that changes a restart-only setting is still published — its
// hot settings apply at once — but the running planes keep acting on their
// startup values until the process restarts; config.Watch logs this list
// so the operator knows the file and the process now disagree.
func RestartOnlyChanges(running, next *Config) []string {
	var out []string
	for _, f := range restartOnly {
		if !reflect.DeepEqual(f.get(running), f.get(next)) {
			out = append(out, f.key)
		}
	}
	sort.Strings(out)
	return out
}

// ValidateReload checks the hot edge keys of next (edge.switch,
// edge.switch_carrier_port, edge.carriers and edge.carrier_sources) against
// the restart-only settings of running, the snapshot the process started
// with. A reload applies those keys at once but leaves every restart-only
// setting as it was, so next being valid on its own is not enough: a udp
// carrier needs the udp listener the process has, not one next adds, a
// switch node may not be the private socket the process runs, and in the
// single-IP layout (validateSharedSocket) the switch and the carriers must
// fit the shared socket the process has. The four keys are checked together,
// as a carrier is checked against the switch nodes. It runs validate on
// running with the four keys replaced; neither snapshot is changed. It opens
// no file.
func ValidateReload(running, next *Config) error {
	m := *running
	m.Edge.Switch, m.Edge.SwitchCarrierPort = next.Edge.Switch, next.Edge.SwitchCarrierPort
	m.Edge.Carriers, m.Edge.CarrierSources = next.Edge.Carriers, next.Edge.CarrierSources
	// A message may echo a value from either file; both were expanded.
	m.envRedact = envRedaction{fields: map[string]string{}, values: map[string]string{}}
	for _, r := range []envRedaction{running.envRedact, next.envRedact} {
		maps.Copy(m.envRedact.fields, r.fields)
		maps.Copy(m.envRedact.values, r.values)
	}
	if err := m.validate(); err != nil {
		return fmt.Errorf("edge.switch, edge.switch_carrier_port, edge.carriers and edge.carrier_sources do not fit the settings this process started with, which a reload does not change:\n%w", err)
	}
	return nil
}

// ValidateSwitchSocket fails a reload that changes the switch nodes while
// the restart-only keys that move the private SIP socket differ from the
// ones the process started with (Config.PrivateAddr: private.ip, and in the
// single-IP layout public.bind and edge.listen.udp), in the same save or
// an earlier one. The new nodes would apply at once while the process
// goes on reaching them from the socket it started with, until a restart.
// running is the snapshot the process started with; the caller decides
// whether the switch nodes change (Server.PrepareReload against its pool,
// the admin's validate against the published snapshot, SameSwitches).
func ValidateSwitchSocket(running, next *Config) error {
	if running.PrivateAddr() == next.PrivateAddr() {
		return nil
	}
	keys := slices.DeleteFunc(RestartOnlyChanges(running, next), func(k string) bool {
		return k != "private" && k != "public" && k != "edge.listen"
	})
	return fmt.Errorf("the switch nodes (edge.switch, edge.switch_carrier_port) cannot change while %s differs from what the process started with: FreeSBC's private SIP socket moves from %s to %s only at a restart, and the new nodes would apply at once and be reached from the old socket; change the switch nodes first, or restart to apply both",
		strings.Join(keys, ", "), running.PrivateAddr(), next.PrivateAddr())
}

// SameSettings reports whether a and b give a process the same settings,
// whether or not a value is written as a ${VAR} reference.
func SameSettings(a, b *Config) bool {
	x, y := *a, *b
	x.envRedact, y.envRedact = envRedaction{}, envRedaction{}
	return reflect.DeepEqual(x, y)
}

// SameSwitches reports whether a and b give the same switch nodes, in any
// order, each with the same carrier port (edge.switch_carrier_port, else the
// node's own port): whether a reload from a to b leaves the edge's switch
// pool as it is.
func SameSwitches(a, b *Config) bool {
	nodes := func(c *Config) map[netip.AddrPort]int {
		m := map[netip.AddrPort]int{}
		for _, ap := range c.Switches() {
			if m[ap] = c.Edge.SwitchCarrierPort; m[ap] == 0 {
				m[ap] = int(ap.Port())
			}
		}
		return m
	}
	return maps.Equal(nodes(a), nodes(b))
}
