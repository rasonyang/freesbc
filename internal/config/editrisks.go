package config

import (
	"fmt"
	"maps"
	"net/netip"
)

// Risk is one instance a RiskRule finds in a config, or a warning about an
// edit. Subject identifies what it is about (a carrier, a source prefix, a
// switch node) within its code.
type Risk struct {
	Code    string
	Subject string
	Key     string // dotted config key of the subject
	Message string // may echo config values; the caller redacts it
}

// RiskRule finds the instances of one risk in a config.
type RiskRule struct {
	Code  string
	Check func(*Config) []Risk
}

// RiskRules are the guardrails on an edit of the file.
var RiskRules = []RiskRule{
	{"switch_public_address", switchPublicAddress},
	{"carrier_non_public_address", carrierNonPublicAddress},
	{"carrier_own_address", carrierOwnAddress},
	{"carrier_source_wide", carrierSourceWide},
	{"carrier_source_own_address", carrierSourceOwnAddress},
}

func switchPublicAddress(c *Config) []Risk {
	var out []Risk
	for i, node := range c.Switches() {
		if PrivateOrCGNAT(node.Addr()) || node.Addr().IsLoopback() {
			continue
		}
		out = append(out, Risk{
			Subject: node.String(),
			Key:     fmt.Sprintf("edge.switch[%d]", i),
			// As configured, not node: RedactEnv does not recognise another
			// spelling of a ${VAR} value.
			Message: fmt.Sprintf("%s is not a private, CGNAT or loopback address. edge.switch lists the switches behind FreeSBC, which are trusted and receive every registration and call; a carrier belongs in edge.carriers", c.Edge.Switch[i]),
		})
	}
	return out
}

// editWarnings are the warnings about what an edit changes. They compare two
// valid configs.
var editWarnings = []func(old, next *Config) []Risk{
	switchPoolRehash,
	carrierSourceDropped,
}

func switchPoolRehash(old, next *Config) []Risk {
	// The nodes users are hashed over: a drained one is not.
	nodes := func(c *Config) map[netip.AddrPort]bool {
		m := map[netip.AddrPort]bool{}
		for _, node := range c.Switches() {
			m[node] = true
		}
		for _, node := range c.DrainedSwitches() {
			delete(m, node)
		}
		return m
	}
	if maps.Equal(nodes(old), nodes(next)) {
		return nil
	}
	key := "edge.switch"
	if SameSwitches(old, next) {
		key = "edge.switch_drain"
	}
	return []Risk{{
		Code:    "switch_pool_rehash",
		Key:     key,
		Message: "the set of switch nodes that users are hashed to changes: the users of a removed or drained node and those an added or undrained node takes over move to another node, every other user stays. The switches need a shared registration database, or a user that moves is unknown to its new node until it registers again",
	}}
}

// EditRisks compares a config with its edited form. raised are the risks
// next has and old does not, by code and subject, so a risk the file already
// carries never blocks an unrelated edit. old is nil when the file did not
// validate before the edit, and then every risk of next is raised. warnings
// never block, and there are none without old.
func EditRisks(old, next *Config) (raised, warnings []Risk) {
	type instance struct{ code, subject string }
	for _, rule := range RiskRules {
		had := map[instance]bool{}
		if old != nil {
			for _, r := range rule.Check(old) {
				had[instance{rule.Code, r.Subject}] = true
			}
		}
		for _, r := range rule.Check(next) {
			if !had[instance{rule.Code, r.Subject}] {
				r.Code = rule.Code
				raised = append(raised, r)
			}
		}
	}
	if old != nil {
		for _, check := range editWarnings {
			warnings = append(warnings, check(old, next)...)
		}
	}
	return raised, warnings
}
