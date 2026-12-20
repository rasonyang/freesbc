package config

import (
	"slices"
	"strings"
	"testing"
)

// carrierYAML is minimalYAML with the given edge.carriers body (indented
// YAML under "carriers:") and extra edge.listen entries.
func carrierYAML(t *testing.T, listen, carriers string) string {
	t.Helper()
	y := replace(t, minimalYAML, "{ udp: 5060 }", "{ "+listen+" }")
	return y + "  carriers:\n" + carriers
}

func TestCarrierStringAndMappingForms(t *testing.T) {
	c := mustParse(t, carrierYAML(t, "udp: 5060, tcp: 5060, tls: 5061", `    plain: sip.plain.example
    quoted: "198.51.100.4:16060"
    over-tcp: {host: tcp.example, transport: tcp}
    udp-map: {host: 198.51.100.9, transport: udp}
    secure:
      host: sip.secure.example
      transport: tls
      ca_file: /etc/freesbc/ca.pem
      client_cert: /etc/freesbc/client.pem
      client_key: /etc/freesbc/client.key
    secure-port: {host: "198.51.100.5:5070", transport: tls}
`)+"tls: { cert: a, key: b }\n")
	got := map[string]Carrier{}
	for _, k := range c.CarrierList() {
		got[k.Name] = k
	}
	check := func(name, host, transport string, port, dialPort int, explicit bool) {
		t.Helper()
		k, ok := got[name]
		if !ok {
			t.Fatalf("carrier %s missing", name)
		}
		if k.Host != host || k.Transport != transport || k.Port != port || k.DialPort() != dialPort || k.ExplicitPort != explicit {
			t.Errorf("%s = %+v (dial %d), want host %s transport %s port %d dial %d explicit %v",
				name, k, k.DialPort(), host, transport, port, dialPort, explicit)
		}
	}
	check("plain", "sip.plain.example", "udp", 5060, 5060, false)
	check("quoted", "198.51.100.4", "udp", 16060, 16060, true)
	check("over-tcp", "tcp.example", "tcp", 5060, 5060, false)
	check("udp-map", "198.51.100.9", "udp", 5060, 5060, false)
	check("secure", "sip.secure.example", "tls", 5060, 5061, false) // tls default dial port; match port stays 5060
	check("secure-port", "198.51.100.5", "tls", 5070, 5070, true)
	s := got["secure"]
	if s.CAFile != "/etc/freesbc/ca.pem" || s.ClientCert != "/etc/freesbc/client.pem" || s.ClientKey != "/etc/freesbc/client.key" {
		t.Errorf("secure tls settings = %+v", s)
	}
	if !c.Edge.Carriers["plain"].Plain() || c.Edge.Carriers["over-tcp"].Plain() || c.Edge.Carriers["secure"].Plain() {
		t.Error("CarrierConfig.Plain wrong")
	}
}

func TestCarrierErrors(t *testing.T) {
	cases := []struct {
		name, listen, carriers, want string
	}{
		{"unknown key", "udp: 5060", "    a: {host: 1.2.3.4, insecure_skip_verify: true}\n", "mapping of host"},
		{"unknown key is strict", "udp: 5060", "    a: {host: 1.2.3.4, trasport: tcp}\n", "edge.carriers"},
		{"bad transport", "udp: 5060", "    a: {host: 1.2.3.4, transport: sctp}\n", "edge.carriers.a.transport: must be udp, tcp or tls"},
		{"no host", "udp: 5060", "    a: {transport: tcp}\n", "edge.carriers.a"},
		{"udp carrier needs udp listener", "tcp: 5060", "    a: 1.2.3.4\n", "a udp carrier requires edge.listen.udp"},
		{"udp map carrier needs udp listener", "tcp: 5060", "    a: {host: 1.2.3.4, transport: udp}\n", "requires edge.listen.udp"},
		{"ca_file needs tls", "udp: 5060", "    a: {host: 1.2.3.4, transport: tcp, ca_file: /ca.pem}\n", "edge.carriers.a.ca_file: only valid with transport: tls"},
		{"client_cert needs tls", "udp: 5060", "    a: {host: 1.2.3.4, client_cert: /c.pem, client_key: /k.pem}\n", "client_cert: only valid with transport: tls"},
		{"cert without key", "udp: 5060", "    a: {host: 1.2.3.4, transport: tls, client_cert: /c.pem}\n", "client_cert and client_key must be set together"},
		{"key without cert", "udp: 5060", "    a: {host: 1.2.3.4, transport: tls, client_key: /k.pem}\n", "client_cert and client_key must be set together"},
		{"own tls socket", "udp: 5060, tls: 5061", "    a: {host: \"203.0.113.7:5061\", transport: tls}\n", "own public TLS socket"},
		{"dup across transports", "udp: 5060", "    a: 1.2.3.4\n    b: {host: \"1.2.3.4:5060\", transport: tcp}\n", "already used by edge.carriers.a"},
		{"bad host in map", "udp: 5060", "    a: {host: \"bad_host!\", transport: tcp}\n", "edge.carriers.a"},
		{"reserved name", "udp: 5060", "    " + CarrierUnknown + ": 1.2.3.4\n", "edge.carriers." + CarrierUnknown + ": the name is reserved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := carrierYAML(t, tc.listen, tc.carriers)
			if strings.Contains(tc.listen, "tls:") {
				src += "tls: { cert: a, key: b }\n"
			}
			if err := parseErr(t, src); !strings.Contains(err, tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

// A tcp or tls carrier needs no listener: its traffic leaves over
// connections FreeSBC opens.
func TestCarrierStreamNeedsNoListener(t *testing.T) {
	mustParse(t, carrierYAML(t, "udp: 5060", "    a: {host: sip.example, transport: tls}\n    b: {host: tcp.example, transport: tcp}\n"))
	// And a tls carrier needs no top-level tls: that is FreeSBC's server identity.
	mustParse(t, carrierYAML(t, "ws: 8080", "    a: {host: sip.example, transport: tls}\n"))
}

// A change of edge.carriers or edge.carrier_sources is hot (issue #424): it
// is no restart-only change, and a reload applies it when it fits the
// restart-only settings the process started with (ValidateReload), not
// the ones the new file writes.
func TestCarrierHot(t *testing.T) {
	base := carrierYAML(t, "tcp: 5060", "    a: {host: sip.example, transport: tls}\n")
	running := mustParse(t, base)
	for name, next := range map[string]string{
		"transport":       strings.Replace(base, "transport: tls", "transport: tcp", 1),
		"ca_file":         strings.Replace(base, "transport: tls", "transport: tls, ca_file: /ca.pem", 1),
		"carrier_sources": base + "  carrier_sources: [198.51.100.0/24]\n",
	} {
		n := mustParse(t, next)
		if got := RestartOnlyChanges(running, n); len(got) != 0 {
			t.Errorf("%s: RestartOnlyChanges = %q, want none", name, got)
		}
		if err := ValidateReload(running, n); err != nil {
			t.Errorf("%s: ValidateReload = %v", name, err)
		}
	}
	// The file adds the udp listener a new udp carrier needs; the process
	// has none until it restarts.
	n := mustParse(t, carrierYAML(t, "tcp: 5060, udp: 5060", "    a: {host: sip.example, transport: tls}\n    b: 198.51.100.4\n"))
	if got := RestartOnlyChanges(running, n); !slices.Equal(got, []string{"edge.listen"}) {
		t.Errorf("RestartOnlyChanges = %q, want [edge.listen]", got)
	}
	if err := ValidateReload(running, n); err == nil || !strings.Contains(err.Error(), "edge.carriers.b: a udp carrier requires edge.listen.udp") {
		t.Errorf("ValidateReload = %v, want the missing udp listener of the running process", err)
	}
}

func TestSRTPConfig(t *testing.T) {
	c := mustParse(t, minimalYAML)
	if c.Edge.SRTP != SRTPOff || c.Edge.AllowInsecureSDES {
		t.Errorf("defaults: srtp %q allow_insecure_sdes %v, want off false", c.Edge.SRTP, c.Edge.AllowInsecureSDES)
	}

	c = mustParse(t, carrierYAML(t, "udp: 5060, tls: 5061", `    sec: {host: sip.sec.example, transport: tls, srtp: required}
    opt: {host: sip.opt.example, transport: tls, srtp: optional}
    none: {host: sip.none.example, transport: tls}
    plain: sip.plain.example
`)+"tls: { cert: a, key: b }\n")
	got := map[string]string{}
	for _, k := range c.CarrierList() {
		got[k.Name] = k.SRTP
	}
	want := map[string]string{"sec": "required", "opt": "optional", "none": "off", "plain": "off"}
	for n, w := range want {
		if got[n] != w {
			t.Errorf("carrier %s srtp = %q, want %q", n, got[n], w)
		}
	}
	if c.Edge.Carriers["sec"].Plain() || !c.Edge.Carriers["plain"].Plain() {
		t.Error("Plain must be false for a carrier with srtp and true without")
	}

	// A non-TLS carrier cannot use SDES unless the operator opts in.
	y := carrierYAML(t, "udp: 5060", "    udpc: {host: sip.u.example, srtp: optional}\n")
	if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "edge.carriers.udpc.srtp") {
		t.Errorf("udp carrier with srtp: err = %v, want an srtp error", err)
	}
	mustParse(t, strings.Replace(y, "  carriers:", "  allow_insecure_sdes: true\n  carriers:", 1))

	for _, bad := range []string{
		carrierYAML(t, "udp: 5060", "    x: {host: sip.u.example, srtp: maybe}\n"),
		strings.Replace(minimalYAML, "edge:\n", "edge:\n  srtp: always\n", 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "must be off, optional or required") {
			t.Errorf("bad srtp value: err = %v", err)
		}
	}
	mustParse(t, strings.Replace(minimalYAML, "edge:\n", "edge:\n  srtp: required\n", 1))
}
