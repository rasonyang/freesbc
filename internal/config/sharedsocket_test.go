package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The single-IP layout (issue #320): private.ip equals public.bind, behind a
// 1:1 NAT, one UDP socket for both sides.

const sharedYAML = `
public:
  ip: 203.0.113.7
  bind: 10.77.0.2
private:
  ip: 10.77.0.2
rtp: 10000-19999
edge:
  switch: [10.77.0.3:5080]
  listen: { udp: 5060 }
`

func TestSharedSocketAccepted(t *testing.T) {
	c := mustParse(t, sharedYAML)
	if !c.SharedSocket() {
		t.Fatal("SharedSocket = false for private.ip == public.bind")
	}
	// Both planes draw from the one range: two pairs per call.
	if c.Shield.MaxSessions != 2500 {
		t.Errorf("default max_sessions = %d, want 2500 (half of 5000 pairs)", c.Shield.MaxSessions)
	}
	// Any order of the keys gives the same answer.
	swapped := `
private:
  ip: 10.77.0.2
edge:
  listen: { udp: 5060 }
  switch: [10.77.0.3:5080]
public:
  bind: 10.77.0.2
  ip: 203.0.113.7
rtp: 10000-19999
`
	if !mustParse(t, swapped).SharedSocket() {
		t.Error("SharedSocket depends on key order")
	}
	// CGNAT counts as private; a udp advertise of the same port is a no-op.
	cg := strings.NewReplacer("10.77.0.2", "100.64.1.2", "10.77.0.3", "100.64.1.3").Replace(sharedYAML)
	if !mustParse(t, cg).SharedSocket() {
		t.Error("CGNAT shared address refused")
	}
	adv := strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  advertise: { udp: 5060 }", 1)
	mustParse(t, adv)
	// An explicit max_sessions within half the range is kept.
	if c := mustParse(t, sharedYAML+"shield: { max_sessions: 100 }\n"); c.Shield.MaxSessions != 100 {
		t.Errorf("max_sessions = %d", c.Shield.MaxSessions)
	}
}

func TestSharedSocketRefusals(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"no NAT: all three equal", strings.Replace(sharedYAML, "ip: 203.0.113.7", "ip: 10.77.0.2", 1),
			"private.ip: \"10.77.0.2\" must differ from public.bind; the two sides need separate sockets"},
		{"public address shared", strings.NewReplacer("10.77.0.2", "198.51.100.9", "203.0.113.7", "203.0.113.8").Replace(sharedYAML),
			"is shared with public.bind but is not a private or CGNAT address"},
		{"no udp listener", strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { tcp: 5060 }", 1),
			"edge.listen.udp: required when private.ip equals public.bind"},
		{"udp advertise translates a moved port", strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 16060 }\n  advertise: { udp: 5060 }", 1),
			"edge.advertise.udp: 5060 translates the udp port 16060"},
		{"udp advertise translated", strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  advertise: { udp: 16060 }", 1),
			"edge.advertise.udp: 16060 translates the udp port"},
		{"switch is public", strings.Replace(sharedYAML, "10.77.0.3:5080", "198.51.100.20:5080", 1),
			"edge.switch[0]: \"198.51.100.20:5080\" is not a private or CGNAT address"},
		{"carrier source covers switch", sharedYAML + "", "edge.carrier_sources: 10.77.0.0/24 covers 10.77.0.3"},
		{"carrier at switch address", strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { pstn: \"10.77.0.3:5080\" }", 1),
			"edge.carriers.pstn: 10.77.0.3 is also edge.switch[0]"},
		{"range holds one pair", strings.Replace(sharedYAML, "10000-19999", "10000-10001", 1), "needs at least 2"},
		{"max_sessions above half", sharedYAML + "shield: { max_sessions: 2501 }\n", "exceeds the 2500 calls"},
	}
	cases[6].src = strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [10.77.0.0/24]", 1)
	for _, c := range cases {
		if err := parseErr(t, c.src); !strings.Contains(err, c.want) {
			t.Errorf("%s: error does not contain %q:\n%s", c.name, c.want, err)
		}
	}
	// A carrier named by DNS cannot be checked at startup and is accepted.
	mustParse(t, strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { pstn: sip.example.net }", 1))
}

// A separate-address config keeps every old behaviour: not shared, the
// default max_sessions is the full pair count, a translated udp port is fine.
func TestSeparateAddressesNotShared(t *testing.T) {
	c := mustParse(t, minimalYAML)
	if c.SharedSocket() {
		t.Error("minimalYAML reports a shared socket")
	}
	if c.Shield.MaxSessions != 5000 {
		t.Errorf("default max_sessions = %d, want 5000", c.Shield.MaxSessions)
	}
	if c.SharedSocketNote() != "" {
		t.Error("separate addresses print a shared-socket note")
	}
	nat := mustParse(t, natYAML)
	if nat.SharedSocket() || strings.Contains(nat.NATChecklist(), "single-IP") {
		t.Error("a NAT config with separate addresses reads as shared")
	}
	mustParse(t, strings.Replace(minimalYAML, "{ udp: 5060 }", "{ udp: 16060 }\n  advertise: { udp: 5060 }", 1))
}

func TestSharedSocketChecklist(t *testing.T) {
	c := mustParse(t, sharedYAML)
	want := `NAT mode: advertised public endpoint = 203.0.113.7 (udp/5060 udp/10000-19999 (rtp))
REQUIRED forwards -> 10.77.0.2 (same port numbers):
  udp/5060
  udp/10000-19999 (rtp)
in-dialog requests (2xx ACK, BYE) use Contact/Record-Route, not Via:
these ports MUST be reachable from clients.
single-IP layout: private.ip and public.bind are both 10.77.0.2, so one UDP socket (10.77.0.2:5060) serves both sides.
the switch is identified by its source IP (10.77.0.3), not by the socket it reaches: a datagram from that address is trusted and skips the shield.
REQUIRED forwards: udp/5060 and the rtp range 10000-19999 to 10.77.0.2 (listed above).
`
	if got := c.NATChecklist(); got != want {
		t.Errorf("NATChecklist =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(c.NATChecklist(), "provider") {
		t.Error("the checklist asks the operator about provider filtering")
	}
}

// Moving between the layouts changes private.ip or public.bind: both are
// restart-only, so a reload that does it is flagged.
func TestRestartOnlyChangesSharedLayout(t *testing.T) {
	sep := strings.Replace(sharedYAML, "  ip: 10.77.0.2\nrtp", "  ip: 10.77.0.9\nrtp", 1)
	got := RestartOnlyChanges(mustParse(t, sharedYAML), mustParse(t, sep))
	if !slices.Contains(got, "private") {
		t.Errorf("RestartOnlyChanges = %q, want private", got)
	}
}

// The shared socket follows edge.listen.udp (issue #328); the two-address
// layout keeps its private socket on 5060 whatever the listen port.
func TestSharedSocketMovedPort(t *testing.T) {
	moved := strings.Replace(sharedYAML, "udp: 5060", "udp: 16060", 1)
	c := mustParse(t, moved)
	if got, want := c.PrivateAddr(), netip.MustParseAddrPort("10.77.0.2:16060"); got != want {
		t.Errorf("PrivateAddr = %v, want %v", got, want)
	}
	mustParse(t, strings.Replace(moved, "listen: { udp: 16060 }", "listen: { udp: 16060 }\n  advertise: { udp: 16060 }", 1))
	got := c.NATChecklist()
	for _, w := range []string{"  udp/16060\n", "one UDP socket (10.77.0.2:16060) serves both sides", "REQUIRED forwards: udp/16060 and the rtp range"} {
		if !strings.Contains(got, w) {
			t.Errorf("checklist lacks %q:\n%s", w, got)
		}
	}
	if strings.Contains(got, "5060") {
		t.Errorf("checklist still names 5060:\n%s", got)
	}

	sep := mustParse(t, strings.Replace(minimalYAML, "{ udp: 5060 }", "{ udp: 16060 }", 1))
	if sep.SharedSocket() || sep.PrivateAddr().Port() != PrivateSIPPort {
		t.Errorf("two-address layout: shared=%v private=%v, want port %d", sep.SharedSocket(), sep.PrivateAddr(), PrivateSIPPort)
	}
}

// A SIP port inside the rtp range is allowed; its pair is left out of the
// capacity math.
func TestSIPPortInsideRTPRange(t *testing.T) {
	// Single-IP: one socket, one range, two pairs per call. 5000 pairs less the
	// 16060-16061 pair is 4999; a call takes two, so 2499 calls.
	moved := strings.Replace(sharedYAML, "udp: 5060", "udp: 16060", 1)
	c := mustParse(t, moved)
	if c.PublicPairs() != 4999 || c.SessionPairs() != 2499 || c.Shield.MaxSessions != 2499 {
		t.Errorf("single-IP: public pairs %d, session pairs %d, max_sessions %d; want 4999, 2499, 2499", c.PublicPairs(), c.SessionPairs(), c.Shield.MaxSessions)
	}
	// An odd port excludes the same pair.
	if got := (PortRange{Min: 10000, Max: 19999}).PairsExcluding(16061, 16060); got != 4999 {
		t.Errorf("PairsExcluding(16061, 16060) = %d, want 4999 (one pair counted once)", got)
	}
	// 2500 calls no longer fit.
	parseErr(t, moved+"shield: { max_sessions: 2500 }\n")
	mustParse(t, moved+"shield: { max_sessions: 2499 }\n")

	// Two-address layout: the private plane loses 5060 only when the range holds it.
	sep := mustParse(t, strings.Replace(minimalYAML, "{ udp: 5060 }", "{ udp: 16060 }", 1)+"rtp: 5000-5999\n")
	if sep.PublicPairs() != 500 || sep.SessionPairs() != 499 || sep.Shield.MaxSessions != 499 {
		t.Errorf("private 5060 in range: public %d session %d max_sessions %d; want 500, 499, 499",
			sep.PublicPairs(), sep.SessionPairs(), sep.Shield.MaxSessions)
	}
	pub := mustParse(t, strings.Replace(minimalYAML, "{ udp: 5060 }", "{ udp: 16060 }", 1)+"rtp: 16000-16999\n")
	if pub.PublicPairs() != 499 || pub.SessionPairs() != 499 {
		t.Errorf("public udp in range: public %d session %d; want 499, 499", pub.PublicPairs(), pub.SessionPairs())
	}

	// A range whose only pair holds the SIP socket fails.
	if msg := parseErr(t, strings.Replace(minimalYAML, "{ udp: 5060 }", "{ udp: 16060 }", 1)+"rtp: 16060-16061\n"); !strings.Contains(msg, "usable") {
		t.Errorf("only-pair error does not say so: %s", msg)
	}
	if msg := parseErr(t, strings.Replace(moved, "rtp: 10000-19999", "rtp: 16060-16061", 1)); !strings.Contains(msg, "at least 2") {
		t.Errorf("single-IP error: %s", msg)
	}
	if msg := parseErr(t, strings.Replace(moved, "rtp: 10000-19999", "rtp: 16060-16063", 1)); !strings.Contains(msg, "at least 2") {
		t.Errorf("single-IP with one usable pair: %s", msg)
	}
}

// A reload's switch nodes are checked against the restart-only settings the
// process started with (ValidateReload, issue #425): a node at the running
// private socket fails, and so does one the running single-IP layout cannot
// trust by source IP, though each candidate is valid on its own.
func TestValidateReloadSwitches(t *testing.T) {
	running := mustParse(t, minimalYAML)
	// The candidate moves private.ip (restart-only) and puts a node where
	// the running private socket is.
	n := mustParse(t, strings.NewReplacer("ip: 10.77.0.2", "ip: 10.77.0.9", "[10.77.0.10:5060]", "[10.77.0.10:5060, 10.77.0.2:5060]").Replace(minimalYAML))
	if err := ValidateReload(running, n); err == nil || !strings.Contains(err.Error(), `edge.switch[1]: "10.77.0.2:5060" is FreeSBC's own private socket`) {
		t.Errorf("node at the running private socket: ValidateReload = %v", err)
	}
	if err := ValidateReload(running, mustParse(t, strings.Replace(minimalYAML, "[10.77.0.10:5060]", "[10.77.0.10:5060, 10.77.0.11:5060]", 1))); err != nil {
		t.Errorf("a node added: ValidateReload = %v", err)
	}

	// The process runs the single-IP layout; the candidate gives it up, so a
	// public switch address is valid in the candidate alone.
	shared := mustParse(t, sharedYAML)
	apart := strings.NewReplacer("bind: 10.77.0.2", "bind: 10.77.0.4", "10.77.0.3:5080", "10.77.0.3:5080, 198.51.100.20:5080").Replace(sharedYAML)
	if err := ValidateReload(shared, mustParse(t, apart)); err == nil || !strings.Contains(err.Error(), `edge.switch[1]: "198.51.100.20:5080" is not a private or CGNAT address`) {
		t.Errorf("public node on the running shared socket: ValidateReload = %v", err)
	}
	// A carrier source the candidate keeps that covers a new node.
	withSources := strings.Replace(sharedYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [10.77.1.0/24]", 1)
	running = mustParse(t, withSources)
	cand := strings.NewReplacer("bind: 10.77.0.2", "bind: 10.77.0.4", "10.77.0.3:5080", "10.77.0.3:5080, 10.77.1.7:5080").Replace(withSources)
	if err := ValidateReload(running, mustParse(t, cand)); err == nil ||
		!strings.Contains(err.Error(), "edge.carrier_sources: 10.77.1.0/24 covers 10.77.1.7") {
		t.Errorf("new node inside carrier_sources: ValidateReload = %v", err)
	}
}

// ValidateSwitchSocket fails only a candidate whose private SIP socket moves,
// and names the address keys that move it: private.ip in either layout, and
// edge.listen.udp in the single-IP one, where it is the socket's port.
func TestValidateSwitchSocket(t *testing.T) {
	running := mustParse(t, minimalYAML)
	moved := mustParse(t, strings.Replace(minimalYAML, "ip: 10.77.0.2", "ip: 10.88.0.2", 1))
	if err := ValidateSwitchSocket(running, moved); err == nil ||
		!strings.Contains(err.Error(), "while private differs") || !strings.Contains(err.Error(), "from 10.77.0.2:5060 to 10.88.0.2:5060") {
		t.Errorf("private.ip moved: ValidateSwitchSocket = %v", err)
	}
	for _, next := range []string{
		strings.Replace(minimalYAML, "ip: 203.0.113.7", "ip: 203.0.113.8", 1), // public.ip
		strings.Replace(minimalYAML, "udp: 5060", "udp: 5070", 1),             // the public listener only
	} {
		if err := ValidateSwitchSocket(running, mustParse(t, next)); err != nil {
			t.Errorf("the private socket stays: ValidateSwitchSocket = %v", err)
		}
	}
	shared := mustParse(t, sharedYAML)
	if err := ValidateSwitchSocket(shared, mustParse(t, strings.Replace(sharedYAML, "udp: 5060", "udp: 5070", 1))); err == nil ||
		!strings.Contains(err.Error(), "while edge.listen differs") {
		t.Errorf("shared socket's port moved: ValidateSwitchSocket = %v", err)
	}

	// SameSwitches: order does not matter, the effective carrier port does.
	two := strings.Replace(minimalYAML, "[10.77.0.10:5060]", "[10.77.0.10:5060, 10.77.0.11:5060]", 1)
	for _, tc := range []struct {
		next string
		want bool
	}{
		{strings.Replace(minimalYAML, "[10.77.0.10:5060]", "[10.77.0.11:5060, 10.77.0.10:5060]", 1), true},
		{strings.Replace(two, "listen:", "switch_carrier_port: 5060\n  listen:", 1), true},
		{strings.Replace(two, "listen:", "switch_carrier_port: 5080\n  listen:", 1), false},
		{minimalYAML, false},
	} {
		if got := SameSwitches(mustParse(t, two), mustParse(t, tc.next)); got != tc.want {
			t.Errorf("SameSwitches(%q) = %v, want %v", tc.next, got, tc.want)
		}
	}
}

func TestPrivateSocketChanges(t *testing.T) {
	sharedAltPort := strings.Replace(sharedYAML, "udp: 5060", "udp: 16060", 1)
	twoAltPort := strings.Replace(sharedAltPort, "bind: 10.77.0.2", "bind: 10.77.0.4", 1)
	for _, tc := range []struct {
		name string
		base string
		next string
		want []string
	}{
		{"identical", minimalYAML, minimalYAML, nil},
		{"public.ip only", minimalYAML, strings.Replace(minimalYAML, "203.0.113.7", "203.0.113.8", 1), nil},
		{"two-address listen.udp", minimalYAML, strings.Replace(minimalYAML, "udp: 5060", "udp: 5070", 1), nil},
		{"two-address listen.tcp", minimalYAML, strings.Replace(minimalYAML, "udp: 5060", "udp: 5060, tcp: 5061", 1), nil},
		{"private.ip with unrelated public and tcp", minimalYAML,
			strings.NewReplacer("203.0.113.7", "203.0.113.8", "10.77.0.2", "10.88.0.2", "udp: 5060", "udp: 5060, tcp: 5061").Replace(minimalYAML),
			[]string{"private"}},
		{"shared public.ip only", sharedYAML, strings.Replace(sharedYAML, "203.0.113.7", "203.0.113.8", 1), nil},
		{"shared listen.udp", sharedYAML, strings.Replace(sharedYAML, "udp: 5060", "udp: 5070", 1), []string{"edge.listen"}},
		{"leave shared at 5060", sharedYAML, strings.Replace(sharedYAML, "bind: 10.77.0.2", "bind: 10.77.0.4", 1), nil},
		{"leave shared at 16060 via public.bind", sharedAltPort, twoAltPort, []string{"public"}},
		{"enter shared at 16060 via public.bind", twoAltPort, sharedAltPort, []string{"public"}},
		{"move shared ip at 16060", sharedAltPort,
			strings.NewReplacer("bind: 10.77.0.2", "bind: 10.77.0.4", "ip: 10.77.0.2", "ip: 10.77.0.4").Replace(sharedAltPort),
			[]string{"private", "public"}},
		{"shared private.ip and listen.udp", sharedAltPort,
			strings.NewReplacer("ip: 10.77.0.2", "ip: 10.77.0.4", "udp: 16060", "udp: 16070").Replace(sharedAltPort),
			[]string{"edge.listen", "private"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PrivateSocketChanges(mustParse(t, tc.base), mustParse(t, tc.next)); !slices.Equal(got, tc.want) {
				t.Errorf("PrivateSocketChanges = %q, want %q", got, tc.want)
			}
		})
	}
}
