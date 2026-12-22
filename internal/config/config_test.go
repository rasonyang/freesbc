package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// minimalYAML is the smallest valid v2 config.
const minimalYAML = `
public:
  ip: 203.0.113.7
private:
  ip: 10.77.0.2
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
`

// with returns minimalYAML with extra top-level YAML appended.
func with(extra string) string { return minimalYAML + extra }

// replace returns src with old replaced by new, failing when old is absent.
func replace(t *testing.T, src, old, new string) string {
	t.Helper()
	if !strings.Contains(src, old) {
		t.Fatalf("%q not in test YAML", old)
	}
	return strings.Replace(src, old, new, 1)
}

func mustParse(t *testing.T, src string) *Config {
	t.Helper()
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return c
}

func parseErr(t *testing.T, src string) string {
	t.Helper()
	_, err := Parse([]byte(src))
	if err == nil {
		t.Fatalf("Parse accepted:\n%s", src)
	}
	return err.Error()
}

func TestParseMinimalDefaults(t *testing.T) {
	c := mustParse(t, minimalYAML)
	if c.PublicIP() != netip.MustParseAddr("203.0.113.7") || c.PublicBind() != c.PublicIP() {
		t.Errorf("public ip/bind = %v/%v", c.PublicIP(), c.PublicBind())
	}
	if c.PrivateAddr() != netip.MustParseAddrPort("10.77.0.2:5060") {
		t.Errorf("private addr = %v", c.PrivateAddr())
	}
	if c.RTP != (PortRange{Min: 20000, Max: 29999}) {
		t.Errorf("rtp default = %+v", c.RTP)
	}
	if c.Shield.RateLimit != "20/s per_ip" || c.Shield.CarrierRateLimit != "200/s per_ip" || c.Shield.Ban.Std() != time.Hour {
		t.Errorf("shield defaults = %+v", c.Shield)
	}
	if c.Shield.MaxSessions != 5000 || c.Shield.InviteRateLimit != "" {
		t.Errorf("session defaults = %d / %q, want 5000 (the default rtp pairs) and off", c.Shield.MaxSessions, c.Shield.InviteRateLimit)
	}
	if got := c.Switches(); len(got) != 1 || got[0] != netip.MustParseAddrPort("10.77.0.10:5060") {
		t.Errorf("switches = %v", got)
	}
	if c.WebRTC() || c.Admin != nil || c.TLS != nil {
		t.Error("webrtc/admin/tls must default to off")
	}
}

func TestParseFullExample(t *testing.T) {
	src := `
public: { ip: 203.0.113.7, bind: 172.31.5.10 }
private: { ip: 10.77.0.2 }
rtp: 30000-30999
tls: { cert: /c.pem, key: /k.pem }
edge:
  switch: [10.77.0.10:5060, "[fd00::10]:5060"]
  switch_carrier_port: 5080
  listen: { udp: 5060, ws: 8080, wss: 443 }
  carriers:
    carrier-a: sip.carrier-a.com
    mobile: 198.51.100.10:16060
    v6: "[2001:db8::1]:5070"
  carrier_sources: [198.51.100.20, 203.0.113.0/28]
shield: { rate_limit: 5/m per_ip, carrier_rate_limit: 9/s per_ip, ban: 30m }
`
	c := mustParse(t, src)
	if c.PublicBind() != netip.MustParseAddr("172.31.5.10") || c.RTP.Min != 30000 {
		t.Errorf("bind/rtp: %v %+v", c.PublicBind(), c.RTP)
	}
	if !c.WebRTC() || c.Edge.SwitchCarrierPort != 5080 || len(c.Switches()) != 2 {
		t.Errorf("edge = %+v", c.Edge)
	}
	cl := c.CarrierList()
	if len(cl) != 3 || cl[0].Name != "carrier-a" || cl[0].Port != 5060 || cl[0].Literal() ||
		cl[1].Name != "mobile" || cl[1].Port != 16060 || !cl[1].Literal() ||
		cl[2].Name != "v6" || cl[2].Addr != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("carriers = %+v", cl)
	}
	if n := len(c.CarrierSourceNets()); n != 2 {
		t.Errorf("CarrierSourceNets = %v", c.CarrierSourceNets())
	}
	if c.Shield.Ban.Std() != 30*time.Minute {
		t.Errorf("ban = %v", c.Shield.Ban.Std())
	}
}

// Every pre-v2 top-level and nested key is an unknown field.
func TestParseRejectsPreV2Keys(t *testing.T) {
	for _, extra := range []string{
		"peers: []\n",
		"peers: {}\n",
		"routes: []\n",
		"listen: {}\n",
		"sip: {}\n",
		"network: {}\n",
		"webrtc: {}\n",
		"ring_timeout: 60s\n",
		"register_expires: 1h\n",
		"session_expires: 30m\n",
		"min_se: 90s\n",
		"peer_cooldown: 30s\n",
		"srv_cache_ttl: 5m\n",
		"max_concurrent_calls: 1\n",
		"shield: { peer_rate_limit: 1/s }\n",
		"shield: { auto_ban: { duration: 1h } }\n",
		"admin: { listen: 127.0.0.1:1, auth: {} }\n",
	} {
		err := parseErr(t, with(extra))
		if !strings.Contains(err, "unknown field") {
			t.Errorf("%q: error is not an unknown-field error:\n%s", extra, err)
		}
	}
	for _, c := range []struct{ old, new string }{
		{"public:\n  ip: 203.0.113.7", "public:\n  ip: 203.0.113.7\n  advertised_ip: 1.2.3.4"},
		{"edge:\n", "edge:\n  upstream: {}\n"},
		{"edge:\n", "edge:\n  transport: udp\n"},
	} {
		err := parseErr(t, replace(t, minimalYAML, c.old, c.new))
		if !strings.Contains(err, "unknown field") {
			t.Errorf("%q: not an unknown-field error:\n%s", c.new, err)
		}
	}
}

func TestParseUnknownFieldHasLine(t *testing.T) {
	err := parseErr(t, with("bogus: 1\n"))
	if !strings.Contains(err, "bogus") || !strings.Contains(err, "^") {
		t.Errorf("want a located unknown-field error, got:\n%s", err)
	}
}

func TestValidateErrors(t *testing.T) {
	adminHash := func(cost int) string {
		h, err := bcrypt.GenerateFromPassword([]byte("pw"), cost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	good := adminHash(10)
	cases := []struct{ name, src, want string }{
		{"no public", replace(t, minimalYAML, "public:\n  ip: 203.0.113.7\n", ""), "public.ip: required"},
		{"public bad ip", replace(t, minimalYAML, "203.0.113.7", "nope"), "public.ip"},
		{"public wildcard", replace(t, minimalYAML, "203.0.113.7", "0.0.0.0"), "unspecified"},
		{"bind wildcard", replace(t, minimalYAML, "  ip: 203.0.113.7", "  ip: 203.0.113.7\n  bind: \"::\""), "public.bind"},
		{"no private", replace(t, minimalYAML, "private:\n  ip: 10.77.0.2\n", ""), "private.ip: required"},
		{"private wildcard", replace(t, minimalYAML, "10.77.0.2", "0.0.0.0"), "private.ip"},
		{"private equals public", replace(t, minimalYAML, "10.77.0.2", "203.0.113.7"), "must differ from public.bind"},
		// private.ip equal to public.bind with a different public.ip is the
		// single-IP layout (sharedsocket_test.go); with all three equal the
		// sides need separate sockets.
		{"private equals bind and public", replace(t, minimalYAML, "  ip: 203.0.113.7", "  ip: 10.77.0.2\n  bind: 10.77.0.2"), "must differ from public.bind"},
		{"rtp low", with("rtp: 100-200\n"), "1024"},
		{"rtp no pair", with("rtp: 30001-30002\n"), "no RTP/RTCP pair"},
		{"rtp bad", with("rtp: nope\n"), "port range"},
		{"tls half", with("tls: { cert: /c.pem }\n"), "cert and key"},
		{"wss needs tls", replace(t, minimalYAML, "{ udp: 5060 }", "{ udp: 5060, wss: 443 }"), "required by edge.listen.wss"},
		{"remote admin needs tls", with("admin: { listen: 0.0.0.0:8080, allow_remote: true, password_hash: " + good + " }\n"), "required by admin.allow_remote"},
		{"no switch", replace(t, minimalYAML, "switch: [10.77.0.10:5060]", "switch: []"), "edge.switch: at least one"},
		{"switch hostname", replace(t, minimalYAML, "10.77.0.10:5060", "fs.example.com:5060"), "literal IP"},
		{"switch no port", replace(t, minimalYAML, "10.77.0.10:5060", "10.77.0.10"), "IP:port"},
		{"switch dup", replace(t, minimalYAML, "[10.77.0.10:5060]", "[10.77.0.10:5060, 10.77.0.10:5060]"), "listed twice"},
		{"switch is private socket", replace(t, minimalYAML, "10.77.0.10:5060", "10.77.0.2:5060"), "own private socket"},
		{"carrier port range", replace(t, minimalYAML, "edge:\n", "edge:\n  switch_carrier_port: 70000\n"), "switch_carrier_port"},
		{"no listen", replace(t, minimalYAML, "{ udp: 5060 }", "{}"), "edge.listen: at least one"},
		{"listen port", replace(t, minimalYAML, "{ udp: 5060 }", "{ udp: 70000 }"), "edge.listen.udp"},
		{"ws==wss", replace(t, minimalYAML, "{ udp: 5060 }", "{ ws: 443, wss: 443 }") + "tls: { cert: a, key: b }\n", "already used by edge.listen.ws"},
		{"tls needs tls section", replace(t, minimalYAML, "{ udp: 5060 }", "{ udp: 5060, tls: 5061 }"), "required by edge.listen.tls"},
		{"tcp==tls", replace(t, minimalYAML, "{ udp: 5060 }", "{ tcp: 5061, tls: 5061 }") + "tls: { cert: a, key: b }\n", "edge.listen.tls: port 5061 already used by edge.listen.tcp"},
		{"tcp==ws", replace(t, minimalYAML, "{ udp: 5060 }", "{ tcp: 8080, ws: 8080 }"), "edge.listen.ws: port 8080 already used by edge.listen.tcp"},
		{"tls==wss", replace(t, minimalYAML, "{ udp: 5060 }", "{ tls: 443, wss: 443 }") + "tls: { cert: a, key: b }\n", "already used by edge.listen.tls"},
		{"tcp port range", replace(t, minimalYAML, "{ udp: 5060 }", "{ tcp: 70000 }"), "edge.listen.tcp"},
		{"carriers need udp", replace(t, minimalYAML, "{ udp: 5060 }", "{ ws: 8080 }\n  carriers: { a: 1.2.3.4 }"), "requires edge.listen.udp"},
		{"carrier bad name", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { \"a b\": 1.2.3.4 }"), "must match"},
		{"carrier bad host", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"bad_host!\" }"), "edge.carriers.a"},
		{"carrier bad port", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"1.2.3.4:99999\" }"), "bad port"},
		{"carrier bare v6 port", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"2001:db8::1:5060x\" }"), "edge.carriers.a"},
		{"carrier dup", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: 1.2.3.4, b: \"1.2.3.4:5060\" }"), "already used by edge.carriers.a"},
		{"carrier dup dns case", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: Sip.Example.com, b: sip.example.com. }"), "already used"},
		{"carrier is own socket", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"203.0.113.7:5060\" }"), "own public UDP socket"},
		{"carrier is switch", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"10.77.0.10:5060\" }"), "edge.switch node"},
		{"carrier unspecified", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: 0.0.0.0 }"), "unspecified"},
		{"carrier source wide", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [10.0.0.0/7]"), "wider than /8"},
		{"carrier source v6 wide", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [\"2001::/16\"]"), "wider than /32"},
		{"carrier source junk", replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [nope]"), "edge.carrier_sources"},
		{"shield rate", with("shield: { rate_limit: nope }\n"), "shield.rate_limit"},
		{"shield carrier rate", with("shield: { carrier_rate_limit: 0/s }\n"), "shield.carrier_rate_limit"},
		{"shield ban", with("shield: { ban: -1s }\n"), "shield.ban"},
		{"max sessions negative", with("shield: { max_sessions: -1 }\n"), "shield.max_sessions"},
		{"max sessions over rtp", with("rtp: \"30000-30099\"\nshield: { max_sessions: 51 }\n"), "exceeds the 50 calls rtp 30000-30099 can anchor"},
		{"invite rate junk", with("shield: { invite_rate_limit: nope }\n"), "shield.invite_rate_limit"},
		{"invite rate zero", with("shield: { invite_rate_limit: 0/s }\n"), "shield.invite_rate_limit"},
		{"invite rate per_ip", with("shield: { invite_rate_limit: 5/s per_ip }\n"), "per_ip is not allowed"},
		{"register ban junk", with("shield: { register_ban: nope }\n"), "shield.register_ban"},
		{"register ban zero", with("shield: { register_ban: 0/10m }\n"), "shield.register_ban"},
		{"register ban long window", with("shield: { register_ban: 10/48h }\n"), "shield.register_ban"},
		{"admission ban junk", with("shield: { admission_ban: nope }\n"), "shield.admission_ban"},
		{"admission ban zero", with("shield: { admission_ban: 0/5m }\n"), "shield.admission_ban"},
		{"admission ban long junk", with("shield: { admission_ban_long: nope }\n"), "shield.admission_ban_long"},
		{"admission ban long zero", with("shield: { admission_ban_long: 0/1h }\n"), "shield.admission_ban_long"},
		{"register ban long junk", with("shield: { register_ban_long: nope }\n"), "shield.register_ban_long"},
		{"register ban long zero", with("shield: { register_ban_long: 0/1h }\n"), "shield.register_ban_long"},
		{"register ban aor long junk", with("shield: { register_ban_aor_long: nope }\n"), "shield.register_ban_aor_long"},
		{"register ban aor long zero", with("shield: { register_ban_aor_long: 0/1h }\n"), "shield.register_ban_aor_long"},
		{"admin listen", with("admin: { listen: nope, password_hash: " + good + " }\n"), "admin.listen"},
		{"admin remote without opt-in", with("admin: { listen: 0.0.0.0:8080, password_hash: " + good + " }\n"), "allow_remote"},
		{"admin no hash", with("admin: { listen: 127.0.0.1:8080 }\n"), "admin.password_hash"},
		{"admin low cost", with("admin: { listen: 127.0.0.1:8080, password_hash: " + adminHash(bcrypt.MinCost) + " }\n"), "below the minimum of 10"},
		{"allowed_hosts empty", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [\"\"] }\n"), "admin.allowed_hosts[0]"},
		{"allowed_hosts port", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [\"a.example:8080\"] }\n"), "must not carry a port"},
		{"allowed_hosts scheme", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [\"https://a.example\"] }\n"), "bare host"},
		{"allowed_hosts wildcard", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [\"*.example\"] }\n"), "wildcard"},
		{"allowed_hosts bracketed", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [\"[::1]\"] }\n"), "brackets"},
		{"allowed_hosts dup", with("admin: { listen: 127.0.0.1:8080, password_hash: " + good + ", allowed_hosts: [A.example, a.example.] }\n"), "duplicate"},
		{"admin vs wss", replace(t, minimalYAML, "{ udp: 5060 }", "{ wss: 8443 }") + "tls: { cert: a, key: b }\nadmin: { listen: 203.0.113.7:8443, allow_remote: true, password_hash: " + good + " }\n", "already bound by edge.listen.wss"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := parseErr(t, tc.src); !strings.Contains(err, tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsEdgeCases(t *testing.T) {
	good, err := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{
		"bare ipv6 carrier":     replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"2001:db8::1\" }"),
		"loopback admin":        with("admin: { listen: 127.0.0.1:8080, password_hash: " + string(good) + " }\n"),
		"remote admin with tls": with("tls: { cert: a, key: b }\nadmin: { listen: 0.0.0.0:8080, allow_remote: true, password_hash: " + string(good) + " }\n"),
		"allowed hosts":         with("admin: { listen: 127.0.0.1:8080, password_hash: " + string(good) + ", allowed_hosts: [sbc.example.net, 192.0.2.5, \"2001:db8::1\"] }\n"),
		"tcp shares udp port":   replace(t, minimalYAML, "{ udp: 5060 }", "{ udp: 5060, tcp: 5060 }"),
		"tcp only":              replace(t, minimalYAML, "{ udp: 5060 }", "{ tcp: 5060 }"),
		"tls listener":          replace(t, minimalYAML, "{ udp: 5060 }", "{ udp: 5060, tcp: 5060, tls: 5061 }") + "tls: { cert: a, key: b }\n",
		"tls without wss":       with("tls: { cert: a, key: b }\n"),
		"carrier 4in6 source":   replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [\"::ffff:10.0.0.1\"]"),
		"distinct switches":     replace(t, minimalYAML, "[10.77.0.10:5060]", "[10.77.0.10:5060, 10.77.0.10:5061]"),
	} {
		t.Run(name, func(t *testing.T) { mustParse(t, src) })
	}
}

func TestValidateAggregatesAllErrors(t *testing.T) {
	err := parseErr(t, "public: { ip: x }\nprivate: { ip: y }\nedge: { listen: {} }\n")
	for _, want := range []string{"public.ip", "private.ip", "edge.switch", "edge.listen"} {
		if !strings.Contains(err, want) {
			t.Errorf("missing %q in:\n%s", want, err)
		}
	}
}

func TestCarrierSource4in6MapsToIPv4(t *testing.T) {
	c := mustParse(t, replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [\"::ffff:10.0.0.1\"]"))
	if got := c.Edge.carrierNets; len(got) != 1 || !got[0].Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("4in6 carrier source does not match 10.0.0.1: %v", got)
	}
}

func TestParseCarrierHost(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{
		"sip.a.com":        {"sip.a.com", 5060},
		"SIP.A.com.:5080":  {"sip.a.com", 5080},
		"1.2.3.4":          {"1.2.3.4", 5060},
		"1.2.3.4:16060":    {"1.2.3.4", 16060},
		"[2001:db8::1]:70": {"2001:db8::1", 70},
		"2001:db8::1":      {"2001:db8::1", 5060},
	} {
		h, p, _, err := ParseCarrierHost(in)
		if err != nil || h != want.host || p != want.port {
			t.Errorf("%q = %q %d %v, want %q %d", in, h, p, err, want.host, want.port)
		}
	}
	for _, bad := range []string{"", "a:b:c", "-bad.com", "a..b", "host:0", "host:x", "[::1", "0.0.0.0", "under_score.com"} {
		if _, _, _, err := ParseCarrierHost(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseEnvExpansion(t *testing.T) {
	t.Setenv("FS_NODE", "10.77.0.10:5060")
	t.Setenv("PUB", "203.0.113.7")
	src := replace(t, minimalYAML, "10.77.0.10:5060", "\"${FS_NODE}\"")
	src = replace(t, src, "203.0.113.7", "${PUB}")
	c := mustParse(t, src)
	if c.Public.IP != "203.0.113.7" || c.Edge.Switch[0] != "10.77.0.10:5060" {
		t.Errorf("not expanded: %+v", c.Edge.Switch)
	}
}

func TestParseMissingEnvVarFails(t *testing.T) {
	if err := parseErr(t, replace(t, minimalYAML, "203.0.113.7", "${NOPE_UNSET_X}")); !strings.Contains(err, "NOPE_UNSET_X") {
		t.Errorf("error does not name the variable: %s", err)
	}
}

func TestParseEnvVarInCommentIsIgnored(t *testing.T) {
	mustParse(t, "# ${NOT_SET_ANYWHERE}\n"+minimalYAML)
}

func TestParseMalformedEnvRefFails(t *testing.T) {
	if err := parseErr(t, replace(t, minimalYAML, "203.0.113.7", "${A:-b}")); !strings.Contains(err, "malformed") {
		t.Errorf("got %s", err)
	}
	// ${123} is no longer special: it is malformed like any other.
	if err := parseErr(t, replace(t, minimalYAML, "203.0.113.7", "${1}")); !strings.Contains(err, "malformed") {
		t.Errorf("got %s", err)
	}
}

func TestParseEnvInTypedScalarIsParseError(t *testing.T) {
	t.Setenv("R", "30000-30999")
	if err := parseErr(t, with("rtp: ${R}\n")); !strings.Contains(err, "port range") {
		t.Errorf("got %s", err)
	}
}

func TestValidationErrorDoesNotEchoEnv(t *testing.T) {
	const sentinel = "sentinel-s3cr3t-value"
	t.Setenv("SECRET_X", sentinel)
	for name, src := range map[string]string{
		"public.ip":    replace(t, minimalYAML, "203.0.113.7", "${SECRET_X}"),
		"switch":       replace(t, minimalYAML, "10.77.0.10:5060", "${SECRET_X}"),
		"carrier":      replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"${SECRET_X}:99999\" }"),
		"carrier src":  replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carrier_sources: [\"${SECRET_X}\"]"),
		"shield":       with("shield: { rate_limit: \"${SECRET_X}\" }\n"),
		"invite rate":  with("shield: { invite_rate_limit: \"${SECRET_X}\" }\n"),
		"admin hash":   with("admin: { listen: 127.0.0.1:8080, password_hash: \"${SECRET_X}\" }\n"),
		"admin listen": with("admin: { listen: \"${SECRET_X}\", password_hash: x }\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := parseErr(t, src); strings.Contains(err, sentinel) {
				t.Errorf("error echoes the expanded env value:\n%s", err)
			}
		})
	}
}

func TestParseErrorDoesNotLeakSecret(t *testing.T) {
	t.Setenv("PW", "hunter2-secret")
	err := parseErr(t, with("admin: { listen: 127.0.0.1:8080, password_hash: ${PW}, bogus: 1 }\n"))
	if strings.Contains(err, "hunter2-secret") {
		t.Errorf("parse error leaked the secret:\n%s", err)
	}
}

func TestParseQuotedScalars(t *testing.T) {
	src := `
public: { ip: "203.0.113.7" }
private: { ip: '10.77.0.2' }
rtp: "30000-30999"
edge:
  switch: ["10.77.0.10:5060"]
  listen: { udp: 5060 }
shield: { ban: "2h" }
`
	c := mustParse(t, src)
	if c.RTP.Min != 30000 || c.Shield.Ban.Std() != 2*time.Hour {
		t.Errorf("%+v", c)
	}
}

func TestNullSectionsDoNotPanic(t *testing.T) {
	for _, src := range []string{
		"", "public:\nprivate:\nedge:\n", minimalYAML + "tls:\n", minimalYAML + "admin:\n",
		replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers:\n    a:\n"),
		replace(t, minimalYAML, "[10.77.0.10:5060]", "[~]"),
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Parse panicked on %q: %v", src, r)
				}
			}()
			_, _ = Parse([]byte(src))
		}()
	}
}

func TestLoadFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "freesbc.yaml")
	if err := os.WriteFile(path, []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSnapshot(path + ".missing"); err == nil {
		t.Error("missing file accepted")
	}
}

func TestValidateOpensNoFilesAndChecksNoLocality(t *testing.T) {
	// Non-existent cert paths and a public.ip that is not local both pass:
	// check binds nothing and opens nothing.
	mustParse(t, with("tls: { cert: /nonexistent/c.pem, key: /nonexistent/k.pem }\n"))
}

// max_sessions defaults to what the rtp range can anchor, and an explicit
// value up to that is accepted.
func TestShieldSessionLimits(t *testing.T) {
	c := mustParse(t, with("rtp: \"30000-30099\"\n"))
	if c.Shield.MaxSessions != 50 {
		t.Errorf("max_sessions default for rtp 30000-30099 = %d, want 50", c.Shield.MaxSessions)
	}
	// An odd start gives up its first port: 30001-30100 holds 30002..30099.
	if c := mustParse(t, with("rtp: \"30001-30100\"\n")); c.Shield.MaxSessions != 49 {
		t.Errorf("max_sessions default for rtp 30001-30100 = %d, want 49", c.Shield.MaxSessions)
	}
	c = mustParse(t, with("rtp: \"30000-30099\"\nshield: { max_sessions: 50, invite_rate_limit: 10/s }\n"))
	if c.Shield.MaxSessions != 50 || c.Shield.InviteRateLimit != "10/s" {
		t.Errorf("explicit session limits = %d / %q", c.Shield.MaxSessions, c.Shield.InviteRateLimit)
	}
	if c := mustParse(t, with("shield: { max_sessions: 3 }\n")); c.Shield.MaxSessions != 3 {
		t.Errorf("max_sessions = %d, want 3", c.Shield.MaxSessions)
	}
}

// shield.admission_ban defaults to DefaultAdmissionBan, takes an explicit
// threshold and accepts "off".
func TestShieldAdmissionBan(t *testing.T) {
	if c := mustParse(t, with("")); c.Shield.AdmissionBan != DefaultAdmissionBan {
		t.Errorf("admission_ban default = %q, want %q", c.Shield.AdmissionBan, DefaultAdmissionBan)
	}
	if c := mustParse(t, with("shield: { admission_ban: 5/1m }\n")); c.Shield.AdmissionBan != "5/1m" {
		t.Errorf("admission_ban = %q, want 5/1m", c.Shield.AdmissionBan)
	}
	if c := mustParse(t, with("shield: { admission_ban: \"off\" }\n")); c.Shield.AdmissionBan != "off" {
		t.Errorf("admission_ban = %q, want off", c.Shield.AdmissionBan)
	}
}

// The long stages default on, take any valid threshold ("off" included) and
// are not checked against the short key: an existing register_ban: 10/1h
// still loads with the default long stage.
func TestShieldLongStages(t *testing.T) {
	c := mustParse(t, with(""))
	for _, tc := range []struct{ name, got, want string }{
		{"register_ban_long", c.Shield.RegisterBanLong, DefaultRegisterBanLong},
		{"register_ban_aor_long", c.Shield.RegisterBanAORLong, DefaultRegisterBanAORLong},
		{"admission_ban_long", c.Shield.AdmissionBanLong, DefaultAdmissionBanLong},
	} {
		if tc.got != tc.want {
			t.Errorf("%s default = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if DefaultRegisterBanLong != "20/1h" || DefaultRegisterBanAORLong != "20/1h" || DefaultAdmissionBanLong != "30/1h" {
		t.Error("long defaults changed")
	}
	c = mustParse(t, with("shield: { register_ban_long: 5/2h, register_ban_aor_long: \"off\", admission_ban_long: 7/30m, register_ban: 10/1h, admission_ban: \"off\" }\n"))
	if c.Shield.RegisterBanLong != "5/2h" || c.Shield.RegisterBanAORLong != "off" || c.Shield.AdmissionBanLong != "7/30m" {
		t.Errorf("long keys = %q %q %q", c.Shield.RegisterBanLong, c.Shield.RegisterBanAORLong, c.Shield.AdmissionBanLong)
	}
}

// shield.register_ban defaults to DefaultRegisterBan, takes an explicit
// threshold and accepts "off".
func TestShieldRegisterBan(t *testing.T) {
	if c := mustParse(t, with("")); c.Shield.RegisterBan != DefaultRegisterBan {
		t.Errorf("register_ban default = %q, want %q", c.Shield.RegisterBan, DefaultRegisterBan)
	}
	if c := mustParse(t, with("shield: { register_ban: 5/1m }\n")); c.Shield.RegisterBan != "5/1m" {
		t.Errorf("register_ban = %q, want 5/1m", c.Shield.RegisterBan)
	}
	if c := mustParse(t, with("shield: { register_ban: \"off\" }\n")); c.Shield.RegisterBan != "off" {
		t.Errorf("register_ban = %q, want off", c.Shield.RegisterBan)
	}
}

func TestPortRangePairs(t *testing.T) {
	for _, tc := range []struct {
		r    PortRange
		want int
	}{
		{PortRange{Min: 20000, Max: 29999}, 5000},
		{PortRange{Min: 30000, Max: 30001}, 1},
		{PortRange{Min: 30001, Max: 30002}, 0},
		{PortRange{Min: 30001, Max: 30100}, 49},
	} {
		if got := tc.r.Pairs(); got != tc.want {
			t.Errorf("%d-%d Pairs() = %d, want %d", tc.r.Min, tc.r.Max, got, tc.want)
		}
	}
}

func TestAdminPprofKey(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	if err != nil {
		t.Fatal(err)
	}
	adm := "admin: { listen: 127.0.0.1:8080, password_hash: " + string(hash)
	for _, tc := range []struct {
		name, extra string
		want        bool
	}{{"default", " }\n", false}, {"on", ", pprof: true }\n", true}} {
		cfg, err := Parse([]byte(with(adm + tc.extra)))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if cfg.Admin.Pprof != tc.want {
			t.Errorf("%s: Pprof = %v, want %v", tc.name, cfg.Admin.Pprof, tc.want)
		}
	}
}

// shield.register_ban_aor defaults to DefaultRegisterBanAOR, takes an
// explicit value or "off", and is validated like register_ban.
func TestShieldRegisterBanAOR(t *testing.T) {
	if c := mustParse(t, with("")); c.Shield.RegisterBanAOR != DefaultRegisterBanAOR {
		t.Errorf("register_ban_aor default = %q, want %q", c.Shield.RegisterBanAOR, DefaultRegisterBanAOR)
	}
	if c := mustParse(t, with("shield: { register_ban_aor: 5/1m }\n")); c.Shield.RegisterBanAOR != "5/1m" {
		t.Errorf("register_ban_aor = %q, want 5/1m", c.Shield.RegisterBanAOR)
	}
	if c := mustParse(t, with("shield: { register_ban_aor: \"off\" }\n")); c.Shield.RegisterBanAOR != "off" {
		t.Errorf("register_ban_aor = %q, want off", c.Shield.RegisterBanAOR)
	}
	for _, y := range []string{"nope", "0/10m", "10/48h"} {
		if _, err := Parse([]byte(with("shield: { register_ban_aor: " + y + " }\n"))); err == nil ||
			!strings.Contains(err.Error(), "shield.register_ban_aor") {
			t.Errorf("register_ban_aor %q: err = %v", y, err)
		}
	}
}

func TestSwitchDrainValidation(t *testing.T) {
	base := replace(t, minimalYAML, "switch: [10.77.0.10:5060]", "switch: [10.77.0.10:5060, 10.77.0.11:5060]")
	for _, tc := range []struct{ list, want string }{
		{"[10.77.0.12:5060]", "node is not in edge.switch"},
		{"[10.77.0.10:5060, 10.77.0.11:5060]", "at least one switch node must remain undrained"},
		{`[10.77.0.11:5060, "[::ffff:10.77.0.11]:5060"]`, "node is listed twice"},
	} {
		if err := parseErr(t, base+"  switch_drain: "+tc.list+"\n"); !strings.Contains(err, tc.want) {
			t.Errorf("%s: %s", tc.list, err)
		}
	}
	old := mustParse(t, base)
	next := mustParse(t, base+`  switch_drain: ["[::ffff:10.77.0.11]:5060"]`+"\n")
	if !next.SwitchDrained(netip.MustParseAddrPort("10.77.0.11:5060")) || len(next.Switches()) != 2 {
		t.Fatal("drained node is missing from the live pool")
	}
	if SameSwitches(old, next) || len(RestartOnlyChanges(old, next)) != 0 {
		t.Fatal("drain is not detected as a hot pool change")
	}
	if err := ValidateReload(old, next); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*Config{{old, next}, {next, old}} {
		_, warnings := EditRisks(pair[0], pair[1])
		if len(warnings) != 1 || warnings[0].Code != "switch_pool_rehash" {
			t.Errorf("warnings = %+v", warnings)
		}
	}
}
