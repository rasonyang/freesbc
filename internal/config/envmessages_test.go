package config

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// A message that cuts down, normalises or compares a value must not show a
// ${VAR} one, in any spelling (issue #465). Each case is parsed twice: as
// written, and with every value written literally, where the message keeps the
// addresses. Both must report the same keys in the same order.
func TestValidationMessagesHideOtherSpellings(t *testing.T) {
	weak, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	sw := func(entries string) string { return replace(t, minimalYAML, "[10.77.0.10:5060]", entries) }
	carriers := func(src, entries string) string {
		return replace(t, src, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: "+entries)
	}
	shared := func(node, extra string) string {
		src := replace(t, sharedYAML, "[10.77.0.3:5080]", "["+node+"]")
		return replace(t, src, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  "+extra)
	}
	admin := func(extra string) string {
		return "admin: { listen: 127.0.0.1:8080, password_hash: \"" + testHash + "\", " + extra + " }\n"
	}

	for _, c := range []struct {
		name string
		src  string
		env  map[string]string
		// hidden must not be in the message, in any letter case.
		hidden []string
		// literal is what the message says when nothing is a ${VAR}.
		literal string
	}{
		{"switch host name", sw(`["${SW}"]`),
			map[string]string{"SW": "secret.example.com:5060"}, []string{"secret.example.com"},
			`edge.switch[0]: "secret.example.com" is not a literal IP`},
		{"source covers a ${VAR} node", shared(`"${SW}"`, "carrier_sources: [10.77.0.0/24]"),
			map[string]string{"SW": "10.77.0.55:5060"}, []string{"10.77.0.55"},
			"edge.carrier_sources: 10.77.0.0/24 covers 10.77.0.55 (edge.switch[0])"},
		{"carrier at a ${VAR} node, single-IP", shared(`"${SW}"`, "carriers: { a: 10.77.0.55 }"),
			map[string]string{"SW": "10.77.0.55:5060"}, []string{"10.77.0.55"},
			"edge.carriers.a: 10.77.0.55 is also edge.switch[0]"},
		{"duplicate carrier", carriers(minimalYAML, `{ a: "${GW}", b: gw.example.com }`),
			map[string]string{"GW": "GW.Example.com"}, []string{"gw.example.com"},
			"edge.carriers.b: gw.example.com:5060 is already used by edge.carriers.a"},
		{"${VAR} carrier at a node", carriers(sw("[10.77.0.55:5060]"), `{ a: "${GW}" }`),
			map[string]string{"GW": "[::ffff:10.77.0.55]:5060"}, []string{"10.77.0.55"},
			"edge.carriers.a: 10.77.0.55:5060 is an edge.switch node"},
		{"${VAR} source covers a node", shared("10.77.0.55:5060", `carrier_sources: ["${NET}"]`),
			map[string]string{"NET": "10.77.0.9/24"}, []string{"10.77.0.9", "10.77.0.0/24"},
			"edge.carrier_sources: 10.77.0.0/24 covers 10.77.0.55"},
		{"${VAR} source is a node's address", shared("10.77.0.55:5060", `carrier_sources: ["${NET}"]`),
			map[string]string{"NET": "10.77.0.55"}, []string{"10.77.0.55"},
			"edge.carrier_sources: 10.77.0.55/32 covers 10.77.0.55"},
		{"literal source is a ${VAR} node's address", shared(`"${SW}"`, "carrier_sources: [10.77.0.55]"),
			map[string]string{"SW": "10.77.0.55:5060"}, []string{"10.77.0.55"},
			"edge.carrier_sources: 10.77.0.55/32 covers 10.77.0.55"},
		{"own public socket, ${VAR} carrier", carriers(minimalYAML, `{ a: "${GW}" }`),
			map[string]string{"GW": "[::ffff:203.0.113.7]:5060"}, []string{"203.0.113.7"},
			"edge.carriers.a: 203.0.113.7:5060 is FreeSBC's own public UDP socket"},
		{"own public socket, ${VAR} public.ip",
			carriers(replace(t, minimalYAML, "ip: 203.0.113.7", `ip: "${PUB}"`), `{ a: "203.0.113.7:5060" }`),
			map[string]string{"PUB": "::ffff:203.0.113.7"}, []string{"203.0.113.7"},
			"edge.carriers.a: 203.0.113.7:5060 is FreeSBC's own public UDP socket"},
		{"own public socket, ${VAR} transport",
			replace(t, carriers(minimalYAML, `{ a: {host: "203.0.113.7:5061", transport: "${TR}"} }`),
				"{ udp: 5060 }", "{ udp: 5060, tls: 5061 }") + "tls: { cert: c, key: k }\n",
			map[string]string{"TR": "tls"}, []string{"public tls socket"},
			"own public TLS socket"},
		{"switch listed twice", sw(`["${SW}", "10.77.0.10:5060"]`),
			map[string]string{"SW": "[::ffff:10.77.0.10]:5060"}, []string{"10.77.0.10"},
			`edge.switch[1]: "10.77.0.10:5060" is listed twice`},
		{"drained twice", sw(`[10.77.0.9:5060, 10.77.0.10:5060]` + "\n  switch_drain: [\"${SW}\", \"10.77.0.10:5060\"]"),
			map[string]string{"SW": "[::ffff:10.77.0.10]:5060"}, []string{"10.77.0.10"},
			`edge.switch_drain[1]: "10.77.0.10:5060" is listed twice`},
		{"drain of no node", sw("[10.77.0.9:5060]\n  switch_drain: [\"${SW}\"]"),
			map[string]string{"SW": "10.77.0.11:5060"}, []string{"10.77.0.11"},
			`edge.switch_drain[0]: "10.77.0.11:5060" is not an edge.switch node`},
		{"own private socket", replace(t, sw("[10.77.0.2:5060]"), "ip: 10.77.0.2\n", "ip: \"${PRIV}\"\n"),
			map[string]string{"PRIV": "::ffff:10.77.0.2"}, []string{"10.77.0.2"},
			`edge.switch[0]: "10.77.0.2:5060" is FreeSBC's own private socket`},
		{"private.ip equals public.bind",
			replace(t, replace(t, minimalYAML, "  ip: 10.77.0.2\n", "  ip: 203.0.113.7\n"),
				"ip: 203.0.113.7\n", "ip: 203.0.113.7\n  bind: \"${BIND}\"\n"),
			map[string]string{"BIND": "::ffff:203.0.113.7"}, []string{`"203.0.113.7"`},
			`private.ip: "203.0.113.7" must differ from public.bind`},
		{"public address shared",
			strings.NewReplacer("bind: 10.77.0.2", `bind: "${BIND}"`, "10.77.0.2", "198.51.100.9").Replace(sharedYAML),
			map[string]string{"BIND": "::ffff:198.51.100.9"}, []string{"198.51.100.9"},
			`private.ip: "198.51.100.9" is shared with public.bind`},
		{"duplicate allowed host", minimalYAML + admin(`allowed_hosts: ["${HOST}", gw.example.com]`),
			map[string]string{"HOST": "GW.Example.com"}, []string{"gw.example.com"},
			`admin.allowed_hosts[1]: "gw.example.com" is a duplicate`},
		{"admin socket already bound",
			replace(t, replace(t, minimalYAML, "{ udp: 5060 }", "{ wss: 8443 }"), "ip: 203.0.113.7", `ip: "${PUB}"`) +
				"tls: { cert: c, key: k }\nadmin: { listen: 203.0.113.7:8443, allow_remote: true, password_hash: \"" + testHash + "\" }\n",
			map[string]string{"PUB": "::ffff:203.0.113.7"}, []string{"203.0.113.7"},
			"admin.listen: tcp/203.0.113.7:8443 already bound by edge.listen.wss"},
		{"weak password hash", with("admin: { listen: 127.0.0.1:8080, password_hash: \"${HASH}\" }\n"),
			map[string]string{"HASH": string(weak)}, []string{"cost 4"},
			"admin.password_hash: bcrypt cost 4 is below"},
	} {
		t.Run(c.name, func(t *testing.T) {
			lookup := func(name string) (string, bool) { v, ok := c.env[name]; return v, ok }
			_, err := ParseWithEnv([]byte(c.src), lookup)
			if err == nil {
				t.Fatalf("accepted:\n%s", c.src)
			}
			msg := err.Error()
			literal := c.src
			for name, v := range c.env {
				if !strings.Contains(msg, "${"+name+"}") {
					t.Errorf("error does not name ${%s}:\n%s", name, msg)
				}
				if canon, ok := canonical[v]; ok {
					v = canon
				}
				literal = strings.ReplaceAll(literal, "${"+name+"}", v)
			}
			for _, h := range c.hidden {
				if strings.Contains(strings.ToLower(msg), strings.ToLower(h)) {
					t.Errorf("error shows %q:\n%s", h, msg)
				}
			}
			_, lerr := Parse([]byte(literal))
			if lerr == nil || !strings.Contains(lerr.Error(), c.literal) {
				t.Fatalf("literal form does not say %q:\n%v", c.literal, lerr)
			}
			if got, want := problemKeys(err), problemKeys(lerr); !slices.Equal(got, want) {
				t.Errorf("keys = %q, literal form %q", got, want)
			}
		})
	}
}

// A ${VAR} that expands to nothing does not make the keys that are not set, here
// the carrier's transport, count as its own.
func TestValidationMessageWithEmptyEnv(t *testing.T) {
	src := replace(t, minimalYAML, "listen: { udp: 5060 }", "listen: { udp: 5060 }\n  carriers: { a: \"203.0.113.7:5060\" }") +
		"hep: { address: 127.0.0.1:9060, node_name: \"${EMPTY}\" }\n"
	_, err := ParseWithEnv([]byte(src), func(string) (string, bool) { return "", true })
	if err == nil || !strings.Contains(err.Error(), "own public UDP socket") {
		t.Errorf("error = %v", err)
	}
}

// canonical spells a test value the way the message prints it, where the
// literal form of a case is written that way.
var canonical = map[string]string{
	"GW.Example.com":            "gw.example.com",
	"[::ffff:10.77.0.55]:5060":  "10.77.0.55:5060",
	"[::ffff:10.77.0.10]:5060":  "10.77.0.10:5060",
	"[::ffff:203.0.113.7]:5060": "203.0.113.7:5060",
	"::ffff:203.0.113.7":        "203.0.113.7",
	"::ffff:198.51.100.9":       "198.51.100.9",
	"::ffff:10.77.0.2":          "10.77.0.2",
}

func problemKeys(err error) []string {
	var keys []string
	for _, p := range Problems(err) {
		keys = append(keys, p.Key)
	}
	return keys
}

// The reload error for a moved private socket prints private.ip with its port,
// which redaction only recognises in the spelling the file gives.
func TestValidateSwitchSocketHidesEnv(t *testing.T) {
	running := mustParse(t, minimalYAML)
	next, err := ParseWithEnv([]byte(replace(t, minimalYAML, "ip: 10.77.0.2", `ip: "${PRIV}"`)),
		func(string) (string, bool) { return "::ffff:10.88.0.2", true })
	if err != nil {
		t.Fatal(err)
	}
	serr := ValidateSwitchSocket(running, next)
	if serr == nil {
		t.Fatal("moved private socket accepted")
	}
	if msg := next.RedactEnv(serr.Error()); !strings.Contains(msg, "${PRIV}") || strings.Contains(msg, "10.88.0.2") {
		t.Errorf("error = %s", msg)
	}
}
