package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// TestErrorTextPinned pins the exact Error() text of Parse and Load for every
// error format before and after adding Problems, so structured errors never
// alter existing text output.
func TestErrorTextPinned(t *testing.T) {
	t.Run("read_failed", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.yaml")
		_, _, err := LoadSnapshot(missing)
		if err == nil {
			t.Fatal("want error")
		}
		_, rawErr := os.ReadFile(missing)
		want := "read config: " + rawErr.Error()
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("unknown_key", func(t *testing.T) {
		src := minimalYAML + "bogus: 1\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "parse config:\n[9:1] unknown field \"bogus\"\n   6 | edge:\n   7 |   switch: [10.77.0.10:5060]\n   8 |   listen: { udp: 5060 }\n>  9 | bogus: 1\n       ^\n"
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("yaml_syntax", func(t *testing.T) {
		src := "public: [1, 2\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "parse config:\n[1:9] sequence end token ']' not found\n>  1 | public: [1, 2\n               ^\n"
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("custom_port_range", func(t *testing.T) {
		src := minimalYAML + "rtp: bad\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "parse config:\ninvalid port range \"bad\": want \"min-max\""
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("custom_duration", func(t *testing.T) {
		src := minimalYAML + "shield: { ban: bogus }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "parse config:\ninvalid duration \"bogus\": time: invalid duration \"bogus\""
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("custom_carrier", func(t *testing.T) {
		src := minimalYAML + "  carriers:\n    a: { host: sip.example.com, bogus: 1 }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "parse config:\nline 10: edge.carriers.a: want \"host[:port]\" or a mapping of host, transport, ca_file, client_cert, client_key, srtp: unknown field \"bogus\""
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("env_undefined", func(t *testing.T) {
		src := "public: { ip: \"${UNSET_PIN_VAR_1}\" }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "undefined environment variable(s) referenced in config: [UNSET_PIN_VAR_1]"
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("env_malformed", func(t *testing.T) {
		src := "public: { ip: \"${BAD:-default}\" }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "malformed ${...} reference in config: \"${BAD:-default}\" in config.public.ip"
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})

	t.Run("validation", func(t *testing.T) {
		src := "public: { ip: not-an-ip }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [fs.example.com:5060]\n  listen: { udp: 5060 }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		want := "invalid config:\npublic.ip: \"not-an-ip\" is not a valid IP\npublic.bind: \"not-an-ip\" is not a valid IP\nedge.switch[0]: \"fs.example.com\" is not a literal IP — the switch is addressed by IP, no DNS"
		if err.Error() != want {
			t.Fatalf("got:\n%q\nwant:\n%q", err.Error(), want)
		}
	})
}

func TestProblemsAllFormats(t *testing.T) {
	if got := Problems(nil); got != nil {
		t.Fatalf("Problems(nil) = %#v, want nil", got)
	}

	t.Run("read_failed", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.yaml")
		_, _, err := LoadSnapshot(missing)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Load error does not unwrap to os.ErrNotExist: %v", err)
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeReadFailed || ps[0].Line != 0 || ps[0].Column != 0 || ps[0].Key != "" {
			t.Fatalf("got %#v", ps)
		}
	})

	t.Run("unknown_key", func(t *testing.T) {
		src := minimalYAML + "bogus: 1\n"
		_, err := Parse([]byte(src))
		var ufe *yaml.UnknownFieldError
		if !errors.As(err, &ufe) {
			t.Fatalf("errors.As(*yaml.UnknownFieldError) failed on %v", err)
		}
		ps := Problems(err)
		if len(ps) != 1 {
			t.Fatalf("got %d problems, want 1: %#v", len(ps), ps)
		}
		p := ps[0]
		if p.Code != CodeUnknownKey || p.Line != 9 || p.Column != 1 || p.Message != `unknown field "bogus"` {
			t.Fatalf("got %#v", p)
		}
		if strings.Contains(p.Message, "\n") || strings.Contains(p.Message, "10.77.0.10") {
			t.Fatalf("message leaks file excerpt: %q", p.Message)
		}
	})

	t.Run("yaml_syntax_types", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{"syntax", "public: [1, 2\n"},
			{"duplicate_key", "public: { ip: 203.0.113.7, ip: 203.0.113.8 }\n"},
			{"type_error", "public:\n  ip: 203.0.113.7\nprivate:\n  ip: 10.77.0.2\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: notaport }\n"},
			{"overflow", "public:\n  ip: 203.0.113.7\nprivate:\n  ip: 10.77.0.2\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\nhep:\n  address: 10.0.0.1:9060\n  capture_id: 999999999999999999999\n"},
			{"unexpected_node", "public: not-a-map\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Parse([]byte(tc.src))
				if err == nil {
					t.Fatal("want error")
				}
				var yerr yaml.Error
				if !errors.As(err, &yerr) {
					t.Fatalf("errors.As(yaml.Error) failed: %v", err)
				}
				ps := Problems(err)
				if len(ps) != 1 || ps[0].Code != CodeYAMLSyntax || ps[0].Line < 1 || ps[0].Column < 1 {
					t.Fatalf("got %#v", ps)
				}
				if strings.Contains(ps[0].Message, "\n") {
					t.Fatalf("message contains excerpt newline: %q", ps[0].Message)
				}
			})
		}
	})

	t.Run("column_counts_characters_not_bytes", func(t *testing.T) {
		// "café" is 4 characters (5 bytes). "public: { ip: \"café\", bogus: 1 }"
		// Position of 'bogus' in 1-based rune columns:
		// p(1)u(2)b(3)l(4)i(5)c(6):(7) (8){(9) (10)i(11)p(12):(13) (14)"(15)c(16)a(17)f(18)é(19)"(20),(21) (22)b(23)
		src := "public: { ip: \"café\", bogus: 1 }\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeUnknownKey || ps[0].Line != 1 || ps[0].Column != 23 {
			t.Fatalf("got %#v, want line=1 col=23 (character count, not byte count 24)", ps)
		}
	})

	t.Run("syntax_error_after_password_hash_no_leak", func(t *testing.T) {
		const hash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
		src := minimalYAML + "admin:\n  listen: 127.0.0.1:8080\n  password_hash: \"" + hash + "\"\n  bad: [1, 2\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeYAMLSyntax {
			t.Fatalf("got %#v", ps)
		}
		if strings.Contains(ps[0].Message, hash) || strings.Contains(ps[0].Message, "$2a$10$") {
			t.Fatalf("problem message leaked password_hash: %q", ps[0].Message)
		}
	})

	t.Run("nil_token_goccy_error", func(t *testing.T) {
		yerr := &yaml.SyntaxError{Message: "broken without token", Token: nil}
		ps := Problems(&parseError{text: "parse config:\nbroken without token", err: yerr})
		if len(ps) != 1 || ps[0].Code != CodeYAMLSyntax || ps[0].Line != 0 || ps[0].Column != 0 || ps[0].Message != "broken without token" {
			t.Fatalf("got %#v", ps)
		}
	})

	t.Run("custom_port_range", func(t *testing.T) {
		_, err := Parse([]byte(minimalYAML + "rtp: bad\n"))
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "" || ps[0].Line != 0 || ps[0].Column != 0 {
			t.Fatalf("got %#v", ps)
		}
		if ps[0].Message != `invalid port range "bad": want "min-max"` {
			t.Fatalf("unexpected message: %q", ps[0].Message)
		}
	})

	t.Run("custom_duration", func(t *testing.T) {
		_, err := Parse([]byte(minimalYAML + "shield: { ban: bogus }\n"))
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "" || ps[0].Line != 0 || ps[0].Column != 0 {
			t.Fatalf("got %#v", ps)
		}
		if !strings.HasPrefix(ps[0].Message, `invalid duration "bogus"`) {
			t.Fatalf("unexpected message: %q", ps[0].Message)
		}
	})

	t.Run("custom_carrier_no_relative_line", func(t *testing.T) {
		_, err := Parse([]byte(minimalYAML + "  carriers:\n    a: { host: sip.example.com, bogus: 1 }\n"))
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "edge.carriers.a" || ps[0].Line != 10 || ps[0].Column != 0 {
			t.Fatalf("got %#v", ps)
		}
		if !strings.Contains(ps[0].Message, `unknown field "bogus"`) || strings.Contains(ps[0].Message, "[1:") {
			t.Fatalf("unexpected message: %q", ps[0].Message)
		}
	})

	t.Run("recovered_decoder_panic", func(t *testing.T) {
		err := &parseError{
			text: "parse config: " + decoderPanicMsg,
			raw:  decoderPanicMsg,
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "" || ps[0].Line != 0 || ps[0].Column != 0 || ps[0].Message != decoderPanicMsg {
			t.Fatalf("got %#v", ps)
		}
	})

	t.Run("env_undefined", func(t *testing.T) {
		src := "public: { ip: \"${UNSET_A}\" }\nprivate: { ip: \"${UNSET_B}\" }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
		_, err := ParseWithEnv([]byte(src), func(string) (string, bool) { return "", false })
		ps := Problems(err)
		if len(ps) != 2 {
			t.Fatalf("got %#v, want 2 problems", ps)
		}
		if ps[0].Code != CodeEnvUndefined || ps[0].Key != "public.ip" || !strings.Contains(ps[0].Message, "UNSET_A") {
			t.Fatalf("ps[0] = %#v", ps[0])
		}
		if ps[1].Code != CodeEnvUndefined || ps[1].Key != "private.ip" || !strings.Contains(ps[1].Message, "UNSET_B") {
			t.Fatalf("ps[1] = %#v", ps[1])
		}
	})

	t.Run("env_undefined_same_var_multiple_keys", func(t *testing.T) {
		src := "public: { ip: \"${SHARED_IP}\" }\nprivate: { ip: \"${SHARED_IP}\" }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
		_, err := ParseWithEnv([]byte(src), func(string) (string, bool) { return "", false })
		if want := "undefined environment variable(s) referenced in config: [SHARED_IP]"; err.Error() != want {
			t.Fatalf("Error() = %q, want %q", err.Error(), want)
		}
		ps := Problems(err)
		if len(ps) != 2 {
			t.Fatalf("got %#v, want 2 problems (one per key)", ps)
		}
		if ps[0].Key != "public.ip" || ps[1].Key != "private.ip" {
			t.Fatalf("keys = [%q, %q], want [public.ip, private.ip]", ps[0].Key, ps[1].Key)
		}
	})

	t.Run("env_malformed_does_not_echo_raw_ref", func(t *testing.T) {
		const hash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
		src := minimalYAML + "admin:\n  listen: 127.0.0.1:8080\n  password_hash: \"${H:-" + hash + "}\"\n"
		_, err := Parse([]byte(src))
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeEnvMalformed || ps[0].Key != "admin.password_hash" {
			t.Fatalf("got %#v", ps)
		}
		if strings.Contains(ps[0].Message, hash) || strings.Contains(ps[0].Message, "$2a$10$") {
			t.Fatalf("env_malformed message leaked raw reference: %q", ps[0].Message)
		}
	})

	t.Run("validation_prose_line_has_empty_key", func(t *testing.T) {
		ve := &validationError{lines: []string{"not a config key: prose explanation"}}
		ps := Problems(ve)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "" || ps[0].Message != "not a config key: prose explanation" {
			t.Fatalf("got %#v", ps)
		}
	})

	t.Run("validation_multiple", func(t *testing.T) {
		src := "public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [fs.example.com:5060]\n  listen: { wss: 443 }\n"
		_, err := Parse([]byte(src))
		ps := Problems(err)
		if len(ps) != 2 {
			t.Fatalf("got %d problems: %#v", len(ps), ps)
		}
		if ps[0].Code != CodeInvalidConfig || ps[0].Key != "tls" || ps[0].Line != 0 || ps[0].Column != 0 {
			t.Fatalf("ps[0] = %#v", ps[0])
		}
		if ps[1].Code != CodeInvalidConfig || ps[1].Key != "edge.switch[0]" || ps[1].Line != 0 || ps[1].Column != 0 {
			t.Fatalf("ps[1] = %#v", ps[1])
		}
	})
}

// TestProblemLines checks that a problem's line is a line of the file or is
// absent. A wrong-shaped shield.ban or rtp names its key and no line, and
// repeats none of the value; the top-level decode keeps its line.
func TestProblemLines(t *testing.T) {
	lines := strings.Count(minimalYAML, "\n")
	cases := []struct {
		tail, key, message string
		line               int
	}{
		{"shield:\n  ban:\n    secret: hunter2\n", "shield.ban", `want one value such as "60s"`, 0},
		{"shield:\n  ban: [hunter2]\n", "shield.ban", `want one value such as "60s"`, 0},
		{"rtp: {secret: hunter2}\n", "rtp", `want one value "min-max"`, 0},
		{"rtp: [hunter2]\n", "rtp", `want one value "min-max"`, 0},
		{"shield:\n  max_sessions: abc\n", "", "cannot unmarshal string", lines + 2},
		{"shield:\n  max_sessions: {a: 1}\n", "", "cannot unmarshal map", lines + 2},
	}
	for _, c := range cases {
		_, err := Parse([]byte(minimalYAML + c.tail))
		text, ps := reloadFailure(err)
		if len(ps) != 1 {
			t.Fatalf("%q: got %#v", c.tail, ps)
		}
		p := ps[0]
		if p.Key != c.key || p.Line != c.line || !strings.HasPrefix(p.Message, c.message) {
			t.Errorf("%q: got %#v, want key %q line %d message %q", c.tail, p, c.key, c.line, c.message)
		}
		if strings.Contains(text, "hunter2") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: the value is repeated: %q", c.tail, err)
		}
		if c.line == 0 && strings.HasPrefix(text, "line ") {
			t.Errorf("%q: text claims a line: %q", c.tail, text)
		}
	}
	_, err := Parse([]byte("public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: {a: 1}\n"))
	if ps := Problems(err); len(ps) != 1 || ps[0].Line != 4 {
		t.Errorf("edge.switch: got %#v, want line 4", ps)
	}
	// These types name a config key directly, which holds while each has one.
	for typ, want := range map[reflect.Type]string{
		reflect.TypeFor[Duration]():   "shield.ban",
		reflect.TypeFor[PortRange]():  "rtp",
		reflect.TypeFor[CarrierMap](): "edge.carriers",
	} {
		var got []string
		var walk func([]SchemaKey)
		walk = func(keys []SchemaKey) {
			for _, k := range keys {
				if k.typ == typ {
					got = append(got, strings.Join(k.Path, "."))
				}
				walk(k.Children)
			}
		}
		walk(Schema())
		if len(got) != 1 || got[0] != want {
			t.Errorf("keys of type %s: %v, want only %s", typ, got, want)
		}
	}
}

// TestCarrierProblemLines checks that an edge.carriers entry decode error
// gives a line of the config file (never a position relative to the entry),
// names the entry and what is wrong, and does not echo secret values.
func TestCarrierProblemLines(t *testing.T) {
	posRe := regexp.MustCompile(`\[\d+:\d+\]`)
	const base = "public: { ip: 203.0.113.7 }\n" +
		"private: { ip: 10.77.0.2 }\n" +
		"edge:\n" +
		"  switch: [10.77.0.10:5060]\n" +
		"  listen: { udp: 5060 }\n" +
		"  carriers:\n" +
		"    first: sip.example.com\n"
	baseLines := strings.Count(base, "\n") // 7

	cases := []struct {
		name    string
		tail    string
		key     string
		line    int
		wantMsg string
	}{
		{
			name:    "unknown field",
			tail:    "    second:\n      host: sip.example.net\n      prot: tcp\n",
			key:     "edge.carriers.second",
			line:    baseLines + 3,
			wantMsg: `unknown field "prot"`,
		},
		{
			name:    "wrong field type",
			tail:    "    second:\n      host: sip.example.net\n      transport: [1]\n",
			key:     "edge.carriers.second.transport",
			line:    baseLines + 3,
			wantMsg: "want a string",
		},
		{
			name:    "wrong field type does not repeat value",
			tail:    "    second:\n      host: sip.example.net\n      transport: [hunter2]\n",
			key:     "edge.carriers.second.transport",
			line:    baseLines + 3,
			wantMsg: "want a string",
		},
		{
			name:    "neither string nor mapping",
			tail:    "    second: [1, 2]\n",
			key:     "edge.carriers.second",
			line:    baseLines + 1,
			wantMsg: `want "host[:port]" or a mapping`,
		},
		{
			name:    "neither string nor mapping does not repeat value",
			tail:    "    second: [hunter2]\n",
			key:     "edge.carriers.second",
			line:    baseLines + 1,
			wantMsg: `want "host[:port]" or a mapping`,
		},
		{
			name:    "wrong field type (snake_case)",
			tail:    "    second:\n      host: sip.example.net\n      ca_file: { a: 1 }\n",
			key:     "edge.carriers.second.ca_file",
			line:    baseLines + 3,
			wantMsg: "want a string",
		},
		{
			name:    "invalid carrier name keeps field name",
			tail:    "    \"bad name\":\n      host: sip.example.net\n      transport: [1]\n",
			key:     "edge.carriers",
			line:    baseLines + 3,
			wantMsg: "transport: want a string",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(base + c.tail))
			if err == nil {
				t.Fatal("want error")
			}
			text, ps := reloadFailure(err)
			if len(ps) != 1 {
				t.Fatalf("got %#v, want 1 problem", ps)
			}
			p := ps[0]
			if p.Code != CodeInvalidConfig || p.Key != c.key || p.Line != c.line || p.Column != 0 {
				t.Errorf("got %#v, want code=%q key=%q line=%d col=0", p, CodeInvalidConfig, c.key, c.line)
			}
			if !strings.Contains(p.Message, c.wantMsg) {
				t.Errorf("message %q does not contain %q", p.Message, c.wantMsg)
			}
			for label, s := range map[string]string{"err": err.Error(), "problem": p.Message, "reload": text} {
				if posRe.MatchString(s) {
					t.Errorf("%s contains relative position: %q", label, s)
				}
				if strings.Contains(s, "hunter2") {
					t.Errorf("%s repeats secret value: %q", label, s)
				}
			}
			wantPrefix := "line "
			if !strings.HasPrefix(text, wantPrefix) || !strings.Contains(text, c.key) {
				t.Errorf("reload text = %q, want file line and key %q", text, c.key)
			}
		})
	}

	t.Run("duplicate key in carrier mapping keeps file lines", func(t *testing.T) {
		src := base + "    second:\n      host: sip.example.net\n      host: sip.other.net\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeYAMLSyntax || ps[0].Line != baseLines+3 {
			t.Fatalf("got %#v, want yaml_syntax at line %d", ps, baseLines+3)
		}
	})

	t.Run("aliased bad entry keeps anchor file line", func(t *testing.T) {
		src := "public: { ip: 203.0.113.7 }\n" +
			"private: { ip: 10.77.0.2 }\n" +
			"edge:\n" +
			"  switch: &sw [10.77.0.10:5060]\n" +
			"  listen: { udp: 5060 }\n" +
			"  carriers:\n" +
			"    first: sip.example.com\n" +
			"    second: *sw\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeInvalidConfig || ps[0].Key != "edge.carriers.second" || ps[0].Line != 4 {
			t.Fatalf("got %#v, want key edge.carriers.second line 4", ps)
		}
		if posRe.MatchString(err.Error()) || posRe.MatchString(ps[0].Message) {
			t.Errorf("contains relative position: err=%q msg=%q", err.Error(), ps[0].Message)
		}
	})

	t.Run("non-mapping edge.carriers stays top-level decode error", func(t *testing.T) {
		src := "public: { ip: 203.0.113.7 }\n" +
			"private: { ip: 10.77.0.2 }\n" +
			"edge:\n" +
			"  switch: [10.77.0.10:5060]\n" +
			"  listen: { udp: 5060 }\n" +
			"  carriers: [1, 2]\n"
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatal("want error")
		}
		ps := Problems(err)
		if len(ps) != 1 || ps[0].Code != CodeYAMLSyntax || ps[0].Line != 6 {
			t.Fatalf("got %#v, want yaml_syntax at line 6", ps)
		}
	})
}

// TestValidationMessagesHaveLabel checks every validation failure path produces
// lines of the form "<key>: <message>" with a valid dotted config key label.
func TestValidationMessagesHaveLabel(t *testing.T) {
	samples := []string{
		// Topology & empty
		"public: {}\nprivate: {}\nedge: {}\n",
		"public: { ip: 0.0.0.0, bind: 0.0.0.0 }\nprivate: { ip: 0.0.0.0 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n",
		"public: { ip: 10.0.0.1 }\nprivate: { ip: 10.0.0.1 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n",
		// Shared socket violations
		"public: { ip: 203.0.113.7, bind: 198.51.100.1 }\nprivate: { ip: 198.51.100.1 }\nedge:\n  switch: [198.51.100.2:5060]\n  listen: { tcp: 5060 }\n",
		"public: { ip: 203.0.113.7, bind: 10.77.0.2 }\nprivate: { ip: 10.77.0.2 }\nrtp: 5060-5063\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n  advertise: { udp: 15060 }\n  carrier_sources: [10.77.0.0/24]\n  carriers: { c1: 10.77.0.10:5061 }\n",
		// RTP & TLS
		minimalYAML + "rtp: 100-200\n",
		minimalYAML + "rtp: 20001-20002\n",
		minimalYAML + "rtp: 5060-5061\n",
		minimalYAML + "tls: { cert: /only-cert }\n",
		"public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { tls: 5061, wss: 443 }\nadmin:\n  listen: 10.77.0.2:8080\n  allow_remote: true\n  password_hash: not-bcrypt\n",
		// Edge switch, listen, advertise, carriers, carrier_sources
		"public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [bad, fs.example.com:5060, 10.77.0.10:0, 0.0.0.0:5060, 10.77.0.10:5060, 10.77.0.10:5060, 10.77.0.2:5060]\n  switch_carrier_port: 70000\n  srtp: bogus\n  listen: { udp: 70000, tcp: 5060, tls: 5060, ws: 8080, wss: 8080 }\n  advertise: { udp: 70000, tcp: 8080 }\n  carrier_sources: [not-a-cidr, 0.0.0.0/0, \"::ffff:10.0.0.0/80\"]\n  carriers:\n    \"bad name\": 198.51.100.1:5060\n    c1: { host: \"\", transport: bogus }\n    c2: { host: 198.51.100.2, transport: tcp, ca_file: /ca, client_cert: /c, srtp: required }\n    c3: { host: 198.51.100.2, transport: udp, srtp: bad }\n    c4: { host: 10.77.0.10:5060 }\n",
		// Shield
		minimalYAML + "shield:\n  rate_limit: bogus\n  carrier_rate_limit: bogus\n  ban: -1s\n  max_sessions: -1\n  invite_rate_limit: 5/s per_ip\n  register_ban: bad\n  register_ban_aor: bad\n  admission_ban: bad\n  register_ban_long: bad\n  register_ban_aor_long: bad\n  admission_ban_long: bad\n",
		minimalYAML + "rtp: 20000-20003\nshield:\n  max_sessions: 100\n",
		// Admin & socket collision
		"public: { ip: 203.0.113.7 }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060, ws: 8080 }\nadmin:\n  listen: 203.0.113.7:8080\n  password_hash: \"$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\"\n  allowed_hosts: [\"\", \"http://a\", \"*.a\", \"a:80\", \"bad host\", \"a.test\", \"a.test\"]\n",
		// HEP
		minimalYAML + "hep:\n  address: bad\n  transport: bogus\n  tls: { cert: /only-cert }\n  node_name: " + strings.Repeat("a", 260) + "\n",
	}

	totalLines := 0
	for i, src := range samples {
		_, err := Parse([]byte(src))
		if err == nil {
			t.Fatalf("sample %d unexpectedly passed", i)
		}
		var ve *validationError
		if !errors.As(err, &ve) {
			t.Fatalf("sample %d was not a validationError: %v", i, err)
		}
		ps := Problems(err)
		if len(ps) != len(ve.lines) {
			t.Fatalf("sample %d: got %d problems for %d lines", i, len(ps), len(ve.lines))
		}
		for j, p := range ps {
			totalLines++
			if p.Code != CodeInvalidConfig {
				t.Errorf("sample %d line %d: code=%q, want %q", i, j, p.Code, CodeInvalidConfig)
			}
			if p.Key == "" || !configLabelRe.MatchString(p.Key) {
				t.Errorf("sample %d line %d (%q): invalid or missing label key %q", i, j, ve.lines[j], p.Key)
			}
			if p.Message == "" {
				t.Errorf("sample %d line %d (%q): empty message", i, j, ve.lines[j])
			}
		}
	}
	if totalLines < 40 {
		t.Fatalf("expected at least 40 validation lines checked, got %d", totalLines)
	}
}
