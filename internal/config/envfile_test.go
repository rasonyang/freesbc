package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	const hash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	data := strings.Join([]string{
		"",
		"   ",
		"# comment line",
		"  ; semicolon comment",
		"PUBLIC_IP=203.0.113.7",
		"TRAILING_SPACES=203.0.113.8   \t",
		"  SPACED_EQ = 203.0.113.9  ",
		"QUOTED_DOUBLE=\"hello world\"",
		"QUOTED_TRAILING=\"  keep inner  \"   ",
		"QUOTED_SINGLE='single $value'  ",
		"HASH_PLAIN=" + hash,
		"HASH_QUOTED=\"" + hash + "\"",
		"EMPTY=",
		"EMPTY_SPACES =   ",
		"EMPTY_Q=\"\"",
		"DUP=first",
		"DUP=second",
		"CRLF_KEY=val\r",
	}, "\n")

	got, err := ParseEnvFile([]byte(data))
	if err != nil {
		t.Fatalf("ParseEnvFile: %v", err)
	}
	want := map[string]string{
		"PUBLIC_IP":       "203.0.113.7",
		"TRAILING_SPACES": "203.0.113.8",
		"SPACED_EQ":       "203.0.113.9",
		"QUOTED_DOUBLE":   "hello world",
		"QUOTED_TRAILING": "  keep inner  ",
		"QUOTED_SINGLE":   "single $value",
		"HASH_PLAIN":      hash,
		"HASH_QUOTED":     hash,
		"EMPTY":           "",
		"EMPTY_SPACES":    "",
		"EMPTY_Q":         "",
		"DUP":             "second",
		"CRLF_KEY":        "val",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries (%v), want %d", len(got), got, len(want))
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}

func TestParseEnvFileErrorsDoNotEchoSecret(t *testing.T) {
	const secret = "TOP_SECRET_VALUE_999"
	cases := []struct {
		name string
		line string
	}{
		{"missing_equals", "NO_EQUALS_" + secret},
		{"bad_name_digit", "1BAD=" + secret},
		{"bad_name_export", "export FOO=" + secret},
		{"empty_name", "=" + secret},
		{"unterminated_double", `FOO="` + secret},
		{"unterminated_single", `FOO='` + secret},
		{"mismatched_quotes", `FOO="` + secret + `'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEnvFile([]byte(tc.line + "\n"))
			if err == nil {
				t.Fatal("want error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaked secret: %q", err.Error())
			}
			ps := Problems(err)
			if len(ps) != 1 || ps[0].Code != CodeEnvMalformed {
				t.Errorf("Problems = %#v, want single %s", ps, CodeEnvMalformed)
			}
			if strings.Contains(ps[0].Message, secret) {
				t.Errorf("problem message leaked secret: %q", ps[0].Message)
			}
		})
	}
}

func TestLoadEnvFileMissingIsReadFailed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.env")
	_, err := LoadEnvFile(missing)
	if err == nil {
		t.Fatal("want error")
	}
	ps := Problems(err)
	if len(ps) != 1 || ps[0].Code != CodeReadFailed {
		t.Fatalf("Problems = %#v, want %s", ps, CodeReadFailed)
	}
}

func TestEnvFileOverlayDoesNotMutateProcessEnv(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "freesbc.env")
	if err := os.WriteFile(envPath, []byte("TEST_ENVFILE_PUB=203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := "public: { ip: \"${TEST_ENVFILE_PUB}\" }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"

	vars, err := LoadEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseWithEnv([]byte(src), LookupWithEnv(vars, os.LookupEnv))
	if err != nil {
		t.Fatalf("ParseWithEnv: %v", err)
	}
	if cfg.Public.IP != "203.0.113.7" {
		t.Errorf("Public.IP = %q, want 203.0.113.7", cfg.Public.IP)
	}
	if _, exists := os.LookupEnv("TEST_ENVFILE_PUB"); exists {
		t.Error("TEST_ENVFILE_PUB leaked into process environment")
	}
}

// EnvRedactor hides a value in the spellings a process writes it in.
func TestEnvRedactorSpellings(t *testing.T) {
	const file = "public: { ip: \"${V}\" }\n"
	for _, tc := range []struct{ value, text, want string }{
		{"Sip.Example.COM.:5061", "lookup _sip._udp.sip.example.com: no such host", "lookup _sip._udp.${V}: no such host"},
		{"Sip.Example.COM.:5061", "dial SIP.EXAMPLE.COM.:5061", "dial ${V}"},
		{"2001:DB8::0001", "[2001:db8::1]:5060 refused", "[${V}]:5060 refused"},
		{"[2001:DB8::0001]:5060", "from 2001:db8::1", "from ${V}"},
		{"::ffff:192.0.2.9", "from 192.0.2.9", "from ${V}"},
		{"2001:DB8::5/64", "covers 2001:db8::/64", "covers ${V}"},
		{`C:\certs`, `open "C:\\certs": denied`, `open "${V}": denied`},
		{"", "nothing to hide", "nothing to hide"},
		{" \tsip.example.com:5061 ", "lookup sip.example.com", "lookup ${V}"},
		{"S\u0130P.example.com", "dial S\u0130P.example.com", "dial ${V}"},
		{"S\u0130P.example.com", "lookup sip.example.com", "lookup ${V}"},
	} {
		redact, ok := EnvRedactor([]byte(file), func(string) (string, bool) { return tc.value, true })
		if !ok {
			t.Fatalf("%q: not ok", tc.value)
		}
		if got := redact(tc.text); got != tc.want {
			t.Errorf("%q: redact(%q) = %q, want %q", tc.value, tc.text, got, tc.want)
		}
	}
	for file, ok := range map[string]bool{
		"nosuchkey: 1\n":                              true,
		"nosuchkey: \"${V}\"\n":                       false,
		"public: { ip: \"${UNSET_IN_THIS_TEST}\" }\n": false,
	} {
		if _, got := EnvRedactor([]byte(file), func(string) (string, bool) { return "", false }); got != ok {
			t.Errorf("%q: ok = %v, want %v", file, got, ok)
		}
	}
}
