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

func TestLoadWithEnvOverlayDoesNotMutateProcessEnv(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "freesbc.env")
	if err := os.WriteFile(envPath, []byte("TEST_ENVFILE_PUB=203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "freesbc.yaml")
	src := "public: { ip: \"${TEST_ENVFILE_PUB}\" }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	vars, err := LoadEnvFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadWithEnv(cfgPath, LookupWithEnv(vars, os.LookupEnv))
	if err != nil {
		t.Fatalf("LoadWithEnv: %v", err)
	}
	if cfg.Public.IP != "203.0.113.7" {
		t.Errorf("Public.IP = %q, want 203.0.113.7", cfg.Public.IP)
	}
	if _, exists := os.LookupEnv("TEST_ENVFILE_PUB"); exists {
		t.Error("TEST_ENVFILE_PUB leaked into process environment")
	}
}
