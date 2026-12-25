package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/app"
)

type jsonEnvelope struct {
	OK       bool            `json:"ok"`
	Command  string          `json:"command"`
	Exit     int             `json:"exit"`
	Result   json.RawMessage `json:"result"`
	Warnings []app.Warning   `json:"warnings"`
	Errors   []app.Error     `json:"errors"`
}

// parseJSONLine verifies that out is exactly one line of compact JSON and
// unmarshals it into jsonEnvelope.
func parseJSONLine(t *testing.T, out string) jsonEnvelope {
	t.Helper()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("JSON stdout missing trailing newline: %q", out)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("JSON stdout must be exactly one line, got %d lines:\n%s", strings.Count(out, "\n"), out)
	}
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("json.Unmarshal failed: %v\nraw: %s", err, out)
	}
	// Also verify no null fields for omitted optional keys in raw object.
	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("raw unmarshal failed: %v", err)
	}
	for k, v := range raw {
		if v == nil {
			t.Errorf("envelope key %q is null; missing values must be omitted", k)
		}
	}
	return env
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	return runCLIWithStdin(strings.NewReader(""), args...)
}

func runCLIWithStdin(in io.Reader, args ...string) (code int, stdout, stderr string) {
	var outb, errb bytes.Buffer
	code = dispatch(args, in, &outb, &errb)
	return code, outb.String(), errb.String()
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeTestCert(t *testing.T, dir, cn string, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{cn + ".example.test"},
		IPAddresses:  []net.IP{net.IPv4(192, 0, 2, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, cn+".pem")
	keyPath = filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestCheckJSONValid(t *testing.T) {
	dir := t.TempDir()
	plain := writeFile(t, dir, "plain.yaml", `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
`)
	code, out, _ := runCLI("check", "-c", plain, "--json")
	if code != 0 {
		t.Fatalf("exit %d, stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if !env.OK || env.Command != "check" || env.Exit != 0 || len(env.Errors) != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	var res map[string]any
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res["path"] != plain {
		t.Errorf("path = %v, want %q", res["path"], plain)
	}
	nf, ok := res["nat_forwards"].([]any)
	if !ok || len(nf) != 0 {
		t.Errorf("nat_forwards = %#v, want empty list []", res["nat_forwards"])
	}
	if _, has := res["findings"]; has {
		t.Errorf("plain check must not include findings: %s", env.Result)
	}

	// NAT mode populates nat_forwards.
	nat := writeFile(t, dir, "nat.yaml", `public: { ip: 203.0.113.7, bind: 172.31.5.10 }
private: { ip: 10.77.0.2 }
rtp: 20000-20099
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
  advertise: { udp: 15060 }
`)
	code, out, _ = runCLI("check", "-c", nat, "--json")
	if code != 0 {
		t.Fatalf("nat exit %d, stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	var natRes checkJSONResult
	if err := json.Unmarshal(env.Result, &natRes); err != nil {
		t.Fatal(err)
	}
	if len(natRes.NATForwards) != 2 {
		t.Fatalf("got %d nat_forwards, want 2: %+v", len(natRes.NATForwards), natRes.NATForwards)
	}
	if natRes.NATForwards[0].Proto != "udp" || natRes.NATForwards[0].Ports != "15060" || natRes.NATForwards[0].To != 5060 {
		t.Errorf("unexpected first forward: %+v", natRes.NATForwards[0])
	}
}

func TestCheckJSONDeployFindingsAndCerts(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCert(t, dir, "edge", time.Now().Add(15*24*time.Hour))
	good := writeFile(t, dir, "good.yaml", fmt.Sprintf(`public: { ip: 127.0.0.1 }
private: { ip: 192.0.2.250 }
rtp: 10010-10029
tls: { cert: %q, key: %q }
edge:
  switch: [127.0.0.1:5062]
  listen: { udp: 5060, tls: 5061 }
`, cert, key))

	code, out, _ := runCLI("check", "-c", good, "--deploy", "--json")
	if code != 0 {
		t.Fatalf("exit %d, stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if !env.OK || env.Command != "check" || env.Exit != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	var res checkDeployJSONResult
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Certificates) != 1 || res.Certificates[0].Subject != "CN=edge" || res.Certificates[0].Issuer != "CN=edge" || len(res.Certificates[0].SANs) != 2 {
		t.Fatalf("unexpected certificates: %+v", res.Certificates)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected deploy findings, got none")
	}

	// Failed finding (--local-addresses on non-local 192.0.2.250) -> exit 1 with check_failed.
	code, out, _ = runCLI("check", "-c", good, "--deploy", "--local-addresses", "--json")
	if code != 1 {
		t.Fatalf("local-addresses exit %d, want 1; stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeCheckFailed || env.Errors[0].Key != "private.ip" {
		t.Fatalf("unexpected error envelope: %+v", env)
	}
	if strings.HasPrefix(env.Errors[0].Message, "proxy:") || strings.HasPrefix(env.Errors[0].Message, "private.ip") {
		t.Errorf("local-addresses JSON error repeats prefix/key: %q", env.Errors[0].Message)
	}
}

func TestCheckJSONUnknownKey(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "unknown.yaml", `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
bogus_key: 1
`)
	code, out, _ := runCLI("check", "-c", p, "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Command != "check" || env.Exit != 1 || len(env.Errors) != 1 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	e := env.Errors[0]
	if e.Code != app.CodeUnknownKey || e.Line != 6 || e.Column != 1 || !strings.Contains(e.Message, "bogus_key") {
		t.Fatalf("unexpected error entry: %+v", e)
	}
}

func TestCheckCarrierEntryErrors(t *testing.T) {
	posRe := regexp.MustCompile(`\[\d+:\d+\]`)
	const base = "public: { ip: 203.0.113.7 }\n" +
		"private: { ip: 10.77.0.2 }\n" +
		"edge:\n" +
		"  switch: [10.77.0.10:5060]\n" +
		"  listen: { udp: 5060 }\n" +
		"  carriers:\n" +
		"    first: sip.example.com\n"

	cases := []struct {
		name    string
		tail    string
		key     string
		line    int
		wantMsg string
	}{
		{"unknown field", "    second:\n      host: sip.example.net\n      prot: tcp\n", "edge.carriers.second", 10, `unknown field "prot"`},
		{"wrong type", "    second:\n      host: sip.example.net\n      transport: [1]\n", "edge.carriers.second.transport", 10, "want a string"},
		{"sequence entry", "    second: [1, 2]\n", "edge.carriers.second", 8, `want "host[:port]" or a mapping`},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, dir, strings.ReplaceAll(tc.name, " ", "_")+".yaml", base+tc.tail)

			code, _, errOut := runCLI("check", "-c", p)
			if code != 1 {
				t.Fatalf("text exit %d, want 1; stderr=%s", code, errOut)
			}
			wantText := fmt.Sprintf("line %d: %s:", tc.line, tc.key)
			if !strings.Contains(errOut, wantText) || !strings.Contains(errOut, tc.wantMsg) {
				t.Errorf("text stderr = %q, want %q and %q", errOut, wantText, tc.wantMsg)
			}
			if posRe.MatchString(errOut) {
				t.Errorf("text stderr contains relative position: %q", errOut)
			}

			code, out, _ := runCLI("check", "-c", p, "--json")
			if code != 1 {
				t.Fatalf("json exit %d, want 1; stdout=%s", code, out)
			}
			env := parseJSONLine(t, out)
			if env.OK || env.Command != "check" || env.Exit != 1 || len(env.Errors) != 1 {
				t.Fatalf("unexpected envelope: %+v", env)
			}
			e := env.Errors[0]
			if e.Code != app.CodeInvalidConfig || e.Key != tc.key || e.Line != tc.line || e.Column != 0 || !strings.Contains(e.Message, tc.wantMsg) {
				t.Errorf("got %+v, want code=%q key=%q line=%d col=0 msg containing %q", e, app.CodeInvalidConfig, tc.key, tc.line, tc.wantMsg)
			}
			if posRe.MatchString(e.Message) {
				t.Errorf("json message contains relative position: %q", e.Message)
			}
		})
	}
}

func TestCheckJSONTwoValidationProblems(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "invalid.yaml", `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [fs.example.com:5060]
  listen: { wss: 443 }
`)
	code, out, _ := runCLI("check", "-c", p, "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Command != "check" || env.Exit != 1 || len(env.Errors) != 2 {
		t.Fatalf("want 2 errors, got: %+v", env)
	}
	if env.Errors[0].Code != app.CodeInvalidConfig || env.Errors[0].Key != "tls" {
		t.Errorf("errors[0] = %+v, want invalid_config with key tls", env.Errors[0])
	}
	if env.Errors[1].Code != app.CodeInvalidConfig || env.Errors[1].Key != "edge.switch[0]" {
		t.Errorf("errors[1] = %+v, want invalid_config with key edge.switch[0]", env.Errors[1])
	}
}

func TestCheckJSONEnvUndefinedHintAndEnvFile(t *testing.T) {
	dir := t.TempDir()
	const secretVal = "203.0.113.99"
	p := writeFile(t, dir, "env.yaml", `public: { ip: "${CLI_JSON_TEST_PUB_IP}" }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
`)
	code, out, _ := runCLI("check", "-c", p, "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Errors[0].Code != app.CodeEnvUndefined || !strings.Contains(env.Errors[0].Hint, "--env-file") {
		t.Fatalf("want env_undefined with --env-file hint, got: %+v", env.Errors[0])
	}

	// When --env-file was already passed and the variable is still unset,
	// the hint states it is set in neither that file nor the environment.
	otherEnvFile := writeFile(t, dir, "other.env", "OTHER_VAR=1\n")
	code, out, _ = runCLI("check", "-c", p, "--env-file", otherEnvFile, "--json")
	if code != 1 {
		t.Fatalf("with other --env-file exit %d, want 1; stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeEnvUndefined {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	wantHint := "variable is set in neither " + otherEnvFile + " nor the environment"
	if env.Errors[0].Hint != wantHint {
		t.Fatalf("hint = %q, want %q", env.Errors[0].Hint, wantHint)
	}

	// Same file passes with --env-file, and the value is never exported via os.Setenv.
	envFile := writeFile(t, dir, "freesbc.env", "# comment\n; another\nCLI_JSON_TEST_PUB_IP=\""+secretVal+"\"\n")
	code, out, _ = runCLI("check", "-c", p, "--env-file", envFile, "--json")
	if code != 0 {
		t.Fatalf("with --env-file exit %d, want 0; stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	if !env.OK || env.Exit != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if strings.Contains(out, secretVal) {
		t.Errorf("JSON output leaked env-file value: %s", out)
	}
	if _, exists := os.LookupEnv("CLI_JSON_TEST_PUB_IP"); exists {
		t.Error("--env-file leaked variable into process environment")
	}

	// Malformed env file returns env_malformed and does not print any secret value.
	badEnv := writeFile(t, dir, "bad.env", "NOT_A_PAIR_SUPER_SECRET_XYZ\n")
	code, out, _ = runCLI("check", "-c", p, "--env-file", badEnv, "--json")
	if code != 1 {
		t.Fatalf("malformed env-file exit %d, want 1; stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeEnvMalformed {
		t.Fatalf("unexpected malformed env-file envelope: %+v", env)
	}
	if strings.Contains(out, "SUPER_SECRET_XYZ") {
		t.Errorf("malformed env-file error leaked line content: %s", out)
	}
}

func TestCheckJSONMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	code, out, _ := runCLI("check", "-c", missing, "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Command != "check" || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeReadFailed {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestCheckJSONSyntaxErrorAfterPasswordHashNoLeak(t *testing.T) {
	const hash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	dir := t.TempDir()
	p := writeFile(t, dir, "secret.yaml", `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
admin:
  listen: 127.0.0.1:8080
  password_hash: "`+hash+`"
  broken: [1, 2
`)
	code, out, _ := runCLI("check", "-c", p, "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%s", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeYAMLSyntax {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if strings.Contains(out, hash) || strings.Contains(out, "$2a$10$") {
		t.Fatalf("JSON output leaked password_hash: %s", out)
	}

	// Malformed ${...} containing a bcrypt hash must also never leak it into JSON.
	p2 := writeFile(t, dir, "malformed-secret.yaml", `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
admin:
  listen: 127.0.0.1:8080
  password_hash: "${H:-`+hash+`}"
`)
	code, out, _ = runCLI("check", "-c", p2, "--json")
	if code != 1 {
		t.Fatalf("malformed env exit %d, want 1; stdout=%s", code, out)
	}
	env = parseJSONLine(t, out)
	if env.OK || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeEnvMalformed || env.Errors[0].Key != "admin.password_hash" {
		t.Fatalf("unexpected malformed envelope: %+v", env)
	}
	if strings.Contains(out, hash) || strings.Contains(out, "$2a$10$") {
		t.Fatalf("env_malformed JSON output leaked password_hash: %s", out)
	}
}

func TestHelpUnderJSONEmitsEnvelope(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantCmd string
	}{
		{"check_json_h", []string{"check", "--json", "-h"}, "check"},
		{"init_json_help", []string{"init", "--json", "--help"}, "init"},
		{"version_json_h", []string{"version", "--json", "-h"}, "version"},
		{"top_help_json", []string{"--help", "--json"}, "freesbc"},
		{"top_help_word_json", []string{"help", "--json"}, "freesbc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(tc.args...)
			if code != 0 {
				t.Fatalf("exit %d, want 0; stdout=%q stderr=%q", code, out, errOut)
			}
			env := parseJSONLine(t, out)
			if !env.OK || env.Command != tc.wantCmd || env.Exit != 0 {
				t.Fatalf("unexpected envelope: %+v", env)
			}
			var res helpJSONResult
			if err := json.Unmarshal(env.Result, &res); err != nil {
				t.Fatal(err)
			}
			if res.Usage == "" {
				t.Errorf("expected non-empty usage in JSON result: %s", out)
			}
		})
	}
}

func TestFlagErrorsUnderJSON(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantCmd string
	}{
		{"unknown_flag_before_json", []string{"check", "--bogus", "--json"}, "check"},
		{"unknown_flag_after_json", []string{"check", "--json", "--bogus"}, "check"},
		{"positional_before_json", []string{"check", "other.yaml", "--json"}, "check"},
		{"local_addresses_without_deploy", []string{"check", "--local-addresses", "--json"}, "check"},
		{"version_with_c_and_json", []string{"version", "-c", "x.yaml", "--json"}, "version"},
		{"version_positional_and_json", []string{"version", "extra", "--json"}, "version"},
		{"init_bad_udp_port", []string{"init", "--udp-port", "abc", "--json"}, "init"},
		{"unknown_command_with_json", []string{"nosuchcmd", "--json"}, "freesbc"},
		{"secret_as_command", []string{testHash, "--json"}, "freesbc"},
		{"secret_as_flag", []string{"--" + testHash, "--json"}, "freesbc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(tc.args...)
			if code != 2 {
				t.Fatalf("exit %d, want 2; stdout=%q stderr=%q", code, out, errOut)
			}
			env := parseJSONLine(t, out)
			if env.OK || env.Command != tc.wantCmd || env.Exit != 2 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeUsage {
				t.Fatalf("unexpected envelope: %+v", env)
			}
			if errOut != "" {
				t.Errorf("flag error under --json wrote to stderr: %q", errOut)
			}
			if strings.Contains(out, testHash[7:]) {
				t.Errorf("the error repeats the secret: %s", out)
			}
		})
	}
}

func TestServiceNamesPointAtSystemctl(t *testing.T) {
	for _, name := range []string{"start", "stop", "restart"} {
		t.Run(name, func(t *testing.T) {
			code, out, text := runCLI(name)
			if code != ExitUsage || out != "" {
				t.Fatalf("exit %d, want 2; stdout=%q", code, out)
			}
			code, out, errOut := runCLI(name, "--json")
			if code != ExitUsage || errOut != "" {
				t.Fatalf("--json: exit %d, want 2; stderr=%q", code, errOut)
			}
			env := parseJSONLine(t, out)
			if env.OK || env.Command != "freesbc" || env.Exit != ExitUsage || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeUsage {
				t.Fatalf("unexpected envelope: %+v", env)
			}
			e := env.Errors[0]
			if !strings.Contains(e.Message, "no "+name+" command") {
				t.Errorf("message = %q", e.Message)
			}
			service, without, ok := strings.Cut(e.Hint, "only on a host without a freesbc service:")
			if !ok || !strings.HasPrefix(service, "systemctl "+name+" freesbc") || !strings.Contains(without, "freesbc run") {
				t.Errorf("hint = %q", e.Hint)
			}
			if strings.Contains(e.Message+service, "freesbc run") {
				t.Errorf("freesbc run is named without its condition: %q, %q", e.Message, e.Hint)
			}
			if got := strings.Contains(service, "ends the calls in progress"); got != (name != "start") {
				t.Errorf("hint says that calls end: %v: %q", got, e.Hint)
			}
			// The whole text, so no usage page either.
			if want := "freesbc: " + e.Message + "\n  hint: " + e.Hint + "\n"; text != want {
				t.Errorf("text = %q, want %q", text, want)
			}

			for _, rest := range [][]string{{"-c", testHash}, {"-h"}, {"--help"}, {"now"}, {testHash}, {"--", "--json"}} {
				if code, o, got := runCLI(append([]string{name}, rest...)...); code != ExitUsage || o != "" || got != text {
					t.Errorf("%s %q: exit %d, stdout=%q stderr=%q", name, rest, code, o, got)
				}
				if rest[0] == "--" {
					continue
				}
				if code, got, _ := runCLI(append([]string{name, "--json"}, rest...)...); code != ExitUsage || got != out {
					t.Errorf("%s --json %q: exit %d, stdout=%q", name, rest, code, got)
				}
			}
		})
	}
}

func TestUnknownCommandInText(t *testing.T) {
	const (
		unknown = "freesbc: unknown command: freesbc --help lists the commands\n\n"
		missing = "freesbc: missing command: it comes before every flag\n\n"
	)
	// Each output is compared whole, so an argument that is repeated fails.
	for _, tc := range []struct {
		name   string
		args   []string
		before string
	}{
		{"unknown", []string{"nosuchcmd"}, unknown},
		{"secret_as_command", []string{testHash}, unknown},
		{"secret_as_argument", []string{"nosuchcmd", testHash}, unknown},
		{"service_name_in_capitals", []string{"START"}, unknown},
		{"leading_flag", []string{"-c", "x.yaml", "start"}, missing},
		{"secret_as_flag", []string{"--" + testHash}, missing},
		{"no_arguments", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(tc.args...)
			if code != ExitUsage || out != "" {
				t.Fatalf("exit %d, want 2; stdout=%q", code, out)
			}
			if want := tc.before + buildUsage(); errOut != want {
				t.Errorf("stderr = %q, want %q", errOut, want)
			}
		})
	}
}

// failingReader fails the test if Read is ever called.
type failingReader struct{ t *testing.T }

func (f failingReader) Read([]byte) (int, error) {
	f.t.Error("stdin.Read was called despite --non-interactive")
	return 0, io.EOF
}

func TestInitNonInteractiveDryRunAndFileExists(t *testing.T) {
	origTerm := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { stdinIsTerminal = origTerm })

	t.Setenv("FREESBC_SWITCH", "")
	t.Setenv("FREESBC_PRIVATE_IP", "")
	t.Setenv("FREESBC_PUBLIC_IP", "")
	t.Setenv("FREESBC_PUBLIC_BIND", "")
	t.Setenv("FREESBC_UDP_PORT", "")
	t.Setenv("FREESBC_RTP", "")

	t.Run("non_interactive_missing_switch_reads_nothing", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "freesbc.yaml")
		code, out, errOut := runCLIWithStdin(failingReader{t}, "init", "-c", p, "--non-interactive", "--no-public-lookup")
		if code != 1 {
			t.Fatalf("exit %d, want 1; stdout=%q stderr=%q", code, out, errOut)
		}
		if out != "" {
			t.Errorf("expected no prompts on stdout, got %q", out)
		}
		if !strings.Contains(errOut, "--switch") {
			t.Errorf("expected missing switch error on stderr, got %q", errOut)
		}
	})

	t.Run("json_implies_non_interactive_reads_nothing", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "freesbc.yaml")
		code, out, _ := runCLIWithStdin(failingReader{t}, "init", "-c", p, "--json", "--no-public-lookup")
		if code != 1 {
			t.Fatalf("exit %d, want 1; stdout=%s", code, out)
		}
		env := parseJSONLine(t, out)
		if env.OK || env.Command != "init" || env.Exit != 1 || len(env.Errors) != 1 {
			t.Fatalf("unexpected envelope: %+v", env)
		}
	})

	t.Run("dry_run_text_leaves_no_file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "freesbc.yaml")
		code, out, errOut := runCLIWithStdin(failingReader{t},
			"init", "-c", p, "--non-interactive", "--dry-run", "--no-public-lookup",
			"--switch", "10.77.0.10:5060", "--private-ip", "10.77.0.2", "--public-ip", "203.0.113.7",
		)
		if code != 0 {
			t.Fatalf("exit %d, stdout=%q stderr=%q", code, out, errOut)
		}
		if !strings.Contains(out, "public:\n  ip: 203.0.113.7") || !strings.Contains(out, "10.77.0.10:5060") {
			t.Errorf("dry-run stdout missing expected YAML:\n%s", out)
		}
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("dry-run left file %s on disk", p)
		}
	})

	t.Run("dry_run_json_leaves_no_file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "freesbc.yaml")
		code, out, _ := runCLIWithStdin(failingReader{t},
			"init", "-c", p, "--dry-run", "--json", "--no-public-lookup",
			"--switch", "10.77.0.10:5060", "--private-ip", "10.77.0.2",
			"--public-ip", "203.0.113.7", "--public-bind", "172.31.5.10",
		)
		if code != 0 {
			t.Fatalf("exit %d, stdout=%s", code, out)
		}
		env := parseJSONLine(t, out)
		if !env.OK || env.Command != "init" || env.Exit != 0 {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		var res app.InitResult
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatal(err)
		}
		if res.Path != p || res.Written || !strings.Contains(res.YAML, "bind: 172.31.5.10") || len(res.NATForwards) != 2 {
			t.Fatalf("unexpected init dry-run result: %+v", res)
		}
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("dry-run left file %s on disk", p)
		}
	})

	t.Run("init_json_writes_and_existing_file_is_file_exists", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "freesbc.yaml")
		args := []string{
			"init", "-c", p, "--json", "--no-public-lookup",
			"--switch", "10.77.0.10:5060", "--private-ip", "10.77.0.2",
			"--public-ip", "203.0.113.7", "--public-bind", "203.0.113.7",
		}
		code, out, _ := runCLIWithStdin(failingReader{t}, args...)
		if code != 0 {
			t.Fatalf("first init exit %d, stdout=%s", code, out)
		}
		env := parseJSONLine(t, out)
		var res app.InitResult
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatal(err)
		}
		if res.Path != p || !res.Written || res.YAML != "" || res.NATForwards == nil || len(res.NATForwards) != 0 {
			t.Fatalf("unexpected init result: %+v", res)
		}

		// Second init on the existing file returns exit 1 with file_exists.
		code, out, _ = runCLIWithStdin(failingReader{t}, args...)
		if code != 1 {
			t.Fatalf("second init exit %d, want 1; stdout=%s", code, out)
		}
		env = parseJSONLine(t, out)
		if env.OK || env.Command != "init" || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeFileExists {
			t.Fatalf("unexpected file_exists envelope: %+v", env)
		}

		// init --dry-run on an existing file previews without overwriting it.
		origBytes, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		dryArgs := append(append([]string{}, args...), "--dry-run")
		code, out, _ = runCLIWithStdin(failingReader{t}, dryArgs...)
		if code != 0 {
			t.Fatalf("dry-run on existing file exit %d, want 0; stdout=%s", code, out)
		}
		env = parseJSONLine(t, out)
		var dryRes app.InitResult
		if err := json.Unmarshal(env.Result, &dryRes); err != nil {
			t.Fatal(err)
		}
		if !env.OK || dryRes.Written || dryRes.YAML == "" {
			t.Fatalf("unexpected dry-run result on existing file: %+v", dryRes)
		}
		if afterBytes, _ := os.ReadFile(p); !bytes.Equal(origBytes, afterBytes) {
			t.Error("dry-run modified existing file")
		}
	})
}

func TestVersionJSON(t *testing.T) {
	code, out, errOut := runCLI("version", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d stdout=%q stderr=%q", code, out, errOut)
	}
	env := parseJSONLine(t, out)
	if !env.OK || env.Command != "version" || env.Exit != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	var res versionJSONResult
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.Version != version || res.Go != runtime.Version() || res.OS != runtime.GOOS || res.Arch != runtime.GOARCH {
		t.Fatalf("unexpected version result: %+v", res)
	}

	// Text format unchanged.
	code, out, errOut = runCLI("version")
	if code != 0 || errOut != "" || out != versionLine()+"\n" {
		t.Fatalf("text version: exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCommandsWithoutJSONRejectItInText(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--json"},
		{"skill", "--json"},
		{"hash-password", "--json"},
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if out != "" {
			t.Errorf("%q: expected empty stdout (text error only), got %q", args, out)
		}
		if errOut == "" || strings.HasPrefix(strings.TrimSpace(errOut), "{") {
			t.Errorf("%q: expected text usage error on stderr, got %q", args, errOut)
		}
	}
}

func TestUnlistedCodeMapsToFailed(t *testing.T) {
	if got := exitCodeFor("not_in_table"); got != ExitFailed {
		t.Errorf("exitCodeFor(unlisted) = %d, want %d", got, ExitFailed)
	}
	var out bytes.Buffer
	w := &cliWriter{command: "test", json: true, stdout: &out, stderr: io.Discard}
	exit := w.fail([]app.Error{{Code: "brand_new_code", Message: "boom"}}, nil, nil, nil)
	if exit != ExitFailed {
		t.Errorf("exit = %d, want %d", exit, ExitFailed)
	}
	env := parseJSONLine(t, out.String())
	if env.Exit != ExitFailed || len(env.Errors) != 1 || env.Errors[0].Code != "brand_new_code" {
		t.Errorf("unexpected envelope: %+v", env)
	}
}

func TestUnencodableResultIsAnError(t *testing.T) {
	var out bytes.Buffer
	w := &cliWriter{command: "test", json: true, stdout: &out, stderr: io.Discard}
	for name, emit := range map[string]func() int{
		"ok":   func() int { return w.ok(math.NaN(), nil, nil) },
		"fail": func() int { return w.fail([]app.Error{{Code: app.CodeRisk}}, math.NaN(), nil, nil) },
	} {
		out.Reset()
		exit := emit()
		env := parseJSONLine(t, out.String())
		if exit != ExitFailed || env.OK || env.Exit != ExitFailed || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeFailed {
			t.Errorf("%s: exit %d, envelope %+v", name, exit, env)
		}
	}
	if _, err := valueText(math.NaN()); err == nil {
		t.Error("valueText: no error")
	}
}

func TestUsageTextMatchesExistingCommands(t *testing.T) {
	const want = `FreeSBC — SIP/WebRTC edge session border controller

Usage:
  freesbc run   [-c freesbc.yaml]   start the SBC
        [--control-socket PATH|off]   local control socket path, or off to disable
  freesbc check [-c freesbc.yaml]   validate a config file and exit
        [--deploy [--local-addresses]]   also open the TLS files run opens and report each
        certificate; --local-addresses checks public.bind and private.ip are on this host
        and warns about a switch that is not reached from private.ip
  freesbc init  [-c freesbc.yaml]   write a minimal config with detected addresses
        [--switch IP[:port]] [--private-ip IP] [--public-ip IP] [--public-bind IP]
        [--udp-port N] [--rtp FIRST-LAST] [--no-public-lookup]   (env: FREESBC_SWITCH,
        FREESBC_PRIVATE_IP, FREESBC_PUBLIC_IP, FREESBC_PUBLIC_BIND, FREESBC_UDP_PORT, FREESBC_RTP)
  freesbc carrier list [-c freesbc.yaml]   print the carriers of the config file
  freesbc carrier get NAME [-c freesbc.yaml]
  freesbc carrier add|set NAME --host HOST[:PORT] [--transport udp|tcp|tls] [--srtp off|optional|required]
        [--ca-file F] [--client-cert F --client-key F] [-c freesbc.yaml] [--dry-run]
        [--confirm-risk CODE[,CODE]]   create a carrier, or make it exactly this
  freesbc carrier update NAME [the same flags] [--no-ca-file] [--no-client-cert]
        change only the fields named
  freesbc carrier delete NAME [-c freesbc.yaml] [--if-exists] [--dry-run]
  freesbc carrier source list [-c freesbc.yaml]
  freesbc carrier source add|set|delete PREFIX... [-c freesbc.yaml] [--dry-run]
        [--confirm-risk CODE[,CODE]]   extra inbound carrier IPs/CIDRs (delete: [--if-exists])
  freesbc config get KEY [-c freesbc.yaml]   print one key of the config file, or its default
  freesbc config set KEY=VALUE... [-c freesbc.yaml] [--dry-run] [--confirm-risk CODE[,CODE]]
        change keys: the result is validated, then replaces the file atomically
        (KEY=- reads the value from one line of stdin)
  freesbc config unset KEY... [-c freesbc.yaml] [--if-exists] [--dry-run]
        [--confirm-risk CODE[,CODE]]   remove keys or sections the same way
        every command that edits the file also takes --apply [--apply-timeout DURATION] [--socket PATH] [--timeout DURATION]:
        exit 0 only when the running process has loaded the change and none of it waits for a restart
  freesbc switch list [-c freesbc.yaml]   print the switch nodes of the config file
  freesbc switch get IP:PORT [-c freesbc.yaml]
  freesbc switch add|set IP:PORT... [-c freesbc.yaml] [--dry-run] [--confirm-risk CODE[,CODE]]
        add nodes to the pool, or make it exactly these nodes
  freesbc switch delete IP:PORT... [-c freesbc.yaml] [--if-exists] [--dry-run]
        [--confirm-risk CODE[,CODE]]
  freesbc switch drain|undrain IP:PORT... [-c freesbc.yaml] [--dry-run]
        [--confirm-risk CODE[,CODE]]   take nodes out of service for maintenance, or bring them back
  freesbc switch update [--add-node IP:PORT]... [--remove-node IP:PORT]...
        [--drain-node IP:PORT]... [--undrain-node IP:PORT]...
        [--carrier-port N | --no-carrier-port] [-c freesbc.yaml] [--dry-run]
        [--confirm-risk CODE[,CODE]]   several changes in one edit, such as a node swap
  freesbc status [-c freesbc.yaml] [--wait DURATION]
        is the running process ready, in sync with the file, draining, healthy
  freesbc reload [-c freesbc.yaml] [--wait DURATION]
        load the file again in the running process, carrier certificates included
  freesbc drain [status|on|off] [-c freesbc.yaml]   refuse new carrier calls, or stop refusing
        [--wait DURATION]   with on: wait until no call is active
        status, reload and drain also take [--socket PATH] [--timeout DURATION]
  freesbc calls [-c freesbc.yaml] [--limit N]           confirmed calls, longest first
  freesbc registrations [-c freesbc.yaml] [--limit N]   client bindings
  freesbc bans [-c freesbc.yaml] [--limit N]            shield bans, newest first
        these three print 20 entries without --limit, and also take
        [--socket PATH] [--timeout DURATION]
  freesbc diag [-c freesbc.yaml] [--env-file FILE] [--socket PATH] [--timeout DURATION]
        what is wrong: one bounded report of the file, the host and the running process
  freesbc version                   print the version and exit
  freesbc hash-password             print a bcrypt hash for admin.password_hash
                                    (prompts on a terminal, else reads one line of stdin)
  freesbc skill                     print the SKILL.md for a coding agent operating this build
`
	if got := buildUsage(); got != want {
		t.Fatalf("buildUsage() mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestCodeTableMatchesDocsCLI(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "cli.md"))
	if err != nil {
		t.Fatalf("read docs/cli.md: %v", err)
	}
	docTable := parseDocsErrorCodeTable(t, string(data))

	// Every code defined in epic #413 section 3 must be present.
	epicCodes := map[string]int{
		"read_failed":         1,
		"yaml_syntax":         1,
		"unknown_key":         1,
		"env_undefined":       1,
		"env_malformed":       1,
		"invalid_config":      1,
		"unsupported_yaml":    1,
		"write_failed":        1,
		"file_exists":         1,
		"check_failed":        1,
		"failed":              1,
		"usage":               2,
		"already_exists":      3,
		"not_found":           3,
		"file_changed":        3,
		"lock_timeout":        3,
		"risk":                4,
		"apply_needs_restart": 4,
		"not_running":         5,
		"no_response":         5,
		"permission_denied":   5,
		"instance_mismatch":   5,
		"reload_failed":       6,
		"not_in_sync":         6,
		"wait_timeout":        6,
	}
	for code, wantExit := range epicCodes {
		if got, ok := codeExitTable[code]; !ok || got != wantExit {
			t.Errorf("codeExitTable[%q] = (%d, %v), want (%d, true)", code, got, ok, wantExit)
		}
		if got, ok := docTable[code]; !ok || got != wantExit {
			t.Errorf("docs/cli.md[%q] = (%d, %v), want (%d, true)", code, got, ok, wantExit)
		}
	}
	if len(docTable) != len(codeExitTable) {
		t.Fatalf("docs/cli.md has %d codes, codeExitTable has %d", len(docTable), len(codeExitTable))
	}
	for code, exit := range codeExitTable {
		if docExit, ok := docTable[code]; !ok || docExit != exit {
			t.Errorf("mismatch for %q: binary=%d docs/cli.md=(%d, %v)", code, exit, docExit, ok)
		}
	}
	for code, docExit := range docTable {
		if exit, ok := codeExitTable[code]; !ok || exit != docExit {
			t.Errorf("mismatch for %q: docs/cli.md=%d binary=(%d, %v)", code, docExit, exit, ok)
		}
	}
}

func parseDocsErrorCodeTable(t *testing.T, md string) map[string]int {
	t.Helper()
	_, after, ok := strings.Cut(md, "### Error codes")
	if !ok {
		t.Fatal("docs/cli.md missing '### Error codes' heading")
	}
	// Stop at the next heading.
	if next := strings.Index(after, "\n### "); next >= 0 {
		after = after[:next]
	}
	out := make(map[string]int)
	for _, line := range strings.Split(after, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(strings.Trim(line, "|"), "|")
		if len(cols) != 2 {
			continue
		}
		exitStr := strings.TrimSpace(cols[0])
		if exitStr == "" || exitStr == "Exit" || strings.HasPrefix(exitStr, "-") {
			continue
		}
		var exit int
		if _, err := fmt.Sscanf(exitStr, "%d", &exit); err != nil {
			t.Fatalf("docs/cli.md: bad exit code %q in line %q", exitStr, line)
		}
		// Extract every backticked code token in column 2.
		rest := cols[1]
		for {
			start := strings.IndexByte(rest, '`')
			if start < 0 {
				break
			}
			rest = rest[start+1:]
			end := strings.IndexByte(rest, '`')
			if end < 0 {
				break
			}
			code := rest[:end]
			rest = rest[end+1:]
			if _, dup := out[code]; dup {
				t.Fatalf("docs/cli.md: duplicate error code %q", code)
			}
			out[code] = exit
		}
	}
	if len(out) == 0 {
		t.Fatal("parsed 0 error codes from docs/cli.md")
	}
	return out
}

func TestSplitFlagsAndPosInterleaved(t *testing.T) {
	// Verify flags before and after positional arguments, "--" terminator, and "-" arg.
	ctx := &cliCtx{Command: "test", AllowJSON: true, JSON: true, Stdout: io.Discard, Stderr: io.Discard}
	fs := ctx.newFlagSet()
	cfg := fs.String("c", "freesbc.yaml", "config")
	dry := fs.Bool("dry-run", false, "dry run")
	ctx.Args = []string{"pos1", "-c", "custom.yaml", "pos2", "--dry-run", "--", "--not-a-flag", "-"}
	pos, exit, ok := ctx.parseFlags(fs)
	if !ok || exit != 0 {
		t.Fatalf("parseFlags failed: ok=%v exit=%d", ok, exit)
	}
	if *cfg != "custom.yaml" || !*dry {
		t.Errorf("cfg=%q dry=%v, want custom.yaml, true", *cfg, *dry)
	}
	wantPos := []string{"pos1", "pos2", "--not-a-flag", "-"}
	if strings.Join(pos, "|") != strings.Join(wantPos, "|") {
		t.Errorf("pos=%q, want %q", pos, wantPos)
	}
}

func TestFlagValueNamedJSONDoesNotEnableJSONMode(t *testing.T) {
	// `-c --json` uses "--json" as the config path, not as the --json flag.
	code, out, errOut := runCLI("check", "-c", "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%q stderr=%q", code, out, errOut)
	}
	if out != "" {
		t.Errorf("expected empty stdout in text mode, got %q", out)
	}
	if !strings.Contains(errOut, "read config:") {
		t.Errorf("expected read config text error on stderr, got %q", errOut)
	}

	// Passing an actual --json flag after `-c --json` enables JSON mode.
	code, out, _ = runCLI("check", "-c", "--json", "--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout=%q", code, out)
	}
	env := parseJSONLine(t, out)
	if env.OK || env.Command != "check" || env.Exit != 1 || len(env.Errors) != 1 || env.Errors[0].Code != app.CodeReadFailed {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	// Last --json occurrence wins, matching stdlib flag.
	code, out, _ = runCLI("version", "--json=false", "--json")
	if code != 0 {
		t.Fatalf("--json=false --json exit %d, want 0; stdout=%q", code, out)
	}
	env = parseJSONLine(t, out)
	if !env.OK || env.Command != "version" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}
