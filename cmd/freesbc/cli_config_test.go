package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

const testHash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

func exampleConfig(t *testing.T) (path, body string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "freesbc.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, t.TempDir(), "freesbc.yaml", string(b)), string(b)
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runJSON runs a command with --json, checks the exit code against the
// envelope and returns the envelope with its result decoded.
func runJSON(t *testing.T, wantExit int, stdin string, args ...string) (jsonEnvelope, map[string]any) {
	t.Helper()
	code, out, _ := runCLIWithStdin(strings.NewReader(stdin), append(args, "--json")...)
	env := parseJSONLine(t, out)
	if code != wantExit || env.Exit != wantExit || env.OK != (wantExit == 0) {
		t.Fatalf("%v: exit %d, want %d: %s", args, code, wantExit, out)
	}
	var res map[string]any
	if env.Result != nil {
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatal(err)
		}
	}
	return env, res
}

func TestConfigSetChangesOneLine(t *testing.T) {
	path, body := exampleConfig(t)
	env, res := runJSON(t, 0, "", "config", "set", "edge.switch_carrier_port=5090", "-c", path)
	if want := strings.Replace(body, "switch_carrier_port: 5080 ", "switch_carrier_port: 5090 ", 1); fileText(t, path) != want {
		t.Error("more than the one line changed")
	}
	if env.Command != "config set" || len(env.Warnings) != 0 || !reflect.DeepEqual(res, map[string]any{
		"changed": true, "written": true, "path": path,
		"set":    map[string]any{"edge.switch_carrier_port": 5090.0},
		"reload": map[string]any{"class": "hot", "keys": []any{}},
	}) {
		t.Errorf("%+v %v", env, res)
	}
	_, res = runJSON(t, 0, "", "config", "set", "edge.switch_carrier_port=5090", "-c", path)
	if res["changed"] != false || res["written"] != false || res["reload"].(map[string]any)["class"] != "none" {
		t.Errorf("second run: %v", res)
	}
}

func TestConfigSetRestartClass(t *testing.T) {
	path, body := exampleConfig(t)
	env, res := runJSON(t, 0, "", "config", "set", "rtp=30000-30999", "edge.srtp=off", "-c", path)
	if got := res["reload"]; !reflect.DeepEqual(got, map[string]any{"class": "restart", "keys": []any{"edge.srtp", "rtp"}}) {
		t.Errorf("reload = %v", got)
	}
	if len(env.Warnings) != 1 || env.Warnings[0].Code != app.WarnRestartPending {
		t.Errorf("warnings = %+v", env.Warnings)
	}
	want := strings.Replace(body, "rtp: 20000-29999", "rtp: 30000-30999", 1)
	if want = strings.Replace(want, "srtp: optional  ", "srtp: off  ", 1); fileText(t, path) != want {
		t.Error("more than the two values changed")
	}
}

func TestConfigSetRepairsInvalidFile(t *testing.T) {
	path, body := exampleConfig(t)
	bad := strings.Replace(body, "ip: 203.0.113.7 ", "ip: 203.0.113 ", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, res := runJSON(t, 0, "", "config", "get", "public.ip", "-c", path); res["value"] != "203.0.113" {
		t.Errorf("get on an invalid file: %v", res)
	}
	env, res := runJSON(t, 0, "", "config", "set", "public.ip=203.0.113.7", "-c", path)
	if res["reload"].(map[string]any)["class"] != "unknown" || len(env.Warnings) != 1 || env.Warnings[0].Code != app.WarnBaseInvalid {
		t.Errorf("%v %+v", res, env.Warnings)
	}
	if fileText(t, path) != body {
		t.Error("the repaired file differs from the original")
	}
}

func TestConfigSetRisk(t *testing.T) {
	saved := config.RiskRules
	t.Cleanup(func() { config.RiskRules = saved })
	config.RiskRules = append(config.RiskRules, config.RiskRule{Code: "test_ban", Check: func(c *config.Config) []config.Risk {
		if c.Shield.Ban.Std().Hours() < 5 {
			return nil
		}
		return []config.Risk{{Subject: "ban", Key: "shield.ban", Message: "a long ban"}}
	}})
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"shield:\n  ban: 1h\n")
	before := fileText(t, path)

	env, res := runJSON(t, 4, "", "config", "set", "shield.ban=9h", "-c", path)
	if e := env.Errors[0]; e.Code != app.CodeRisk || e.Confirm != "test_ban" || e.Key != "shield.ban" || e.Line != 7 || e.Message != "a long ban" {
		t.Errorf("error = %+v", e)
	}
	if res["written"] != false || res["changed"] != true || res["diff"] != "@@ line 7\n-  ban: 1h\n+  ban: 9h\n" {
		t.Errorf("result = %v", res)
	}
	runJSON(t, 2, "", "config", "set", "shield.ban=9h", "--confirm-risk", "nope", "-c", path)
	if fileText(t, path) != before {
		t.Fatal("a refused edit was written")
	}

	env, res = runJSON(t, 0, "", "config", "set", "shield.ban=9h", "--confirm-risk", "test_ban", "-c", path)
	if res["written"] != true || len(env.Warnings) != 1 || env.Warnings[0].Code != "test_ban" || env.Warnings[0].Key != "shield.ban" {
		t.Errorf("%v %+v", res, env.Warnings)
	}
	for _, args := range [][]string{{"shield.ban=9h"}, {"shield.max_sessions=9"}} {
		if env, _ := runJSON(t, 0, "", append([]string{"config", "set", "-c", path}, args...)...); len(env.Warnings) != 0 {
			t.Errorf("%v raised a risk the file already had: %+v", args, env.Warnings)
		}
	}
}

const edgeConfig = `public: { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
`

func TestConfigPasswordHash(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"admin:\n  listen: 127.0.0.1:8080\n  password_hash: \"${OLD_HASH}\"\n")
	before := fileText(t, path)
	t.Setenv("OLD_HASH", testHash)

	for _, args := range [][]string{{"config", "admin.password_hash=hunter2"}, {"admin.password_hash=hunter2"}, {"--password=hunter2"}} {
		for _, mode := range []string{"--json=true", "--json=false"} {
			if code, out, errOut := runCLI(append(args, mode)...); code != 2 || strings.Contains(out+errOut, "hunter2") {
				t.Errorf("%v %s: exit %d, output %s%s", args, mode, code, out, errOut)
			}
		}
	}

	// Every place the hash can be typed on the command line by mistake.
	for _, args := range [][]string{
		{"set", "admin.password_hash=" + testHash},
		{"set", "admin.password_hash", testHash},
		{"set", "admin.password_hash=" + testHash + "${OLD_HASH}"},
		{"get", "admin.password_hash=" + testHash},
		{"get", testHash},
		{"unset", "admin.password_hash=" + testHash},
	} {
		for _, mode := range []string{"--json=true", "--json=false"} {
			code, out, errOut := runCLI(append(append([]string{"config"}, args...), "-c", path, mode)...)
			if code != 2 || strings.Contains(out+errOut, testHash[:12]) {
				t.Errorf("%v %s: exit %d, output %s%s", args, mode, code, out, errOut)
			}
		}
	}

	_, res := runJSON(t, 0, testHash+"\n", "config", "set", "admin.password_hash=-", "--dry-run", "-c", path)
	if res["written"] != false || res["diff"] != "@@ line 8\n-  password_hash: ***\n+  password_hash: ***\n" ||
		!reflect.DeepEqual(res["set"], map[string]any{"admin.password_hash": "***"}) {
		t.Errorf("dry run = %v", res)
	}
	if fileText(t, path) != before {
		t.Fatal("--dry-run wrote the file")
	}
	runJSON(t, 0, testHash+"\r\n", "config", "set", "admin.password_hash=-", "-c", path)
	if want := strings.Replace(before, "${OLD_HASH}", testHash, 1); fileText(t, path) != want {
		t.Errorf("file = %s", fileText(t, path))
	}
	runJSON(t, 0, "", "config", "set", "admin.password_hash=${OLD_HASH}", "-c", path)
	if fileText(t, path) != before {
		t.Error("the ${VAR} reference was not written as given")
	}
	for _, key := range []string{"admin.password_hash", "admin"} {
		code, out, _ := runCLI("config", "get", key, "-c", path, "--json")
		if code != 0 || strings.Contains(out, "OLD_HASH") || !strings.Contains(out, `"***"`) {
			t.Errorf("get %s: %d %s", key, code, out)
		}
	}
	// A value that is no hash is refused without being repeated.
	if code, out, _ := runCLIWithStdin(strings.NewReader("hunter2\n"), "config", "set", "admin.password_hash=-", "-c", path, "--json"); code != 1 || strings.Contains(out, "hunter2") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// The hash belongs to one key, but can be piped into any other by mistake.
func TestConfigSetMasksHashUnderAnyKey(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig)
	for _, key := range []string{
		"rtp", "public.ip", "edge.listen.udp", "shield.ban", "edge.srtp", "edge.allow_insecure_sdes",
		"shield.rate_limit", "hep.address", "hep.node_name",
	} {
		for _, mode := range []string{"--json=true", "--json=false"} {
			args := []string{"config", "set", key + "=-", "--dry-run", "-c", path, mode}
			if key == "hep.node_name" {
				args = append(args, "hep.address=10.0.0.1:9060")
			}
			_, out, errOut := runCLIWithStdin(strings.NewReader(testHash+"\n"), args...)
			if all := out + errOut; !strings.Contains(all, "***") || strings.Contains(all, testHash[7:]) {
				t.Errorf("%s %s: %s", key, mode, all)
			}
		}
	}
	// Masking must leave the JSON whole.
	_, res := runJSON(t, 0, testHash+"\"x\n", "config", "set", "tls.cert=-", "tls.key=k", "--dry-run", "-c", path)
	if set := res["set"].(map[string]any); set["tls.cert"] != `***"x` {
		t.Errorf("set = %v", set)
	}
}

func TestConfigSetFromStdin(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig)
	runJSON(t, 0, "2h\nnever read\n", "config", "set", "shield.ban=-", "-c", path)
	if _, res := runJSON(t, 0, "", "config", "get", "shield.ban", "-c", path); res["value"] != "2h" {
		t.Errorf("value = %v", res["value"])
	}
	runJSON(t, 2, "", "config", "set", "shield.ban=-", "-c", path)
	for _, eol := range []string{"", "\n", "\r\n"} {
		longest := strings.Repeat("x", 4096)
		runJSON(t, 0, longest+eol, "config", "set", "tls.cert=-", "tls.key=k", "--dry-run", "-c", path)
		runJSON(t, 2, longest+"x"+eol, "config", "set", "tls.cert=-", "tls.key=k", "--dry-run", "-c", path)
	}
	runJSON(t, 2, "1h\n", "config", "set", "shield.ban=-", "rtp=-", "-c", path)

	saved := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { stdinIsTerminal = saved })
	runJSON(t, 2, "1h\n", "config", "set", "shield.ban=-", "-c", path)
}

func TestConfigUsageErrors(t *testing.T) {
	path, body := exampleConfig(t)
	for _, tc := range []struct{ args, key, hint string }{
		{"set edge.switch=10.0.0.1:5060", "edge.switch", "use freesbc switch"},
		{"set edge.switch_drain=10.0.0.1:5060", "edge.switch_drain", "use freesbc switch drain or undrain"},
		{"set edge.switch_drain[0]=10.0.0.1:5060", "edge.switch_drain", "use freesbc switch drain or undrain"},
		{"unset edge.switch_drain", "edge.switch_drain", "use freesbc switch drain or undrain"},
		{"set edge.carriers.fixed=10.0.0.1", "edge.carriers", "use freesbc carrier add, set, update or delete"},
		{"unset edge.carriers.fixed", "edge.carriers", "freesbc carrier"},
		{"unset edge.carrier_sources", "edge.carrier_sources", "use freesbc carrier source add, set or delete"},
		{"unset edge", "edge", "use freesbc switch"},
		{"unset admin.allowed_hosts", "admin.allowed_hosts", "by hand"},
		{"set edge.listen=5060", "edge.listen", "under it"},
		{"set nope=1", "", "the top-level keys are public, "},
		{"unset rtp.min", "", "the top-level keys are public, "},
		{"get edge.carriers.fixed", "", "freesbc carrier get NAME"},
		{"set edge.listen.udp=abc", "edge.listen.udp", ""},
		{"set edge.allow_insecure_sdes=yes", "edge.allow_insecure_sdes", ""},
		{"set rtp=1-2 rtp=3-4", "rtp", ""},
		{"unset rtp rtp", "rtp", ""},
		{"set rtp", "", ""},
		{"set", "", ""},
		{"unset", "", ""},
		{"get", "", ""},
		{"get rtp tls", "", ""},
	} {
		args := append([]string{"config"}, strings.Fields(tc.args)...)
		env, _ := runJSON(t, 2, "", append(args, "-c", path)...)
		e := env.Errors[0]
		if e.Code != app.CodeUsage || e.Key != tc.key || !strings.Contains(e.Hint, tc.hint) {
			t.Errorf("%s: %+v", tc.args, e)
		}
		if code, _, errOut := runCLI(append(args, "-c", path)...); code != 2 || !strings.Contains(errOut, tc.hint) {
			t.Errorf("%s in text: exit %d, %s", tc.args, code, errOut)
		}
	}
	if fileText(t, path) != body {
		t.Error("a usage error changed the file")
	}
}

func TestConfigUnknownKeyHint(t *testing.T) {
	path, body := exampleConfig(t)
	const (
		top = "the top-level keys are public, private, rtp, tls, edge, shield, admin, hep" +
			"; freesbc config get public.x lists the keys of public, and so for every section"
		shield = "the keys of shield are shield.rate_limit, shield.carrier_rate_limit, shield.ban, shield.max_sessions, " +
			"shield.invite_rate_limit, shield.register_ban, shield.register_ban_aor, shield.admission_ban, " +
			"shield.register_ban_long, shield.register_ban_aor_long, shield.admission_ban_long"
		edge = "the keys of edge are edge.switch, edge.switch_drain, edge.switch_carrier_port, edge.listen, edge.advertise, " +
			"edge.carriers, edge.carrier_sources, edge.srtp, edge.allow_insecure_sdes, edge.allow_register_auth_mismatch" +
			"; freesbc config get edge.listen.x lists the keys of edge.listen, and so for every section"
		listen = "the keys of edge.listen are edge.listen.udp, edge.listen.tcp, edge.listen.tls, edge.listen.ws, edge.listen.wss"
	)
	for name, hint := range map[string]string{
		"carrier":            "did you mean edge.carriers?",
		"carriers":           "did you mean edge.carriers?",
		"edge.carrier":       "did you mean edge.carriers?",
		"switch":             "did you mean edge.switch?",
		"public_ip":          "did you mean public.ip?",
		"Public.IP":          "did you mean public.ip?",
		"listen_udp":         "did you mean edge.listen.udp?",
		"tls_cert":           "did you mean tls.cert?", // the whole key, so no tie with hep.tls.cert
		"hep.trasnport":      "did you mean hep.transport?",
		"shield.max_sesions": "did you mean shield.max_sessions?",
		// A tie names every key.
		"ip":    "did you mean public.ip or private.ip?",
		"cert":  "did you mean tls.cert or hep.tls.cert?",
		"lisen": "did you mean edge.listen or admin.listen?",
		// Nothing is close: the keys of the longest leading part that is a section.
		"upstream":         top,
		"concurrency":      top,
		"nope.max_calls":   top,
		"switch.servers":   top,
		"rtp.min":          top, // rtp is a value
		"limit":            top,
		"":                 top,
		".":                top,
		"shield.max_calls": shield,
		"shield.a.b":       shield,
		"edge.nope":        edge,
		"edge.listentcps":  edge,
		"edge.listen.foo":  listen,
		"edge.listen.dtls": listen,
		"edge.listen.tcps": listen,
		// One carrier keeps its own hint.
		"edge.carriers.fixed": "freesbc carrier get NAME shows one carrier",
	} {
		for _, verb := range []string{"get", "set", "unset"} {
			if name == "edge.carriers.fixed" && verb != "get" {
				continue // refused before the lookup: TestConfigUsageErrors
			}
			for _, value := range []string{"", "=s3cret"} {
				if verb == "set" && value == "" {
					continue // not KEY=VALUE
				}
				args := []string{"config", verb, name + value, "-c", path}
				msg := fmt.Sprintf("%q is not a key of the config", name)
				env, _ := runJSON(t, 2, "", args...)
				if e := env.Errors[0]; e.Code != app.CodeUsage || e.Key != "" || e.Message != msg || e.Hint != hint {
					t.Errorf("%q: %+v, want the hint %q", args, e, hint)
				}
				code, out, errOut := runCLI(args...)
				if code != 2 || out != "" || !strings.Contains(errOut, msg+"\n  hint: "+hint+"\n") || strings.Contains(errOut, "s3cret") {
					t.Errorf("%q in text: exit %d, %s%s", args, code, out, errOut)
				}
			}
		}
	}
	// A real key with a value: the key is right, the =VALUE is not.
	for _, name := range []string{"shield.ban", "public.ip", "edge.switch", "admin.password_hash"} {
		for _, verb := range []string{"get", "unset"} {
			args := []string{"config", verb, name + "=s3cret", "-c", path}
			msg, hint := fmt.Sprintf("%q is not a key of the config", name), "pass the key alone, without =VALUE"
			env, _ := runJSON(t, 2, "", args...)
			if e := env.Errors[0]; e.Code != app.CodeUsage || e.Key != "" || e.Message != msg || e.Hint != hint {
				t.Errorf("%q: %+v, want the hint %q", args, e, hint)
			}
			code, out, errOut := runCLI(args...)
			if code != 2 || out != "" || !strings.Contains(errOut, msg+"\n  hint: "+hint+"\n") || strings.Contains(errOut, "s3cret") {
				t.Errorf("%q in text: exit %d, %s%s", args, code, out, errOut)
			}
		}
	}
	if fileText(t, path) != body {
		t.Error("an unknown key changed the file")
	}
}

// The hints say that SECTION.x lists the keys of a section, so it must for all.
func TestConfigSectionKeysHint(t *testing.T) {
	var walk func([]config.SchemaKey)
	walk = func(keys []config.SchemaKey) {
		for _, k := range keys {
			if k.Kind != config.KeySection {
				continue
			}
			var names []string
			for _, child := range k.Children {
				names = append(names, child.String())
			}
			want := "the keys of " + k.String() + " are " + strings.Join(names, ", ")
			env, _ := runJSON(t, 2, "", "config", "get", k.String()+".x")
			if got, _, _ := strings.Cut(env.Errors[0].Hint, "; "); got != want {
				t.Errorf("%s.x: hint %q, want %q", k, got, want)
			}
			walk(k.Children)
		}
	}
	walk(config.Schema())
}

// Every schema key typed without one of its separators leads to that key and
// no other: edge.listenwss must not lead to the plaintext edge.listen.ws.
func TestConfigMissingSeparatorHint(t *testing.T) {
	path, _ := exampleConfig(t)
	var walk func([]config.SchemaKey)
	walk = func(keys []config.SchemaKey) {
		for _, k := range keys {
			key := k.String()
			for i, r := range key {
				name := key[:i] + key[i+1:]
				if _, isKey := config.FindSchemaKey(name); isKey || r != '.' && r != '_' {
					continue
				}
				env, _ := runJSON(t, 2, "", "config", "get", name, "-c", path)
				if got, want := env.Errors[0].Hint, "did you mean "+key+"?"; got != want {
					t.Errorf("%s: hint %q, want %q", name, got, want)
				}
			}
			walk(k.Children)
		}
	}
	walk(config.Schema())
}

func TestConfigUnset(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"shield:\n  ban: 2h\n  max_sessions: 9\ntls: { cert: /c.pem, key: /k.pem }\n")
	env, _ := runJSON(t, 3, "", "config", "unset", "shield.ban", "hep", "-c", path)
	if len(env.Errors) != 1 || env.Errors[0].Code != app.CodeNotFound || env.Errors[0].Key != "hep" {
		t.Errorf("errors = %+v", env.Errors)
	}
	_, res := runJSON(t, 0, "", "config", "unset", "shield.ban", "hep", "tls", "--if-exists", "-c", path)
	if !reflect.DeepEqual(res["unset"], []any{"shield.ban", "tls"}) {
		t.Errorf("unset = %v", res["unset"])
	}
	if want := edgeConfig + "shield:\n  max_sessions: 9\n"; fileText(t, path) != want {
		t.Errorf("file = %s", fileText(t, path))
	}
	_, res = runJSON(t, 0, "", "config", "unset", "hep", "--if-exists", "-c", path)
	if res["changed"] != false || !reflect.DeepEqual(res["unset"], []any{}) {
		t.Errorf("result = %v", res)
	}
}

func TestConfigGet(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", strings.Replace(edgeConfig, "203.0.113.7", `"${PUB}"`, 1)+"tls:\nhep: { address: 10.0.0.1:9060, redact_auth: false, node_name: 010 }\n")
	env := writeFile(t, t.TempDir(), "env", "PUB=203.0.113.7\n")
	for _, tc := range []struct{ key, want string }{
		{"public.ip", `{"key":"public.ip","set":true,"value":"${PUB}","line":1}`},
		{"public.bind", `{"key":"public.bind","set":false,"default":"${PUB}"}`},
		{"edge.listen.udp", `{"key":"edge.listen.udp","set":true,"value":5060,"line":5}`},
		{"edge.listen.tcp", `{"key":"edge.listen.tcp","set":false}`},
		{"edge.switch", `{"key":"edge.switch","set":true,"value":["10.77.0.10:5060"],"line":4}`},
		{"rtp", `{"key":"rtp","set":false,"default":"20000-29999"}`},
		{"tls", `{"key":"tls","set":true,"line":6}`},
		{"tls.cert", `{"key":"tls.cert","set":false}`},
		{"hep", `{"key":"hep","set":true,"value":{"address":"10.0.0.1:9060","node_name":"010","redact_auth":false},"line":7}`},
		{"hep.transport", `{"key":"hep.transport","set":false,"default":"udp"}`},
	} {
		if e, _ := runJSON(t, 0, "", "config", "get", tc.key, "-c", path, "--env-file", env); string(e.Result) != tc.want {
			t.Errorf("get %s = %s, want %s", tc.key, e.Result, tc.want)
		}
	}
	// Without the variable the file does not validate, so a default is unknown.
	e, res := runJSON(t, 0, "", "config", "get", "rtp", "-c", path)
	if res["default"] != nil || res["set"] != false || len(e.Warnings) != 1 || e.Warnings[0].Code != app.WarnBaseInvalid {
		t.Errorf("get on a file that does not validate = %v, %v", res, e.Warnings)
	}
	code, out, errOut := runCLI("config", "get", "rtp", "-c", path)
	for _, want := range []string{"unknown", "public.ip", "PUB", "--env-file"} {
		if code != 0 || out != "" || !strings.Contains(errOut, want) {
			t.Errorf("text: %d %q %q, want %q", code, out, errOut, want)
		}
	}
	if e, _ := runJSON(t, 0, "", "config", "get", "public.ip", "-c", path); len(e.Warnings) != 0 {
		t.Errorf("a key the file has: %v", e.Warnings)
	}
	if code, out, _ := runCLI("config", "get", "edge.listen", "-c", path); code != 0 || out != "{\"udp\":5060}\n" {
		t.Errorf("text: %d %q", code, out)
	}
}

func TestConfigGetResolvesWhatTheEditorRefuses(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", `public: &pub { ip: 203.0.113.7 }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
  srtp: &srtp "off"
tls: foo
admin: &adm
  listen: 127.0.0.1:8080
  password_hash: &pw hunter2
hep:
  <<: *adm
  address: *pw
  node_name: &n 010
shield: *srtp
`)
	for _, tc := range []struct{ key, want string }{
		{"edge.srtp", `{"key":"edge.srtp","set":true,"value":"off"}`},
		{"edge", `{"key":"edge","set":true,"value":{"listen":{"udp":5060},"srtp":"off","switch":["10.77.0.10:5060"]},"line":3}`},
		{"tls", `{"key":"tls","set":true,"value":"foo","line":7}`},
		{"tls.cert", `{"key":"tls.cert","set":false}`},
		{"public.ip", `{"key":"public.ip","set":true,"value":"203.0.113.7"}`},
		{"admin.password_hash", `{"key":"admin.password_hash","set":true,"value":"***"}`},
		{"hep", `{"key":"hep","set":true,"value":{"address":"***","node_name":"8"},"line":11}`},
		{"shield", `{"key":"shield","set":true,"value":"off"}`},
	} {
		if e, _ := runJSON(t, 0, "", "config", "get", tc.key, "-c", path); string(e.Result) != tc.want {
			t.Errorf("get %s = %s, want %s", tc.key, e.Result, tc.want)
		}
	}
	for _, admin := range []string{"hunter2", "[hunter2]", "&a hunter2"} {
		path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"admin: "+admin+"\n")
		if _, res := runJSON(t, 0, "", "config", "get", "admin", "-c", path); res["value"] != "***" {
			t.Errorf("admin: %s = %v", admin, res)
		}
	}
}

func TestConfigGetNonFiniteNumbers(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", `hep: { address: "10.0.0.1:9060", capture_id: .INF }
edge:
  switch: [.nan]
  switch_carrier_port: &p -.inf
`)
	for _, tc := range []struct{ key, want string }{
		{"hep", `{"key":"hep","set":true,"value":{"address":"10.0.0.1:9060","capture_id":".INF"},"line":1}`},
		{"hep.capture_id", `{"key":"hep.capture_id","set":true,"value":".INF","line":1}`},
		{"edge", `{"key":"edge","set":true,"value":{"switch":[".nan"],"switch_carrier_port":"-.inf"},"line":2}`},
	} {
		if e, _ := runJSON(t, 0, "", "config", "get", tc.key, "-c", path); string(e.Result) != tc.want {
			t.Errorf("get %s = %s, want %s", tc.key, e.Result, tc.want)
		}
	}
	if code, out, _ := runCLI("config", "get", "hep", "-c", path); code != 0 || out != `{"address":"10.0.0.1:9060","capture_id":".INF"}`+"\n" {
		t.Errorf("text: exit %d, %q", code, out)
	}
}

func TestConfigDefaultsAreAccepted(t *testing.T) {
	full := edgeConfig + "admin: { listen: 127.0.0.1:8080, password_hash: \"" + testHash + "\" }\nhep: { address: 10.0.0.1:9060 }\n"
	dir := t.TempDir()
	path := writeFile(t, dir, "freesbc.yaml", full)
	n := 0
	var walk func([]config.SchemaKey)
	walk = func(keys []config.SchemaKey) {
		for _, k := range keys {
			walk(k.Children)
			if !k.Kind.Scalar() {
				continue
			}
			_, res := runJSON(t, 0, "", "config", "get", k.String(), "-c", path)
			def, ok := res["default"]
			if !ok {
				continue
			}
			n++
			runJSON(t, 0, "", "config", "set", fmt.Sprintf("%s=%v", k, def), "-c", writeFile(t, dir, "copy.yaml", full))
		}
	}
	walk(config.Schema())
	if n < 18 {
		t.Errorf("only %d keys have a default", n)
	}
}

func TestCheckJSONNamesTheLine(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", strings.Replace(edgeConfig, "10.77.0.10:5060", "fs.example.com:5060", 1))
	env, _ := runJSON(t, 1, "", "check", "-c", path)
	if e := env.Errors[0]; e.Key != "edge.switch[0]" || e.Line != 4 || e.Column != 0 {
		t.Errorf("error = %+v", e)
	}
}
