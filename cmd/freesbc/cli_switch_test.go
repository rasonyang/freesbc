package main

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/freesbc/freesbc/internal/app"
)

func warningCodes(env jsonEnvelope) []string {
	var out []string
	for _, w := range env.Warnings {
		out = append(out, w.Code)
	}
	return out
}

// switchCmd splits args at spaces and adds the file.
func switchCmd(path, args string) []string {
	return append(append([]string{"switch"}, strings.Fields(args)...), "-c", path)
}

// Every verb changes the list and nothing else, on the shipped example (a
// plain flow list with a trailing comment) and on what init writes (a quoted
// one).
func TestSwitchGolden(t *testing.T) {
	_, example := exampleConfig(t)
	initPath := filepath.Join(t.TempDir(), "freesbc.yaml")
	if code, _, errOut := runCLI("init", "--non-interactive", "--no-public-lookup", "--switch", "10.77.0.10:5060",
		"--private-ip", "10.77.0.2", "--public-ip", "203.0.113.7", "-c", initPath); code != 0 {
		t.Fatal(errOut)
	}
	const (
		plain  = "switch: [10.77.0.10:5060]  # literal IP:port"
		quoted = `switch: ["10.77.0.10:5060"]` + "\n"
		port   = "  switch_carrier_port: 5080  # carriers (FreeSWITCH: external profile port);\n" +
			"                             #   default = the switch port above;\n" +
			"                             #   switch-side configs: examples/switch/\n"
	)
	for _, tc := range []struct {
		name, body, args, from, to string
		rehash                     bool
	}{
		{"example add", example, "add 10.77.0.11:5060 10.77.0.12:5070", plain, "switch: [10.77.0.10:5060, 10.77.0.11:5060, 10.77.0.12:5070]  # literal IP:port", true},
		{"example set", example, "set 10.77.0.12:5060 10.77.0.10:5060", plain, "switch: [10.77.0.10:5060, 10.77.0.12:5060]  # literal IP:port", true},
		{"example swap", example, "update --add-node 10.77.0.11:5060 --remove-node 10.77.0.10:5060", plain, "switch: [10.77.0.11:5060]  # literal IP:port", true},
		{"example carrier port", example, "update --carrier-port 5090", "switch_carrier_port: 5080 ", "switch_carrier_port: 5090 ", false},
		{"example no carrier port", example, "update --no-carrier-port", port, "", false},
		{"example IPv6", example, "add [fd00::10]:5060", plain, `switch: [10.77.0.10:5060, "[fd00::10]:5060"]  # literal IP:port`, true},
		{"init add", fileText(t, initPath), "add 10.77.0.11:5060", quoted, `switch: ["10.77.0.10:5060", "10.77.0.11:5060"]` + "\n", true},
		{"init set", fileText(t, initPath), "set 10.77.0.11:5060", quoted, `switch: ["10.77.0.11:5060"]` + "\n", true},
		{"init swap", fileText(t, initPath), "update --add-node 10.77.0.11:5060 --remove-node 10.77.0.10:5060", quoted, `switch: ["10.77.0.11:5060"]` + "\n", true},
		{"init carrier port", fileText(t, initPath), "update --carrier-port 5080", "    udp: 5060\n", "    udp: 5060\n  switch_carrier_port: 5080\n", false},
		{"init no carrier port", fileText(t, initPath), "update --no-carrier-port", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, t.TempDir(), "freesbc.yaml", tc.body)
			env, res := runJSON(t, 0, "", switchCmd(path, tc.args)...)
			if tc.from != "" && strings.Count(tc.body, tc.from) != 1 {
				t.Fatalf("%q is not in the file once", tc.from)
			}
			if want := strings.Replace(tc.body, tc.from, tc.to, 1); fileText(t, path) != want {
				t.Errorf("file:\n%s", fileText(t, path))
			}
			class := "hot"
			if tc.from == tc.to {
				class = "none"
			}
			if got := res["reload"].(map[string]any)["class"]; got != class {
				t.Errorf("class %v, want %s", got, class)
			}
			var want []string
			if tc.rehash {
				want = []string{"switch_pool_rehash"}
			}
			if got := warningCodes(env); !slices.Equal(got, want) {
				t.Errorf("warnings %v, want %v", got, want)
			}
			// delete undoes add.
			if added, ok := strings.CutPrefix(tc.args, "add "); ok {
				runJSON(t, 0, "", switchCmd(path, "delete "+added)...)
				if fileText(t, path) != tc.body {
					t.Errorf("after delete:\n%s", fileText(t, path))
				}
			}
		})
	}
}

const blockSwitch = "  switch:\n    - 10.77.0.10:5060   # fs1\n"

func blockConfig(nodes string) string {
	return strings.Replace(edgeConfig, "  switch: [10.77.0.10:5060]\n", nodes, 1)
}

func TestSwitchKeepsBlockList(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig(blockSwitch))
	for _, tc := range []struct{ args, want string }{
		{"update --remove-node 10.77.0.10:5060 --add-node 10.77.0.11:5060", "  switch:\n    - 10.77.0.11:5060\n"},
		{"set 10.77.0.12:5060", "  switch:\n    - 10.77.0.12:5060\n"},
		{"add 10.77.0.13:5060 [fd00::10]:5060", "  switch:\n    - 10.77.0.12:5060\n    - 10.77.0.13:5060\n    - \"[fd00::10]:5060\"\n"},
		{"delete 10.77.0.12:5060 [fd00:0::10]:5060", "  switch:\n    - 10.77.0.13:5060\n"},
	} {
		runJSON(t, 0, "", switchCmd(path, tc.args)...)
		if fileText(t, path) != blockConfig(tc.want) {
			t.Errorf("%s:\n%s", tc.args, fileText(t, path))
		}
	}
}

func TestSwitchListAndGet(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig("  switch:\n    - 10.77.0.10:5060\n    - \"${SW}:5060\"\n"))
	env := writeFile(t, t.TempDir(), "env", "SW=10.77.0.11\n")
	run := func(exit int, args string) jsonEnvelope {
		t.Helper()
		e, _ := runJSON(t, exit, "", append(switchCmd(path, args), "--env-file", env)...)
		return e
	}
	if got := string(run(0, "list").Result); got != `{"nodes":["10.77.0.10:5060","${SW}:5060"],"draining":[]}` {
		t.Errorf("list = %s", got)
	}
	if got := string(run(0, "get 10.77.0.11:5060").Result); got != `{"node":"${SW}:5060","key":"edge.switch[1]","line":6,"draining":false}` {
		t.Errorf("get = %s", got)
	}
	if e := run(3, "get 10.77.0.11:5070").Errors[0]; e.Code != app.CodeNotFound || e.Key != "edge.switch" {
		t.Errorf("get of a missing node: %+v", e)
	}
	run(0, "update --carrier-port 5080")
	if got := string(run(0, "list").Result); got != `{"nodes":["10.77.0.10:5060","${SW}:5060"],"draining":[],"carrier_port":5080}` {
		t.Errorf("list = %s", got)
	}
	if code, out, _ := runCLI(switchCmd(path, "list")...); code != 0 || out != "10.77.0.10:5060\n${SW}:5060\ncarrier port: 5080\n" {
		t.Errorf("text: %d %q", code, out)
	}
	// Without the variable the node may be the one asked for.
	if e, _ := runJSON(t, 1, "", switchCmd(path, "get 10.77.0.11:5060")...); e.Errors[0].Code != app.CodeEnvUndefined ||
		e.Errors[0].Key != "edge.switch[1]" || e.Errors[0].Line != 6 || !strings.Contains(e.Errors[0].Hint, "--env-file") {
		t.Errorf("get without the variable: %+v", e.Errors)
	}
	if e, _ := runJSON(t, 1, "", switchCmd(writeFile(t, t.TempDir(), "bad.yaml", "edge: [\n"), "list")...); e.Errors[0].Code != app.CodeYAMLSyntax {
		t.Errorf("list of a file that is not YAML: %+v", e.Errors)
	}
	empty := writeFile(t, t.TempDir(), "empty.yaml", "edge: {}\n")
	if e, _ := runJSON(t, 0, "", switchCmd(empty, "list")...); string(e.Result) != `{"nodes":[],"draining":[]}` {
		t.Errorf("list without a pool = %s", e.Result)
	}
}

// A ${VAR} entry is named as written and an argument by its place, so no
// message shows the address the variable expands to. A literal entry written
// in another spelling is still shown as written.
func TestSwitchEnvNodeMessageNamesNoValue(t *testing.T) {
	env := writeFile(t, t.TempDir(), "env", "SW=10.77.0.10\n")
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig("  switch:\n    - \"${SW}:5060\"\n"))
	for _, tc := range []struct{ args, message string }{
		{"add 10.77.0.10:5060", `argument 1 is already in the pool, written as "${SW}:5060"`},
		{"add 10.77.0.11:5060 [::ffff:10.77.0.10]:5060", `argument 2 is already in the pool, written as "${SW}:5060"`},
		{"update --add-node 10.77.0.10:5060", `--add-node 1 is already in the pool, written as "${SW}:5060"`},
		{"update --add-node [::ffff:10.77.0.10]:5060", `--add-node 1 is already in the pool, written as "${SW}:5060"`},
	} {
		e, _ := runJSON(t, 3, "", append(switchCmd(path, tc.args), "--env-file", env)...)
		if len(e.Errors) != 1 || e.Errors[0].Code != app.CodeAlreadyExists || e.Errors[0].Key != "edge.switch[0]" {
			t.Fatalf("%s: errors %+v", tc.args, e.Errors)
		}
		if got := e.Errors[0].Message; got != tc.message {
			t.Errorf("%s: message %q, want %q", tc.args, got, tc.message)
		}
	}
	literal := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig("  switch:\n    - \"[::ffff:10.77.0.11]:5060\"\n"))
	e, _ := runJSON(t, 3, "", switchCmd(literal, "add 10.77.0.11:5060")...)
	if len(e.Errors) != 1 {
		t.Fatalf("literal: errors %+v", e.Errors)
	}
	if want := `10.77.0.11:5060 is already in the pool, written as "[::ffff:10.77.0.11]:5060"`; e.Errors[0].Message != want {
		t.Errorf("literal: message %q, want %q", e.Errors[0].Message, want)
	}
}

func TestSwitchSetIsDeclarative(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig("  switch: ['10.77.0.10:5060', \"[fd00:0::10]:5060\"]  # pool\n"))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	env, res := runJSON(t, 0, "", switchCmd(path, "set [fd00::10]:5060 [::ffff:10.77.0.10]:5060")...)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if res["changed"] != false || len(env.Warnings) != 0 || !os.SameFile(before, after) {
		t.Errorf("reordered set: %v %+v", res, env.Warnings)
	}
	if want := map[string]any{"nodes": []any{"10.77.0.10:5060", "[fd00:0::10]:5060"}, "draining": []any{}}; !reflect.DeepEqual(res["switch"], want) {
		t.Errorf("switch = %v", res["switch"])
	}
}

func TestSwitchRefusals(t *testing.T) {
	path, body := exampleConfig(t)
	for _, tc := range []struct {
		args string
		exit int
		code string
		key  string
	}{
		{"add 10.77.0.10:5060", 3, app.CodeAlreadyExists, "edge.switch[0]"},
		{"add 10.77.0.11:5060 [::ffff:10.77.0.10]:5060", 3, app.CodeAlreadyExists, "edge.switch[0]"},
		{"update --add-node 10.77.0.10:5060", 3, app.CodeAlreadyExists, "edge.switch[0]"},
		{"update --remove-node 10.77.0.11:5060 --carrier-port 5090", 3, app.CodeNotFound, "edge.switch"},
		{"delete 10.77.0.10:5060 10.77.0.11:5060", 3, app.CodeNotFound, "edge.switch"},
		{"delete 10.77.0.10:5060", 1, app.CodeInvalidConfig, "edge.switch"},
		{"delete 10.77.0.10:5060 --confirm-risk switch_public_address", 1, app.CodeInvalidConfig, "edge.switch"},
		{"add 10.77.0.2:5060", 1, app.CodeInvalidConfig, "edge.switch[1]"},

		{"add", 2, app.CodeUsage, ""},
		{"set", 2, app.CodeUsage, ""},
		{"delete", 2, app.CodeUsage, ""},
		{"get", 2, app.CodeUsage, ""},
		{"get 10.77.0.10", 2, app.CodeUsage, "edge.switch"},
		{"list 10.77.0.10:5060", 2, app.CodeUsage, ""},
		{"add 10.77.0.11", 2, app.CodeUsage, "edge.switch"},
		{"add fs.example.com:5060", 2, app.CodeUsage, "edge.switch"},
		{"add 10.77.0.11:0", 2, app.CodeUsage, "edge.switch"},
		{"add ${SW}", 2, app.CodeUsage, "edge.switch"},
		{"add 10.77.0.11:5060 [::ffff:10.77.0.11]:5060", 2, app.CodeUsage, "edge.switch"},
		{"set 10.77.0.11:5060 10.77.0.11:5060", 2, app.CodeUsage, "edge.switch"},
		{"delete 10.77.0.10:5060 10.77.0.10:5060", 2, app.CodeUsage, "edge.switch"},
		{"update --add-node 10.77.0.11:5060 --remove-node 10.77.0.11:5060", 2, app.CodeUsage, "edge.switch"},
		{"update --carrier-port 5090 --no-carrier-port", 2, app.CodeUsage, "edge.switch_carrier_port"},
		{"update --carrier-port 0", 2, app.CodeUsage, "edge.switch_carrier_port"},
		{"update --carrier-port 65536", 2, app.CodeUsage, "edge.switch_carrier_port"},
		{"update --carrier-port x", 2, app.CodeUsage, ""},
		{"update", 2, app.CodeUsage, ""},
		{"update --dry-run", 2, app.CodeUsage, ""},
		{"update 10.77.0.11:5060", 2, app.CodeUsage, ""},
	} {
		env, _ := runJSON(t, tc.exit, "", switchCmd(path, tc.args)...)
		if e := env.Errors[0]; e.Code != tc.code || e.Key != tc.key {
			t.Errorf("%s: %+v", tc.args, e)
		}
	}
	if fileText(t, path) != body {
		t.Fatal("a refused command changed the file")
	}
	_, res := runJSON(t, 0, "", switchCmd(path, "delete 10.77.0.11:5060 --if-exists")...)
	if res["changed"] != false {
		t.Errorf("delete --if-exists of a missing node: %v", res)
	}
}

func TestSwitchPublicAddress(t *testing.T) {
	path, body := exampleConfig(t)
	env, res := runJSON(t, 4, "", switchCmd(path, "add 203.0.113.9:5060")...)
	if e := env.Errors[0]; e.Code != app.CodeRisk || e.Confirm != "switch_public_address" || e.Key != "edge.switch[1]" || e.Line != 0 {
		t.Errorf("error = %+v", e)
	}
	if res["written"] != false || res["diff"] == nil || fileText(t, path) != body {
		t.Errorf("result = %v", res)
	}
	env, _ = runJSON(t, 0, "", switchCmd(path, "add 203.0.113.9:5060 --confirm-risk switch_public_address")...)
	if got := warningCodes(env); !slices.Equal(got, []string{"switch_public_address", "switch_pool_rehash"}) {
		t.Errorf("warnings = %v", got)
	}
	// The file has the risk now, so no other edit raises it, whichever
	// command makes it.
	for _, args := range [][]string{
		{"config", "set", "public.ip=203.0.113.8", "-c", path},
		switchCmd(path, "add 10.77.0.11:5060"),
	} {
		if env, _ := runJSON(t, 0, "", args...); slices.Contains(warningCodes(env), "switch_public_address") {
			t.Errorf("%v raised %v", args, warningCodes(env))
		}
	}
}

func TestSwitchPublicIPChangeOnUnchangedPool(t *testing.T) {
	path, _ := exampleConfig(t)
	env, _ := runJSON(t, 0, "", "config", "set", "public.ip=203.0.113.8", "-c", path)
	if got := warningCodes(env); !slices.Equal(got, []string{app.WarnRestartPending}) {
		t.Errorf("warnings = %v", got)
	}
}

// A ${VAR} entry is the node its value names.
func TestSwitchEnvNode(t *testing.T) {
	t.Setenv("SW", "10.77.0.10:5060")
	const pool = "  switch: [\"${SW}\", 10.77.0.11:5060]  # pool\n"
	for _, tc := range []struct {
		args string
		exit int
		want string
	}{
		{"add 10.77.0.10:5060", 3, pool},
		{"set 10.77.0.11:5060 10.77.0.10:5060", 0, pool},
		{"set 10.77.0.10:5060", 0, "  switch: [\"${SW}\"]  # pool\n"},
		{"delete 10.77.0.10:5060", 0, "  switch: [10.77.0.11:5060]  # pool\n"},
		{"delete 10.77.0.10:5060 --if-exists", 0, "  switch: [10.77.0.11:5060]  # pool\n"},
		{"update --remove-node 10.77.0.10:5060 --add-node 10.77.0.12:5060", 0, "  switch: [10.77.0.11:5060, 10.77.0.12:5060]  # pool\n"},
	} {
		path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig(pool))
		runJSON(t, tc.exit, "", switchCmd(path, tc.args)...)
		if fileText(t, path) != blockConfig(tc.want) {
			t.Errorf("%s:\n%s", tc.args, fileText(t, path))
		}
	}

	// Without the variable no node can be called missing.
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig(strings.Replace(pool, "SW", "UNSET_SW", 1)))
	for _, args := range []string{
		"delete 10.77.0.10:5060", "delete 10.77.0.10:5060 --if-exists", "add 10.77.0.10:5060",
		"update --remove-node 10.77.0.10:5060 --add-node 10.77.0.12:5060",
	} {
		env, _ := runJSON(t, 1, "", switchCmd(path, args)...)
		if e := env.Errors[0]; e.Code != app.CodeEnvUndefined || e.Key != "edge.switch[0]" || e.Line != 4 {
			t.Errorf("%s: %+v", args, e)
		}
	}
	runJSON(t, 0, "", switchCmd(path, "set 10.77.0.10:5060 10.77.0.11:5060")...)
	if fileText(t, path) != blockConfig("  switch: [10.77.0.11:5060, 10.77.0.10:5060]  # pool\n") {
		t.Errorf("set:\n%s", fileText(t, path))
	}
}

func TestSwitchRepairsInvalidFile(t *testing.T) {
	const good = "  switch: [10.77.0.10:5060]  # pool\n"
	for _, tc := range []struct{ name, pool, args, want string }{
		{"listed twice, set", "  switch: [10.77.0.10:5060, '[::ffff:10.77.0.10]:5060']  # pool\n", "set 10.77.0.10:5060", good},
		{"listed twice, delete", "  switch: [10.77.0.11:5060, 10.77.0.10:5060, 10.77.0.11:5060]  # pool\n", "delete 10.77.0.11:5060", good},
		{"host name", "  switch: [fs.example.com:5060]  # pool\n", "set 10.77.0.10:5060", good},
		{"own socket", "  switch: [10.77.0.10:5060, 10.77.0.2:5060]  # pool\n", "delete 10.77.0.2:5060", good},
		{"no list", "  switch: 10.77.0.10:5060  # pool\n", "set 10.77.0.10:5060", good},
		{"empty list", "  switch: []  # pool\n", "add 10.77.0.10:5060", good},
		{"no value", "  switch:  # pool\n", "add 10.77.0.10:5060", "  switch: [10.77.0.10:5060]  # pool\n"},
		{"bad carrier port", good + "  switch_carrier_port: 99999\n", "update --no-carrier-port", good},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig(tc.pool))
			env, res := runJSON(t, 0, "", switchCmd(path, tc.args)...)
			if res["reload"].(map[string]any)["class"] != "unknown" || !slices.Equal(warningCodes(env), []string{app.WarnBaseInvalid}) {
				t.Errorf("%v %v", res, env.Warnings)
			}
			if got := fileText(t, path); strings.ReplaceAll(got, "  #", " #") != strings.ReplaceAll(blockConfig(tc.want), "  #", " #") {
				t.Errorf("file:\n%s", got)
			}
		})
	}
	// A result that still does not validate is not written.
	path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig("  switch: [fs.example.com:5060]\n"))
	before := fileText(t, path)
	env, _ := runJSON(t, 1, "", switchCmd(path, "add 10.77.0.10:5060")...)
	if e := env.Errors[0]; e.Code != app.CodeInvalidConfig || e.Key != "edge.switch[0]" || fileText(t, path) != before {
		t.Errorf("error = %+v", e)
	}
}

// An edit moves list items, so a problem of a new item is not reported at the
// line of the item that had its place.
func TestSwitchProblemLineAfterShift(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml",
		blockConfig("  switch:\n    - 10.77.0.10:5060\n    - 203.0.113.8:5060\n    - 10.77.0.2:5060\n"))
	env, _ := runJSON(t, 1, "", switchCmd(path, "delete 10.77.0.10:5060")...)
	if e := env.Errors[0]; e.Key != "edge.switch[1]" || e.Line != 7 {
		t.Errorf("a moved item: %+v", e)
	}
	env, _ = runJSON(t, 4, "", switchCmd(path, "set 203.0.113.8:5060 203.0.113.9:5060")...)
	if len(env.Errors) != 2 || env.Errors[0].Line != 6 || env.Errors[1].Key != "edge.switch[1]" || env.Errors[1].Line != 0 {
		t.Errorf("a new item: %+v", env.Errors)
	}
}

// drain and undrain change edge.switch_drain and nothing else, in the style of
// the list beside it, and a repeat writes nothing.
func TestSwitchDrainGolden(t *testing.T) {
	_, example := exampleConfig(t)
	const node = "10.77.0.11:5060"
	pool := strings.Replace(example, "switch: [10.77.0.10:5060]", "switch: [10.77.0.10:5060, 10.77.0.11:5060]", 1)
	line := strings.Index(pool, "  switch: [")
	end := line + strings.Index(pool[line:], "\n") + 1
	drained := pool[:end] + "  switch_drain: [10.77.0.11:5060]\n" + pool[end:]
	path := writeFile(t, t.TempDir(), "freesbc.yaml", pool)

	for _, tc := range []struct {
		args, want       string
		draining         []any
		changed          bool
		started, stopped any
	}{
		{"undrain " + node, pool, []any{}, false, nil, nil},
		{"drain " + node, drained, []any{node}, true, []any{node}, nil},
		{"drain " + node, drained, []any{node}, false, nil, nil},
		{"undrain [::ffff:10.77.0.11]:5060", pool, []any{}, true, nil, []any{node}},
	} {
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		env, res := runJSON(t, 0, "", switchCmd(path, tc.args)...)
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fileText(t, path) != tc.want || os.SameFile(before, after) == tc.changed {
			t.Fatalf("%s:\n%s", tc.args, fileText(t, path))
		}
		class, warnings := "none", []string(nil)
		if tc.changed {
			class, warnings = "hot", []string{"switch_pool_rehash"}
		}
		if res["changed"] != tc.changed || res["reload"].(map[string]any)["class"] != class || !slices.Equal(warningCodes(env), warnings) {
			t.Errorf("%s: %v, warnings %v", tc.args, res, warningCodes(env))
		}
		sw := res["switch"].(map[string]any)
		if !reflect.DeepEqual(sw["draining"], any(tc.draining)) || !reflect.DeepEqual(sw["started_draining"], tc.started) || !reflect.DeepEqual(sw["stopped_draining"], tc.stopped) {
			t.Errorf("%s: switch = %v", tc.args, sw)
		}
	}
}

func TestSwitchDrainEdits(t *testing.T) {
	const (
		flow  = "  switch: [10.77.0.10:5060, 10.77.0.11:5060]  # pool\n"
		block = "  switch:\n    - 10.77.0.10:5060   # fs1\n    - '10.77.0.11:5060' # fs2\n"
	)
	t.Setenv("SW", "10.77.0.11")
	for _, tc := range []struct {
		name, pool, args, want string
		rehash                 bool
	}{
		{"block list", block, "drain 10.77.0.10:5060", block + "  switch_drain:\n    - '10.77.0.10:5060'\n", true},
		{"dashes under the key", "  switch:\n  - 10.77.0.10:5060\n  - 10.77.0.11:5060\n", "drain 10.77.0.11:5060",
			"  switch:\n  - 10.77.0.10:5060\n  - 10.77.0.11:5060\n  switch_drain:\n  - 10.77.0.11:5060\n", true},
		{"block list, last entry", block + "  switch_drain:\n    - 10.77.0.10:5060\n", "undrain 10.77.0.10:5060", block, true},
		{"quotes", "  switch: [\"10.77.0.10:5060\", \"10.77.0.11:5060\"]\n", "drain 10.77.0.11:5060",
			"  switch: [\"10.77.0.10:5060\", \"10.77.0.11:5060\"]\n  switch_drain: [\"10.77.0.11:5060\"]\n", true},
		{"a ${VAR} node stays the reference", "  switch: [10.77.0.10:5060, \"${SW}:5060\"]\n", "drain 10.77.0.11:5060",
			"  switch: [10.77.0.10:5060, \"${SW}:5060\"]\n  switch_drain: [\"${SW}:5060\"]\n", true},
		{"a ${VAR} entry is the node", flow + "  switch_drain: [\"${SW}:5060\"]\n", "drain 10.77.0.11:5060", flow + "  switch_drain: [\"${SW}:5060\"]\n", false},
		{"a ${VAR} entry is taken out", flow + "  switch_drain: [\"${SW}:5060\"]\n", "undrain 10.77.0.11:5060", flow, true},
		{"its own style and comment", block + "  switch_drain: []  # maintenance\n", "drain 10.77.0.11:5060", block + "  switch_drain: [10.77.0.11:5060]  # maintenance\n", true},
		{"undrain on an empty list", flow + "  switch_drain: []\n", "undrain 10.77.0.11:5060", flow + "  switch_drain: []\n", false},

		{"delete", flow + "  switch_drain: [10.77.0.11:5060]\n", "delete 10.77.0.11:5060", "  switch: [10.77.0.10:5060]  # pool\n", false},
		{"remove-node", flow + "  switch_drain: [10.77.0.11:5060]\n", "update --remove-node 10.77.0.11:5060", "  switch: [10.77.0.10:5060]  # pool\n", false},
		{"set keeps the drain of a node that stays", flow + "  switch_drain: [10.77.0.11:5060]\n", "set 10.77.0.11:5060 10.77.0.12:5060",
			"  switch: [10.77.0.11:5060, 10.77.0.12:5060]  # pool\n  switch_drain: [10.77.0.11:5060]\n", true},
		{"set drops the drain of one that goes", flow + "  switch_drain: [10.77.0.11:5060]\n", "set 10.77.0.10:5060", "  switch: [10.77.0.10:5060]  # pool\n", false},
		{"add keeps the drain", flow + "  switch_drain: [10.77.0.11:5060]\n", "add 10.77.0.12:5060",
			"  switch: [10.77.0.10:5060, 10.77.0.11:5060, 10.77.0.12:5060]  # pool\n  switch_drain: [10.77.0.11:5060]\n", true},
		{"add drained", flow, "update --add-node 10.77.0.12:5060 --drain-node 10.77.0.12:5060",
			"  switch: [10.77.0.10:5060, 10.77.0.11:5060, 10.77.0.12:5060]  # pool\n  switch_drain: [10.77.0.12:5060]\n", false},
		{"swap the drain", flow + "  switch_drain: [10.77.0.11:5060]  # one at a time\n", "update --undrain-node 10.77.0.11:5060 --drain-node 10.77.0.10:5060",
			flow + "  switch_drain: [10.77.0.10:5060]  # one at a time\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, t.TempDir(), "freesbc.yaml", blockConfig(tc.pool))
			env, _ := runJSON(t, 0, "", switchCmd(path, tc.args)...)
			if got := fileText(t, path); got != blockConfig(tc.want) {
				t.Errorf("file:\n%s\nwant:\n%s", got, blockConfig(tc.want))
			}
			if got := slices.Contains(warningCodes(env), "switch_pool_rehash"); got != tc.rehash {
				t.Errorf("switch_pool_rehash raised: %v, want %v", got, tc.rehash)
			}
		})
	}
}

func TestSwitchDrainRefusals(t *testing.T) {
	body := blockConfig("  switch: [10.77.0.10:5060, 10.77.0.11:5060]\n  switch_drain: [10.77.0.11:5060]\n")
	path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
	for _, tc := range []struct {
		args string
		exit int
		code string
		key  string
	}{
		{"drain 10.77.0.12:5060", 3, app.CodeNotFound, "edge.switch"},
		{"drain 10.77.0.11:5070", 3, app.CodeNotFound, "edge.switch"},
		{"undrain 10.77.0.12:5060", 3, app.CodeNotFound, "edge.switch"},
		{"update --drain-node 10.77.0.12:5060", 3, app.CodeNotFound, "edge.switch"},
		{"drain 10.77.0.10:5060", 1, app.CodeInvalidConfig, "edge.switch_drain"},
		{"delete 10.77.0.10:5060", 1, app.CodeInvalidConfig, "edge.switch_drain"},

		{"drain", 2, app.CodeUsage, ""},
		{"undrain", 2, app.CodeUsage, ""},
		{"drain fs.example.com:5060", 2, app.CodeUsage, "edge.switch"},
		{"drain 10.77.0.10:5060 [::ffff:10.77.0.10]:5060", 2, app.CodeUsage, "edge.switch"},
		{"update --drain-node 10.77.0.10:5060 --undrain-node 10.77.0.10:5060", 2, app.CodeUsage, "edge.switch"},
		{"update --drain-node 10.77.0.10:5060 --remove-node 10.77.0.10:5060", 2, app.CodeUsage, "edge.switch_drain"},
	} {
		env, _ := runJSON(t, tc.exit, "", switchCmd(path, tc.args)...)
		if e := env.Errors[0]; e.Code != tc.code || e.Key != tc.key {
			t.Errorf("%s: %+v", tc.args, e)
		}
	}
	if fileText(t, path) != body {
		t.Fatal("a refused command changed the file")
	}

	// An entry whose address is unknown may be the node, so nothing says it is
	// not drained and nothing takes it out.
	unknown := blockConfig("  switch: [10.77.0.10:5060, 10.77.0.11:5060]\n  switch_drain: [\"${UNSET_SW}:5060\"]\n")
	path = writeFile(t, t.TempDir(), "freesbc.yaml", unknown)
	for _, args := range []string{"get 10.77.0.11:5060", "drain 10.77.0.11:5060", "undrain 10.77.0.11:5060", "delete 10.77.0.11:5060", "set 10.77.0.10:5060"} {
		env, _ := runJSON(t, 1, "", switchCmd(path, args)...)
		if e := env.Errors[0]; e.Code != app.CodeEnvUndefined || e.Key != "edge.switch_drain[0]" {
			t.Errorf("%s: %+v", args, e)
		}
	}
	if fileText(t, path) != unknown {
		t.Fatal("a refused command changed the file")
	}
}

func TestSwitchListAndGetDraining(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml",
		blockConfig("  switch: [10.77.0.10:5060, \"${SW}:5060\"]\n  switch_drain: [\"${SW}:5060\"]\n"))
	// The two references are the same node also without the variable's value.
	for _, env := range [][]string{nil, {"--env-file", writeFile(t, t.TempDir(), "env", "SW=10.77.0.11\n")}} {
		e, _ := runJSON(t, 0, "", append(switchCmd(path, "list"), env...)...)
		if got := string(e.Result); got != `{"nodes":["10.77.0.10:5060","${SW}:5060"],"draining":["${SW}:5060"]}` {
			t.Errorf("list = %s", got)
		}
	}
	t.Setenv("SW", "10.77.0.11")
	for node, want := range map[string]bool{"10.77.0.10:5060": false, "10.77.0.11:5060": true} {
		if _, res := runJSON(t, 0, "", switchCmd(path, "get "+node)...); res["draining"] != want {
			t.Errorf("get %s = %v, want draining %v", node, res, want)
		}
	}
	if code, out, _ := runCLI(switchCmd(path, "list")...); code != 0 || out != "10.77.0.10:5060\n${SW}:5060\ndraining: ${SW}:5060\ncarrier port: each node's own port\n" {
		t.Errorf("text: %d %q", code, out)
	}
	// Spelled apart, the drained node is still named as edge.switch has it.
	apart := writeFile(t, t.TempDir(), "freesbc.yaml",
		blockConfig("  switch: [10.77.0.10:5060, 10.77.0.11:5060]\n  switch_drain: [\"${SW}:5060\"]\n"))
	if e, _ := runJSON(t, 0, "", switchCmd(apart, "list")...); string(e.Result) != `{"nodes":["10.77.0.10:5060","10.77.0.11:5060"],"draining":["10.77.0.11:5060"]}` {
		t.Errorf("list = %s", e.Result)
	}
}
