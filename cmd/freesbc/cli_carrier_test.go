package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/freesbc/freesbc/internal/app"
	"github.com/freesbc/freesbc/internal/config"
)

// carrierCmd splits args at spaces and adds the file.
func carrierCmd(path, args string) []string {
	return append(append([]string{"carrier"}, strings.Fields(args)...), "-c", path)
}

// replaceOnce is body with the one from in it replaced by to.
func replaceOnce(t *testing.T, body, from, to string) string {
	t.Helper()
	if strings.Count(body, from) != 1 {
		t.Fatalf("%q is not in the file once", from)
	}
	return strings.Replace(body, from, to, 1)
}

const (
	exampleMobile = "    mobile:    198.51.100.10:16060    # must equal the switch gateway's host[:port]\n"
	exampleFixed  = "    fixed:     198.51.100.11:16060    # name is stamped as X-FreeSBC-Carrier on inbound calls\n"
	exampleLast   = "      # client_key:  /etc/freesbc/client.key\n"
	exampleSrtp   = "      srtp: required                  # SDES-SRTP toward this carrier: off (default) | optional | required; needs tls\n"
)

// Every verb changes its own lines of the shipped example and nothing else.
func TestCarrierGolden(t *testing.T) {
	_, example := exampleConfig(t)
	after := func(add string) [2]string { return [2]string{exampleLast, exampleLast + add} }
	for _, tc := range []struct {
		name, args string
		edit       [2]string // from and to; empty is no change
		warnings   []string
	}{
		{"add string", "add lab --host 192.0.2.10:5070", after("    lab: 192.0.2.10:5070\n"), nil},
		{"add default fields", "add lab --host sip.lab.example --transport udp --srtp off", after("    lab: sip.lab.example\n"), nil},
		{"add mapping", "add lab --host sip.lab.example --transport tls --srtp required --ca-file /ca.pem",
			after("    lab:\n      host: sip.lab.example\n      transport: tls\n      ca_file: /ca.pem\n      srtp: required\n"), nil},
		{"add IPv6", "add v6 --host [2001:db8::1]:5060", after(`    v6: "[2001:db8::1]:5060"` + "\n"), nil},
		{"set string", "set fixed --host 198.51.100.12:16060",
			[2]string{"fixed:     198.51.100.11:16060", "fixed:     198.51.100.12:16060"}, []string{"carrier_source_dropped"}},
		{"set one field of a mapping", "set secure --host sip.secure-carrier.com --transport tls --srtp optional --ca-file /etc/freesbc/secure-carrier-ca.pem",
			[2]string{exampleSrtp, strings.Replace(exampleSrtp, "required ", "optional ", 1)}, nil},
		{"update one line", "update secure --srtp optional",
			[2]string{exampleSrtp, strings.Replace(exampleSrtp, "required ", "optional ", 1)}, nil},
		{"update to mapping", "update fixed --transport tcp",
			[2]string{exampleFixed, "    fixed:    # name is stamped as X-FreeSBC-Carrier on inbound calls\n      host: 198.51.100.11:16060\n      transport: tcp\n"},
			[]string{"carrier_source_dropped"}},
		{"update removes a field", "update secure --no-ca-file",
			[2]string{"      ca_file: /etc/freesbc/secure-carrier-ca.pem   # replaces the system roots; optional\n", ""}, nil},
		{"delete", "delete mobile", [2]string{exampleMobile, ""}, []string{"carrier_source_dropped"}},
		{"source add", "source add 192.0.2.20 192.0.2.64/28",
			[2]string{exampleLast, exampleLast + "  carrier_sources: [192.0.2.20, 192.0.2.64/28]\n"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, t.TempDir(), "freesbc.yaml", example)
			env, res := runJSON(t, 0, "", carrierCmd(path, tc.args)...)
			if want := replaceOnce(t, example, tc.edit[0], tc.edit[1]); fileText(t, path) != want {
				t.Errorf("file:\n%s", fileText(t, path))
			}
			if got := res["reload"].(map[string]any)["class"]; got != "hot" {
				t.Errorf("class %v", got)
			}
			if got := warningCodes(env); !slices.Equal(got, tc.warnings) {
				t.Errorf("warnings %+v, want %v", env.Warnings, tc.warnings)
			}
			runJSON(t, 0, "", "check", "-c", path)
		})
	}
}

// update converts to a mapping and back; the key line's comment stays, and so
// does the commented-out carrier_sources example through every source verb.
func TestCarrierRoundTrip(t *testing.T) {
	path, example := exampleConfig(t)
	runJSON(t, 0, "", carrierCmd(path, "update fixed --transport tcp")...)
	runJSON(t, 0, "", carrierCmd(path, "update fixed --transport udp")...)
	want := replaceOnce(t, example, exampleFixed, "    fixed: 198.51.100.11:16060    # name is stamped as X-FreeSBC-Carrier on inbound calls\n")
	if fileText(t, path) != want {
		t.Errorf("after to mapping and back:\n%s", fileText(t, path))
	}

	sources := func(list string) string { return replaceOnce(t, want, exampleLast, exampleLast+list) }
	for _, tc := range []struct{ args, list string }{
		{"source add 192.0.2.20", "  carrier_sources: [192.0.2.20]\n"},
		{"source add 192.0.2.64/28", "  carrier_sources: [192.0.2.20, 192.0.2.64/28]\n"},
		{"source set 192.0.2.99 192.0.2.64/28", "  carrier_sources: [192.0.2.64/28, 192.0.2.99]\n"},
		{"source delete 192.0.2.64/28", "  carrier_sources: [192.0.2.99]\n"},
		{"source delete 192.0.2.99/32", ""}, // the last entry takes the key with it
	} {
		runJSON(t, 0, "", carrierCmd(path, tc.args)...)
		if fileText(t, path) != sources(tc.list) {
			t.Errorf("%s:\n%s", tc.args, fileText(t, path))
		}
	}
}

func TestCarrierDeleteLast(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carriers:\n    a: a.example   # one\n")
	runJSON(t, 0, "", carrierCmd(path, "delete a")...)
	if want := edgeConfig + "  carriers: {}\n"; fileText(t, path) != want {
		t.Errorf("file:\n%s", fileText(t, path))
	}
	runJSON(t, 0, "", carrierCmd(path, "add t --host t.example --transport tls")...)
	if want := edgeConfig + "  carriers:\n    t:\n      host: t.example\n      transport: tls\n"; fileText(t, path) != want {
		t.Errorf("file:\n%s", fileText(t, path))
	}
}

func TestCarrierListAndGet(t *testing.T) {
	path, _ := exampleConfig(t)
	env, _ := runJSON(t, 0, "", carrierCmd(path, "list")...)
	const want = `{"carriers":[` +
		`{"name":"carrier-a","host":"sip.carrier-a.com","transport":"udp","srtp":"off","form":"string"},` +
		`{"name":"fixed","host":"198.51.100.11:16060","transport":"udp","srtp":"off","form":"string"},` +
		`{"name":"mobile","host":"198.51.100.10:16060","transport":"udp","srtp":"off","form":"string"},` +
		`{"name":"secure","host":"sip.secure-carrier.com","transport":"tls","srtp":"required","ca_file":"/etc/freesbc/secure-carrier-ca.pem","form":"mapping"}]}`
	if string(env.Result) != want || env.Command != "carrier list" {
		t.Errorf("list: %s %s", env.Command, env.Result)
	}
	if code, out, _ := runCLI(carrierCmd(path, "get secure")...); code != 0 ||
		out != "secure: sip.secure-carrier.com transport=tls srtp=required ca_file=/etc/freesbc/secure-carrier-ca.pem\n" {
		t.Errorf("get: %d %q", code, out)
	}
	if env, _ := runJSON(t, 3, "", carrierCmd(path, "get nobody")...); env.Errors[0].Code != app.CodeNotFound || env.Errors[0].Key != "edge.carriers.nobody" {
		t.Errorf("get: %+v", env.Errors)
	}
	if env, _ := runJSON(t, 0, "", carrierCmd(path, "source list")...); string(env.Result) != `{"sources":[]}` || env.Command != "carrier source list" {
		t.Errorf("source list: %s %s", env.Command, env.Result)
	}
	empty := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig)
	if env, _ := runJSON(t, 0, "", carrierCmd(empty, "list")...); string(env.Result) != `{"carriers":[]}` {
		t.Errorf("list: %s", env.Result)
	}
}

func TestCarrierNamesThatAreNotPlainText(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig)
	for i, name := range []string{"123", "a.b.c", "null", "true", "1.5", "007"} {
		host := []string{"a", "b", "c", "d", "e", "f"}[i] + ".example"
		runJSON(t, 0, "", "carrier", "add", name, "--host", host, "-c", path)
		if env, res := runJSON(t, 0, "", "carrier", "get", name, "-c", path); res["host"] != host {
			t.Errorf("get %s: %s", name, env.Result)
		}
		runJSON(t, 3, "", "carrier", "add", name, "--host", host, "-c", path)
		runJSON(t, 0, "", "carrier", "update", name, "--transport", "tcp", "-c", path)
		runJSON(t, 0, "", "carrier", "delete", name, "-c", path)
	}
	if want := edgeConfig + "  carriers: {}\n"; fileText(t, path) != want {
		t.Errorf("file:\n%s", fileText(t, path))
	}
}

func TestCarrierIdempotency(t *testing.T) {
	path, example := exampleConfig(t)
	same := func(exit int, args string, code string) {
		t.Helper()
		before := fileText(t, path)
		env, res := runJSON(t, exit, "", carrierCmd(path, args)...)
		if exit == 0 && (res["changed"] != false || res["written"] != false) {
			t.Errorf("%s: %s", args, env.Result)
		}
		if code != "" && env.Errors[0].Code != code {
			t.Errorf("%s: %+v", args, env.Errors)
		}
		if fileText(t, path) != before {
			t.Errorf("%s changed the file", args)
		}
	}
	same(3, "add fixed --host 192.0.2.10", app.CodeAlreadyExists)
	runJSON(t, 0, "", carrierCmd(path, "add lab --host 192.0.2.10")...)
	same(3, "add lab --host 192.0.2.10", app.CodeAlreadyExists)
	same(0, "set lab --host 192.0.2.10", "")
	same(0, "set fixed --host 198.51.100.11:16060 --transport udp --srtp off", "")
	same(0, "set secure --host SIP.secure-carrier.com. --transport tls --srtp required --ca-file /etc/freesbc/secure-carrier-ca.pem", "")
	same(0, "update secure --srtp required", "")
	same(0, "update fixed --no-ca-file", "")
	same(3, "update nobody --srtp off", app.CodeNotFound)
	same(3, "delete nobody", app.CodeNotFound)
	same(0, "delete nobody --if-exists", "")
	runJSON(t, 0, "", carrierCmd(path, "delete lab")...)
	if fileText(t, path) != example {
		t.Errorf("add then delete:\n%s", fileText(t, path))
	}

	runJSON(t, 0, "", carrierCmd(path, "source add 192.0.2.20 10.9.1.5/24 --confirm-risk carrier_source_wide")...)
	same(3, "source add 192.0.2.20/32", app.CodeAlreadyExists)
	same(3, "source add 10.9.1.0/24", app.CodeAlreadyExists)
	same(0, "source set 10.9.1.200/24 ::ffff:192.0.2.20", "")
	same(3, "source delete 192.0.2.21", app.CodeNotFound)
	same(0, "source delete 192.0.2.21 --if-exists", "")

	// A written port is part of the value.
	runJSON(t, 0, "", carrierCmd(path, "add dns --host sip.dns.example")...)
	if _, res := runJSON(t, 0, "", carrierCmd(path, "set dns --host sip.dns.example:5060")...); res["changed"] != true {
		t.Error("host and host:5060 are the same")
	}
}

func TestCarrierSetOverAMapping(t *testing.T) {
	mapping := func(entry string) string { return edgeConfig + "  carriers:\n    a:\n" + entry }
	const full = "      host: a.example   # h\n      transport: tls   # t\n      srtp: optional   # s\n      ca_file: /ca.pem   # c\n"
	for _, tc := range []struct{ name, body, args, want, removed string }{
		{"to udp", full, "set a --host a.example", "", "transport, ca_file, srtp"},
		{"keeps what it names", full, "set a --host b.example --transport tls", "      host: b.example   # h\n      transport: tls   # t\n", "ca_file, srtp"},
		{"a named default stays a line", full, "set a --host a.example --transport tls --ca-file /ca.pem --srtp off",
			strings.Replace(full, "optional", "off", 1), ""},
		{"a written default goes unlisted", "      host: a.example   # h\n      transport: udp\n      srtp: off\n",
			"set a --host b.example", "", ""},
		{"update keeps a hand-written mapping", "      host: a.example   # h\n      transport: udp   # t\n",
			"update a --host b.example", "      host: b.example   # h\n      transport: udp   # t\n", ""},
		{"update to a named default", "      host: a.example\n      transport: tls\n      srtp: optional   # s\n",
			"update a --srtp off", "      host: a.example\n      transport: tls\n      srtp: off   # s\n", ""},
		{"the pair goes", "      host: a.example\n      transport: tls\n      client_cert: /c\n      client_key: /k\n",
			"update a --no-client-cert", "      host: a.example\n      transport: tls\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, t.TempDir(), "freesbc.yaml", mapping(tc.body))
			env, _ := runJSON(t, 0, "", carrierCmd(path, tc.args)...)
			want := mapping(tc.want)
			if tc.want == "" { // the short form
				host := "a.example"
				if strings.Contains(tc.args, "b.example") {
					host = "b.example"
				}
				want = edgeConfig + "  carriers:\n    a: " + host + "\n"
			}
			if fileText(t, path) != want {
				t.Errorf("file:\n%s", fileText(t, path))
			}
			var got string
			for _, w := range env.Warnings {
				if w.Code == "fields_removed" {
					got = w.Message
					if w.Key != "edge.carriers.a" {
						t.Errorf("key %s", w.Key)
					}
				}
			}
			if (tc.removed == "") != (got == "") || !strings.Contains(got, tc.removed) {
				t.Errorf("fields_removed %q, want %q", got, tc.removed)
			}
		})
	}
}

func TestCarrierRisks(t *testing.T) {
	for _, tc := range []struct{ args, code, key string }{
		{"add lab --host 10.0.0.9", "carrier_non_public_address", "edge.carriers.lab"},
		{"add lab --host 127.0.0.1", "carrier_non_public_address", "edge.carriers.lab"},
		{"add lab --host 169.254.1.1", "carrier_non_public_address", "edge.carriers.lab"},
		{"add lab --host 224.0.0.1", "carrier_non_public_address", "edge.carriers.lab"},
		{"add lab --host 0.1.2.3", "carrier_non_public_address", "edge.carriers.lab"},
		{"add lab --host 10.77.0.2", "carrier_own_address", "edge.carriers.lab"},
		{"add lab --host 10.77.0.10:5999", "carrier_own_address", "edge.carriers.lab"},
		{"add lab --host 203.0.113.7:5999", "carrier_own_address", "edge.carriers.lab"},
		{"source add 192.0.2.0/23", "carrier_source_wide", "edge.carrier_sources[0]"},
		{"source add 2001:db8::/47", "carrier_source_wide", "edge.carrier_sources[0]"},
		{"source add 203.0.113.0/28", "carrier_source_own_address", "edge.carrier_sources[0]"},
		{"source add 127.0.0.1", "carrier_source_own_address", "edge.carrier_sources[0]"},
		{"source add ::1", "carrier_source_own_address", "edge.carrier_sources[0]"},
		{"source add 10.77.0.10", "carrier_source_own_address", "edge.carrier_sources[0]"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			path, example := exampleConfig(t)
			env, res := runJSON(t, 4, "", carrierCmd(path, tc.args)...)
			if len(env.Errors) != 1 {
				t.Fatalf("errors %+v", env.Errors)
			}
			if e := env.Errors[0]; e.Code != app.CodeRisk || e.Confirm != tc.code || e.Key != tc.key || e.Message == "" {
				t.Errorf("%+v", e)
			}
			if res["written"] != false || res["diff"] == "" || fileText(t, path) != example {
				t.Errorf("blocked: %s", env.Result)
			}
			env, _ = runJSON(t, 0, "", carrierCmd(path, tc.args+" --confirm-risk "+tc.code)...)
			if got := warningCodes(env); !slices.Equal(got, []string{tc.code}) || fileText(t, path) == example {
				t.Errorf("confirmed: %v", env.Warnings)
			}
			// A risk the file already has blocks nothing.
			runJSON(t, 0, "", "config", "set", "shield.ban=2h", "-c", path)
		})
	}

	// Every risk of one command is reported at once.
	path, _ := exampleConfig(t)
	env, _ := runJSON(t, 4, "", carrierCmd(path, "source add 10.77.0.0/16 192.0.2.0/24")...)
	var got []string
	for _, e := range env.Errors {
		got = append(got, e.Confirm)
	}
	// One for each own address the prefix covers: private.ip and the switch.
	want := []string{"carrier_source_wide", "carrier_source_own_address", "carrier_source_own_address"}
	if !slices.Equal(got, want) {
		t.Errorf("errors %+v", env.Errors)
	}
}

// A prefix the file already has is raised again only for an address that
// comes to lie in it.
func TestCarrierSourceOwnAddressInstances(t *testing.T) {
	path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carrier_sources: [10.77.0.0/16]\n")
	env, _ := runJSON(t, 4, "", "switch", "add", "10.77.0.11:5060", "-c", path)
	if len(env.Errors) != 1 || env.Errors[0].Confirm != "carrier_source_own_address" ||
		env.Errors[0].Key != "edge.carrier_sources[0]" || !strings.Contains(env.Errors[0].Message, "covers edge.switch[1]:") {
		t.Fatalf("errors %+v", env.Errors)
	}
	runJSON(t, 0, "", "switch", "add", "10.77.0.11:5060", "--confirm-risk", "carrier_source_own_address", "-c", path)

	// Another port of a covered address, a node outside the prefix, and taking
	// covered nodes away, which moves the ones left in the list, raise nothing.
	runJSON(t, 0, "", "switch", "add", "10.77.0.11:5070", "-c", path)
	runJSON(t, 0, "", "switch", "add", "10.78.0.12:5060", "-c", path)
	runJSON(t, 0, "", "switch", "delete", "10.77.0.10:5060", "-c", path)
	runJSON(t, 0, "", "switch", "delete", "10.77.0.11:5060", "10.77.0.11:5070", "-c", path)
}

func TestCarrierRisksNotRaised(t *testing.T) {
	path, _ := exampleConfig(t)
	runJSON(t, 0, "", carrierCmd(path, "source add 192.0.2.0/24 2001:db8::/48")...)

	lab := writeFile(t, t.TempDir(), "freesbc.yaml", strings.Replace(edgeConfig, "203.0.113.7", "192.168.1.7", 1))
	runJSON(t, 0, "", carrierCmd(lab, "add lab --host 10.0.0.9")...)

	loop := writeFile(t, t.TempDir(), "freesbc.yaml", `public: { ip: 127.0.0.1 }
private: { ip: 10.77.0.2 }
edge:
  switch: [127.0.0.1:5070]
  listen: { udp: 5060 }
`)
	runJSON(t, 0, "", carrierCmd(loop, "add lab --host 127.0.0.1:5999")...)
	// The switch node's address is still one a source may not cover.
	env, _ := runJSON(t, 4, "", carrierCmd(loop, "source add 127.0.0.0/24")...)
	if len(env.Errors) != 1 || !strings.Contains(env.Errors[0].Message, "edge.switch[0]") || strings.Contains(env.Errors[0].Message, "loopback") {
		t.Errorf("errors %+v", env.Errors)
	}

	// Neither does the file init writes raise one.
	initPath := filepath.Join(t.TempDir(), "freesbc.yaml")
	if code, _, errOut := runCLI("init", "--non-interactive", "--no-public-lookup", "--switch", "10.77.0.10:5060",
		"--private-ip", "10.77.0.2", "--public-ip", "203.0.113.7", "-c", initPath); code != 0 {
		t.Fatal(errOut)
	}
	written, err := config.Parse([]byte(fileText(t, initPath)))
	if err != nil {
		t.Fatal(err)
	}
	if raised, _ := config.EditRisks(nil, written); len(raised) != 0 {
		t.Errorf("the file init writes raises %+v", raised)
	}
}

func TestCarrierRiskFromAnotherCommand(t *testing.T) {
	private := strings.Replace(edgeConfig, "203.0.113.7", "192.168.1.7", 1) + "  carriers:\n    lab: 10.0.0.9\n"
	path := writeFile(t, t.TempDir(), "freesbc.yaml", private)
	env, _ := runJSON(t, 4, "", "config", "set", "public.ip=203.0.113.7", "-c", path)
	if e := env.Errors[0]; e.Confirm != "carrier_non_public_address" || e.Key != "edge.carriers.lab" || e.Line == 0 {
		t.Errorf("%+v", e)
	}
	runJSON(t, 0, "", "config", "set", "public.ip=203.0.113.7", "--confirm-risk", "carrier_non_public_address", "-c", path)
	// Another field of that carrier raises nothing; another address does.
	runJSON(t, 0, "", carrierCmd(path, "update lab --transport tcp")...)
	runJSON(t, 0, "", carrierCmd(path, "update lab --host 10.0.0.9:5070")...)
	runJSON(t, 4, "", carrierCmd(path, "update lab --host 10.0.0.10")...)

	// The switch commands raise the carrier rules too.
	env, _ = runJSON(t, 4, "", "switch", "add", "10.0.0.9:5060", "-c", path)
	if len(env.Errors) != 1 || env.Errors[0].Confirm != "carrier_own_address" {
		t.Errorf("errors %+v", env.Errors)
	}
}

func TestCarrierValidatorErrors(t *testing.T) {
	path, example := exampleConfig(t)
	for _, tc := range []struct{ args, key, text string }{
		{"add twin --host 198.51.100.11:16060", "edge.carriers.twin", "already used by"},
		{"add x --host x.example --srtp required", "edge.carriers.x.srtp", "needs transport: tls"},
		{"add x --host x.example --transport tls --client-cert /c", "edge.carriers.x", "must be set together"},
		{"add x --host x.example --transport sctp", "edge.carriers.x.transport", "udp, tcp or tls"},
		{"add x --host bad_host", "edge.carriers.x", "host name"},
		{"add unknown --host x.example", "edge.carriers.unknown", "reserved"},
		{"add a!b --host x.example", "edge.carriers", "must match"},
		{"add x --host x.example --ca-file /ca", "edge.carriers.x.ca_file", "only valid with transport: tls"},
		{"update secure --transport udp", "edge.carriers.secure.ca_file", "only valid with transport: tls"},
	} {
		env, _ := runJSON(t, 1, "", carrierCmd(path, tc.args)...)
		found := slices.ContainsFunc(env.Errors, func(e app.Error) bool {
			return e.Code == app.CodeInvalidConfig && e.Key == tc.key && strings.Contains(e.Message, tc.text)
		})
		if !found {
			t.Errorf("%s: %+v", tc.args, env.Errors)
		}
	}
	if fileText(t, path) != example {
		t.Error("the file changed")
	}
}

func TestCarrierUsageErrors(t *testing.T) {
	path, example := exampleConfig(t)
	for _, args := range [][]string{
		{"add", "x"}, {"set", "fixed", "--srtp", "off"}, {"add"}, {"add", "x", "y", "--host", "h"},
		{"update", "fixed"}, {"update", "secure", "--ca-file", "/a", "--no-ca-file"},
		{"update", "secure", "--client-cert", "/c", "--no-client-cert"},
		{"update", "secure", "--client-key", "/k", "--no-client-cert"},
		{"add", "x", "--host", ""}, {"update", "secure", "--ca-file", ""}, {"update", "fixed", "--transport="},
		{"add", "x", "--host", "h", "--no-ca-file"}, {"delete"}, {"get"}, {"list", "x"},
		{"source", "add"}, {"source", "set"}, {"source", "delete"}, {"source", "list", "x"},
		{"source", "add", "sip.example"}, {"source", "add", "10.0.0.0/33"},
		{"source", "add", "192.0.2.1", "192.0.2.1/32"}, {"source", "delete", "${A}", "${A}"},
		{"source"}, {"source", "update"}, {"rename"},
		{"add", "x", "--host", "h", "--apply-timeout", "1s"},
	} {
		full := append([]string{"carrier"}, args...)
		env, _ := runJSON(t, 2, "", append(full, "-c", path)...)
		if env.Errors[0].Code != app.CodeUsage {
			t.Errorf("%q: %+v", args, env.Errors)
		}
	}
	if fileText(t, path) != example {
		t.Error("the file changed")
	}
}

// An env file can be a pipe, as with <(...), which has its content only once.
func TestCarrierSourceEnvFileReadOnce(t *testing.T) {
	body := edgeConfig + "  carrier_sources: [\"${PIPED_NET}\"]\n"
	for _, tc := range []struct {
		exit int
		args string
	}{
		{0, "source add 192.0.2.9"},
		{0, "source set 192.0.2.9"},
		{0, "source delete ${PIPED_NET}"},
		{2, "source add ${PIPED_NET} 198.51.100.0/28"},
		{2, "source set 198.51.100.0/28 ${PIPED_NET}"},
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := w.WriteString("PIPED_NET=198.51.100.0/28\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
		runJSON(t, tc.exit, "", append(carrierCmd(path, tc.args), "--env-file", fmt.Sprintf("/dev/fd/%d", r.Fd()))...)
	}
}

// A ${VAR} is the value it expands to: compared by it, kept as a reference in
// the file and shown as written.
func TestCarrierEnvReferences(t *testing.T) {
	body := edgeConfig + `  carriers:
    a: ${A_HOST}
    b:
      host: ${B_HOST}:5070
      transport: ${B_TRANSPORT}
  carrier_sources:
    - ${NET}   # the range
    - 192.0.2.200   # one
`
	t.Setenv("A_HOST", "SIP.a.example.")
	t.Setenv("B_HOST", "198.51.100.20")
	t.Setenv("B_TRANSPORT", "tcp")
	t.Setenv("NET", "198.51.100.64/28")
	t.Setenv("NEW_HOST", "new.example")
	path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
	noSecret := func(env jsonEnvelope) {
		t.Helper()
		b, _ := json.Marshal(env)
		for _, v := range []string{"SIP.a.example", "sip.a.example", "198.51.100.20", "198.51.100.64"} {
			if strings.Contains(string(b), v) {
				t.Errorf("shows %s: %s", v, b)
			}
		}
	}
	run := func(exit int, args ...string) (jsonEnvelope, map[string]any) {
		t.Helper()
		env, res := runJSON(t, exit, "", append(append([]string{"carrier"}, args...), "-c", path)...)
		return env, res
	}
	env, _ := run(0, "list")
	if want := `{"carriers":[{"name":"a","host":"${A_HOST}","transport":"udp","srtp":"off","form":"string"},` +
		`{"name":"b","host":"${B_HOST}:5070","transport":"${B_TRANSPORT}","srtp":"off","form":"mapping"}]}`; string(env.Result) != want {
		t.Errorf("list: %s", env.Result)
	}
	if env, _ := run(0, "source", "list"); string(env.Result) != `{"sources":["${NET}","192.0.2.200"]}` {
		t.Errorf("source list: %s", env.Result)
	}
	for _, args := range [][]string{
		{"set", "a", "--host", "sip.a.example"},
		{"set", "b", "--host", "198.51.100.20:5070", "--transport", "tcp"},
		{"update", "b", "--host", "${B_HOST}:5070"},
		{"source", "set", "198.51.100.70/28", "192.0.2.200"},
	} {
		env, res := run(0, args...)
		if res["changed"] != false || fileText(t, path) != body {
			t.Errorf("%v: %s\n%s", args, env.Result, fileText(t, path))
		}
	}

	// What stays keeps its reference; what is new is written as given.
	env, _ = run(0, "update", "b", "--host", "198.51.100.20:5070", "--srtp", "off", "--transport", "udp", "--dry-run")
	noSecret(env)
	run(0, "set", "b", "--host", "198.51.100.20:5071", "--transport", "tcp")
	if !strings.Contains(fileText(t, path), "host: 198.51.100.20:5071\n      transport: ${B_TRANSPORT}\n") {
		t.Errorf("file:\n%s", fileText(t, path))
	}
	env, _ = run(0, "set", "a", "--host", "${NEW_HOST}")
	noSecret(env)
	if !strings.Contains(fileText(t, path), "a: ${NEW_HOST}\n") {
		t.Errorf("file:\n%s", fileText(t, path))
	}
	env, _ = run(3, "source", "add", "198.51.100.64/28")
	if strings.Contains(env.Errors[0].Message, "198.51.100.64") || !strings.Contains(env.Errors[0].Message, "${NET}") {
		t.Errorf("%+v", env.Errors)
	}
	// An entry that goes keeps the others in place, with their comments.
	env, _ = run(0, "source", "delete", "198.51.100.64/28", "--dry-run")
	noSecret(jsonEnvelope{Warnings: env.Warnings})
	run(0, "source", "delete", "198.51.100.64/28")
	if !strings.HasSuffix(fileText(t, path), "  carrier_sources:\n    - 192.0.2.200   # one\n") {
		t.Errorf("file:\n%s", fileText(t, path))
	}

	// A flag given as a reference is written as one.
	run(0, "add", "c", "--host", "c.example", "--transport", "tls", "--ca-file", "${CA_DIR}/ca.pem", "--dry-run", "--env-file",
		writeFile(t, t.TempDir(), "env", "CA_DIR=/etc/ca\n"))
	env, _ = run(1, "add", "c", "--host", "${NOT_SET}")
	if env.Errors[0].Code != app.CodeEnvUndefined {
		t.Errorf("%+v", env.Errors)
	}

	// While a variable of a source has no value, the prefix asked for may be
	// the one it holds.
	unset := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carrier_sources: [\"${NOT_SET}\", 192.0.2.200]\n")
	for _, args := range [][]string{{"delete", "192.0.2.201"}, {"delete", "192.0.2.201", "--if-exists"}, {"delete", "${ALSO_NOT}"}, {"add", "192.0.2.201"}} {
		env, _ := runJSON(t, 1, "", append(append([]string{"carrier", "source"}, args...), "-c", unset)...)
		if env.Errors[0].Code != app.CodeEnvUndefined {
			t.Errorf("%v: %+v", args, env.Errors)
		}
	}
	// One that is found elsewhere, or by the reference itself, goes.
	runJSON(t, 0, "", "carrier", "source", "delete", "${NOT_SET}", "-c", unset)
	if want := edgeConfig + "  carrier_sources: [192.0.2.200]\n"; fileText(t, unset) != want {
		t.Errorf("file:\n%s", fileText(t, unset))
	}
}

// list and get read a file that does not validate, and a mutation whose result
// validates repairs it.
func TestCarrierRepairsAFile(t *testing.T) {
	body := edgeConfig + "  carriers:\n    a: {hosts: a.example}\n    b: b.example\n  carrier_sources: [0.0.0.0/4, 192.0.2.1]\n"
	path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
	runJSON(t, 0, "", carrierCmd(path, "list")...)
	runJSON(t, 0, "", carrierCmd(path, "get a")...)
	runJSON(t, 0, "", carrierCmd(path, "source list")...)
	runJSON(t, 1, "", carrierCmd(path, "update b --transport tcp")...)

	fixed := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carriers:\n    a:\n      hosts: a.example\n    b: b.example\n")
	env, _ := runJSON(t, 0, "", carrierCmd(fixed, "set a --host a.example")...)
	if got := warningCodes(env); !slices.Equal(got, []string{"base_invalid"}) {
		t.Errorf("warnings %v", env.Warnings)
	}
	if want := edgeConfig + "  carriers:\n    a: a.example\n    b: b.example\n"; fileText(t, fixed) != want {
		t.Errorf("file:\n%s", fileText(t, fixed))
	}

	wide := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carrier_sources: [0.0.0.0/4, 192.0.2.1]\n")
	runJSON(t, 0, "", carrierCmd(wide, "source delete 0.0.0.0/4")...)
	if want := edgeConfig + "  carrier_sources: [192.0.2.1]\n"; fileText(t, wide) != want {
		t.Errorf("file:\n%s", fileText(t, wide))
	}

	broken := writeFile(t, t.TempDir(), "freesbc.yaml", "edge: [\n")
	for _, args := range []string{"list", "get a", "source list", "add a --host a.example", "source add 192.0.2.1"} {
		if env, _ := runJSON(t, 1, "", carrierCmd(broken, args)...); env.Errors[0].Code != app.CodeYAMLSyntax {
			t.Errorf("%s: %+v", args, env.Errors)
		}
	}
}

// An update that would leave the short form does not drop what it cannot read:
// the field stays for the validator to name.
func TestCarrierUpdateKeepsMalformedFields(t *testing.T) {
	for _, tc := range []struct{ entry, args, key string }{
		{"{host: a.example, transport: tcp, srtp: [required]}", "--transport udp", "edge.carriers.a.srtp"},
		{"{host: a.example, transport: tls, ca_file: {path: /x.pem}}", "--transport udp", "edge.carriers.a.ca_file"},
		{"{host: a.example, transport: [tls], srtp: required}", "--srtp off", "edge.carriers.a.transport"},
	} {
		body := edgeConfig + "  carriers:\n    a: " + tc.entry + "\n"
		path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
		env, _ := runJSON(t, 1, "", carrierCmd(path, "update a "+tc.args)...)
		if len(env.Errors) != 1 || env.Errors[0].Code != "invalid_config" || env.Errors[0].Key != tc.key {
			t.Errorf("%s: errors %+v", tc.entry, env.Errors)
		}
		if got := fileText(t, path); got != body {
			t.Errorf("%s: file changed:\n%s", tc.entry, got)
		}
	}
}

// What a command names replaces a field that holds a list or a mapping, the
// default included, and set says what it drops of one.
func TestCarrierReplacesMalformedFields(t *testing.T) {
	for _, tc := range []struct {
		entry, args, want string
		removed           bool
	}{
		{"{host: a.example, transport: tls, srtp: [required]}", "update a --srtp off", "{host: a.example, transport: tls, srtp: off}", false},
		{"{host: a.example, transport: [tls]}", "update a --transport udp", "{host: a.example, transport: udp}", false},
		{"{host: a.example, transport: tls, srtp: [required]}", "update a --srtp off --transport udp", "a.example", false},
		{"\n      host: a.example\n      transport: tls\n      srtp:\n        - required", "update a --srtp off",
			"\n      host: a.example\n      transport: tls\n      srtp: off", false},
		{"{host: a.example, transport: tls, srtp: [required]}", "set a --host a.example --transport tls --srtp off",
			"{host: a.example, transport: tls, srtp: off}", false},
		{"{host: a.example, transport: tls, ca_file: {p: /x}}", "set a --host a.example --transport tls",
			"{host: a.example, transport: tls}", true},
		{"{host: a.example, transport: tls, srtp: [required]}", "set a --host a.example --transport tls",
			"{host: a.example, transport: tls}", true},
	} {
		sep := " "
		if strings.HasPrefix(tc.entry, "\n") {
			sep = ""
		}
		path := writeFile(t, t.TempDir(), "freesbc.yaml", edgeConfig+"  carriers:\n    a:"+sep+tc.entry+"\n")
		env, _ := runJSON(t, 0, "", carrierCmd(path, tc.args)...)
		if got, want := fileText(t, path), edgeConfig+"  carriers:\n    a:"+sep+tc.want+"\n"; got != want {
			t.Errorf("%s %s:\n%s\nwant:\n%s", tc.entry, tc.args, got, want)
		}
		if got := slices.Contains(warningCodes(env), app.WarnFieldsRemoved); got != tc.removed {
			t.Errorf("%s %s: warnings %v", tc.entry, tc.args, warningCodes(env))
		}
	}
}

func TestCarrierAddApply(t *testing.T) {
	p := startApplyStub(t, "")
	onWrite(t, p.cfg, func(sum string) { p.set(func() { p.reload.SHA256 = sum }) })
	code, env := p.run(t, "carrier", "add", "lab", "--host", "192.0.2.10", "--apply")
	m := wantApply(t, code, env, ExitOK, "", true, true)
	if env.Command != "carrier add" || m["carrier"].(map[string]any)["name"] != "lab" {
		t.Errorf("%s %s", env.Command, env.Result)
	}
}

// YAML reads the key 007 as the number 7, which is the name Parse gives it.
// The editor matches text, so neither spelling is edited.
func TestCarrierNameYAMLReadsDifferently(t *testing.T) {
	body := edgeConfig + "  carriers:\n    007: a.example\n"
	path := writeFile(t, t.TempDir(), "freesbc.yaml", body)
	for _, args := range []string{"update 7 --transport tcp", "delete 7", "add 007 --host b.example", "set 7 --host b.example"} {
		if env, _ := runJSON(t, 1, "", carrierCmd(path, args)...); env.Errors[0].Code != app.CodeUnsupportedYAML {
			t.Errorf("%s: %+v", args, env.Errors)
		}
	}
	if fileText(t, path) != body {
		t.Errorf("file:\n%s", fileText(t, path))
	}
}
