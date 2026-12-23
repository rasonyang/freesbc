package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func carrierConfig(t *testing.T, public, edge string) *Config {
	t.Helper()
	c, err := Parse([]byte("public: { ip: " + public + " }\nprivate: { ip: 10.77.0.2 }\ntls: { cert: c, key: k }\nedge:\n  listen: { udp: 5060, tls: 5061 }\n  switch: [10.77.0.10:5060]\n" + edge))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func codes(risks []Risk) []string {
	var out []string
	for _, r := range risks {
		out = append(out, r.Code+" "+r.Key)
	}
	return out
}

// One address risk per carrier, and a written loopback or single host is
// judged as the edge would judge a DNS answer.
func TestCarrierRiskInstances(t *testing.T) {
	for _, tc := range []struct {
		name, public, edge string
		want               []string
	}{
		{"private.ip is own, not private", "203.0.113.7", "  carriers: {a: 10.77.0.2}\n", []string{"carrier_own_address edge.carriers.a"}},
		{"private public.ip", "10.1.1.1", "  carriers: {a: 10.0.0.9, b: 100.64.0.1, c: 10.77.0.10:5999}\n", []string{"carrier_own_address edge.carriers.c"}},
		{"DNS name", "203.0.113.7", "  carriers: {a: localhost}\n", nil},
		{"IPv4-mapped", "203.0.113.7", "  carriers: {a: \"::ffff:10.0.0.9\"}\n", []string{"carrier_non_public_address edge.carriers.a"}},
		{"widths", "203.0.113.7", "  carrier_sources: [192.0.2.0/24, \"2001:db8::/48\", 11.0.0.0/8, \"::ffff:198.18.0.0/119\"]\n",
			[]string{"carrier_source_wide edge.carrier_sources[2]", "carrier_source_wide edge.carrier_sources[3]"}},
		{"one instance per prefix", "203.0.113.7", "  carrier_sources: [10.1.2.3/16, 10.1.0.0/16]\n",
			[]string{"carrier_source_wide edge.carrier_sources[0]"}},
		{"mapped loopback", "203.0.113.7", "  carrier_sources: [\"::ffff:127.0.0.2\"]\n", []string{"carrier_source_own_address edge.carrier_sources[0]"}},
		{"loopback plane", "127.0.0.1", "  carrier_sources: [127.0.0.2, \"::1\"]\n", nil},
	} {
		raised, _ := EditRisks(nil, carrierConfig(t, tc.public, tc.edge))
		if got := codes(raised); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCarrierSourceDropped(t *testing.T) {
	for _, tc := range []struct {
		name, old, next string
		want            []string // the keys warned about
	}{
		{"removed", "carriers: {a: 192.0.2.1}", "carriers: {}", []string{"edge.carriers.a"}},
		{"udp to tls", "carriers: {a: 192.0.2.1}", "carriers: {a: {host: 192.0.2.1, transport: tls}}", []string{"edge.carriers.a"}},
		{"port only", "carriers: {a: 192.0.2.1}", "carriers: {a: 192.0.2.1:5070}", nil},
		{"renamed", "carriers: {a: 192.0.2.1}", "carriers: {b: 192.0.2.1}", nil},
		{"a prefix still covers it", "carriers: {a: 192.0.2.1}", "carrier_sources: [192.0.2.0/24]", nil},
		{"DNS name", "carriers: {a: sip.example}", "carriers: {}", nil},
		{"narrowed", "carrier_sources: [192.0.2.0/24]", "carrier_sources: [192.0.2.0/25]", []string{"edge.carrier_sources"}},
		{"widened", "carrier_sources: [192.0.2.0/25]", "carrier_sources: [192.0.2.0/24]", nil},
		{"split in two", "carrier_sources: [192.0.2.0/24]", "carrier_sources: [192.0.2.128/25, 192.0.2.0/26, 192.0.2.64/26]", nil},
		{"a hole", "carrier_sources: [192.0.2.0/24]", "carrier_sources: [192.0.2.128/25, 192.0.2.0/26]", []string{"edge.carrier_sources"}},
		{"a carrier covers one transport only", "carrier_sources: [192.0.2.1]", "carriers: {a: 192.0.2.1}", []string{"edge.carrier_sources"}},
		{"IPv6", `carrier_sources: ["2001:db8::/48"]`, `carrier_sources: ["2001:db8::/49", "2001:db8:0:8000::/49"]`, nil},
	} {
		_, warnings := EditRisks(carrierConfig(t, "203.0.113.7", "  "+tc.old+"\n"), carrierConfig(t, "203.0.113.7", "  "+tc.next+"\n"))
		var got []string
		for _, w := range warnings {
			if w.Code != "carrier_source_dropped" {
				t.Errorf("%s: %+v", tc.name, w)
			}
			got = append(got, w.Key)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Every risk and warning, with each value it names or compares from a ${VAR}
// in a spelling of its own: the redacted message shows none of them, in any
// spelling.
func TestCarrierRiskMessagesShowNoEnvValue(t *testing.T) {
	values := map[string]string{
		"PUB":    "::ffff:203.0.113.7",
		"SW":     "[::ffff:10.77.0.10]:5060",
		"PRIV":   "::ffff:10.77.0.2",
		"LAB":    "::ffff:10.0.0.9",
		"LOOP":   "::ffff:127.0.0.1",
		"LL":     "FE80:0::1",
		"MC":     "[FF02:0::1]:5070",
		"ZERO":   "::ffff:0.1.2.3",
		"ATPRIV": "[::ffff:10.77.0.2]:5999",
		"ATSW":   "10.77.0.10:5998",
		"ATPUB":  "[0:0::ffff:203.0.113.7]:5999",
		"WIDE":   "10.99.3.4/16",
		"OWN":    "::ffff:203.0.113.0/120",
		"LOOPN":  "127.5.5.5/30",
		"T":      "tls",
	}
	for name, v := range values {
		t.Setenv(name, v)
	}
	parse := func(edge string) *Config {
		t.Helper()
		c, err := Parse([]byte("public: { ip: \"${PUB}\" }\nprivate: { ip: \"${PRIV}\" }\ntls: { cert: c, key: k }\nedge:\n  listen: { udp: 5060, tls: 5061 }\n  switch: [\"${SW}\"]\n" + edge))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var leaks []string
	for _, v := range values {
		if v == "tls" {
			continue
		}
		leaks = append(leaks, v)
		host := strings.Trim(v, "[]")
		if ap, err := netip.ParseAddrPort(v); err == nil {
			host = ap.Addr().String()
		} else if pfx, err := netip.ParsePrefix(v); err == nil {
			host = pfx.Addr().String()
			leaks = append(leaks, pfx.Masked().String(), pfx.Masked().Addr().Unmap().String())
		}
		addr := netip.MustParseAddr(host)
		leaks = append(leaks, host, addr.String(), addr.Unmap().String())
	}
	shows := func(msg string) (out []string) {
		for _, v := range leaks {
			if strings.Contains(strings.ToLower(msg), strings.ToLower(v)) {
				out = append(out, v)
			}
		}
		return out
	}
	full := parse(`  carriers:
    lab: ${LAB}
    loop: ${LOOP}
    ll: ${LL}
    mc: ${MC}
    zero: ${ZERO}
    atpriv: ${ATPRIV}
    atsw: ${ATSW}
    atpub: {host: "${ATPUB}", transport: "${T}"}
    lit: 10.77.0.2:5997
  carrier_sources: ["${WIDE}", "${OWN}", "${LOOPN}", 10.77.0.10]
`)
	raised, _ := EditRisks(nil, full)
	_, dropped := EditRisks(full, parse(""))
	want := map[string]int{"carrier_non_public_address": 5, "carrier_own_address": 4, "carrier_source_wide": 1, "carrier_source_own_address": 3}
	got := map[string]int{}
	for _, r := range raised {
		got[r.Code]++
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("raised %v, want %v", got, want)
	}
	if len(dropped) != 13 { // nine literal carriers and four prefixes
		t.Errorf("dropped %d: %+v", len(dropped), dropped)
	}
	for _, r := range raised {
		if msg := full.RedactEnv(r.Message); shows(msg) != nil {
			t.Errorf("%s %s shows %v: %s", r.Code, r.Key, shows(msg), msg)
		}
	}
	empty := parse("")
	for _, w := range dropped {
		// A literal entry that goes is named as written: the message says
		// nothing about a variable that holds the same address.
		if w.Key == "edge.carriers.lit" || strings.HasPrefix(w.Message, "10.77.0.10 ") {
			continue
		}
		if msg := empty.RedactEnv(full.RedactEnv(w.Message)); shows(msg) != nil {
			t.Errorf("%s shows %v: %s", w.Key, shows(msg), msg)
		}
	}
}

func TestCanonicalCarrierHost(t *testing.T) {
	for in, want := range map[string]string{
		"SIP.Example.": "sip.example", "sip.example:5060": "sip.example:5060", "::ffff:10.0.0.1": "10.0.0.1",
		"2001:DB8:0::1": "2001:db8::1", "[2001:DB8::1]:5060": "[2001:db8::1]:5060", "bad host": "bad host",
	} {
		if got := CanonicalCarrierHost(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
