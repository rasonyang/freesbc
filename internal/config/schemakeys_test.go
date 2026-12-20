package config

import (
	"reflect"
	"testing"
)

func schemaKey(t *testing.T, name string) SchemaKey {
	t.Helper()
	k, ok := FindSchemaKey(name)
	if !ok {
		t.Fatalf("%s is not a schema key", name)
	}
	return k
}

func TestFindSchemaKey(t *testing.T) {
	for name, want := range map[string]KeyKind{
		"public":                   KeySection,
		"public.ip":                KeyString,
		"rtp":                      KeyString, // PortRange: one scalar, not min and max
		"shield.ban":               KeyString,
		"edge.listen.udp":          KeyInt,
		"edge.switch":              KeyList,
		"edge.carriers":            KeyMap,
		"edge.allow_insecure_sdes": KeyBool,
		"tls.cert":                 KeyString,
		"hep.tls":                  KeySection, // a pointer inside a pointer
		"hep.redact_auth":          KeyBool,    // *bool
		"hep.capture_id":           KeyInt,
	} {
		if k := schemaKey(t, name); k.Kind != want || k.String() != name {
			t.Errorf("%s: got %s of kind %d, want kind %d", name, k, k.Kind, want)
		}
	}
	for _, name := range []string{"", "nope", "rtp.min", "rtp.Min", "edge.carriers.fixed", "edge.switch[0]", "edge.envRedact", "public.", "Public.ip"} {
		if k, ok := FindSchemaKey(name); ok {
			t.Errorf("%q was found as %s", name, k)
		}
	}
}

func TestSchemaKeyParseInt(t *testing.T) {
	id := schemaKey(t, "hep.capture_id")
	if n, err := id.ParseInt("4294967295"); err != nil || n != 4294967295 {
		t.Errorf("uint32 max: %d, %v", n, err)
	}
	for _, s := range []string{"4294967296", "-1", "0x10", "1.5", ""} {
		if _, err := id.ParseInt(s); err == nil {
			t.Errorf("hep.capture_id took %q", s)
		}
	}
	if n, err := schemaKey(t, "edge.listen.udp").ParseInt("-1"); err != nil || n != -1 {
		t.Errorf("an int key takes -1 and leaves the range to validate: %d, %v", n, err)
	}
}

func TestDecodeValue(t *testing.T) {
	for _, tc := range []struct {
		key, text string
		want      any
	}{
		{"hep.node_name", `"a # b"`, "a # b"},
		{"hep.node_name", "010", "010"}, // the decoder would say 8
		{"hep.node_name", "~", nil},
		{"hep.node_name", "", nil},
		{"hep.node_name", "[a]", []any{"a"}},
		{"edge.listen.udp", "5060", int64(5060)},
		{"edge.listen.udp", `"5060"`, int64(5060)},
		{"edge.listen.udp", "abc", "abc"},
		{"edge.listen.udp", ".INF", ".INF"}, // JSON has no such number
		{"hep.node_name", "-.Inf", "-.Inf"},
		{"edge.switch", "[.inf, -.INF, {a: .NaN}, 1.5]", []any{".inf", "-.inf", map[string]any{"a": ".nan"}, 1.5}},
		{"edge.allow_insecure_sdes", "true", true},
		{"edge.switch", "[10.0.0.1:5060]", []any{"10.0.0.1:5060"}},
		{"edge.carriers", "{}", map[string]any{}},
	} {
		got, err := schemaKey(t, tc.key).DecodeValue(tc.text)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %q = %#v, %v; want %#v", tc.key, tc.text, got, err, tc.want)
		}
	}
	if _, err := schemaKey(t, "edge.carriers").DecodeValue("{a: *b}"); err == nil {
		t.Error("an alias to another part of the file cannot be decoded on its own")
	}
}

func TestDefaultValue(t *testing.T) {
	src := `
public: { ip: "${PUB}" }
private: { ip: 10.77.0.2 }
edge:
  switch: [10.77.0.10:5060]
  listen: { udp: 5060 }
shield: { register_ban: "${RB}" }
`
	env := map[string]string{"PUB": "203.0.113.7", "RB": "10/10m"}
	c, err := ParseWithEnv([]byte(src), func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]any{
		"public.bind":              "${PUB}", // never the expanded value
		"shield.register_ban_aor":  "10/10m", // not ${RB}, which happens to hold the same
		"rtp":                      "20000-29999",
		"shield.ban":               "1h0m0s",
		"shield.max_sessions":      5000,
		"edge.srtp":                "off",
		"edge.allow_insecure_sdes": false,
		"edge.listen.tcp":          nil,
		"edge.carriers":            nil,
		"edge.advertise":           nil,
		"hep":                      nil,
		"hep.redact_auth":          nil, // no hep section, so nothing applies it
		"tls.cert":                 nil,
	} {
		got, ok := c.DefaultValue(schemaKey(t, name))
		if ok != (want != nil) || (ok && got != want) {
			t.Errorf("default of %s = %#v, %v; want %#v", name, got, ok, want)
		}
	}
	shield, ok := c.DefaultValue(schemaKey(t, "shield"))
	if m, _ := shield.(map[string]any); !ok || m["rate_limit"] != "20/s per_ip" {
		t.Errorf("default of shield = %#v, want a mapping of its defaults", shield)
	}
}
