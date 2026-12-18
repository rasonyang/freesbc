package yamledit

import (
	"testing"

	"github.com/goccy/go-yaml"
)

func TestScalarRoundTripTable(t *testing.T) {
	// Required cases from issue #414 "Done when":
	// an IPv6 address with a port, 0x10, null, ~, true, 1e3, an empty string,
	// a value with ": " in it, a value with " #" in it, plus extra tricky cases.
	cases := []struct {
		name      string
		val       string
		wantPlain bool // expected plain in block context
	}{
		{"ipv6_with_port", "[2001:db8::1]:5060", false},
		{"hex_int", "0x10", false},
		{"null_word", "null", false},
		{"tilde_null", "~", false},
		{"bool_true", "true", false},
		{"bool_false", "false", false},
		{"sci_float", "1e3", false},
		{"empty", "", false},
		{"colon_space", "a: b", false},
		{"space_hash", "a #b", false},
		{"plain_host_port", "198.51.100.10:16060", true},
		{"plain_off", "off", true},
		{"plain_optional", "optional", true},
		{"plain_path", "/etc/freesbc/cert.pem", true},
		{"leading_space", " foo", false},
		{"trailing_space", "foo ", false},
		{"newline", "line1\nline2", false},
		{"leading_double_quote", `"hi"`, false},
		{"double_quote_mid", `say "hi"\bye`, true},
		{"non_ascii", "café — 中文", true},
		{"decimal_int", "5060", false},
		{"negative_int", "-1", false},
		{"inf_float", ".inf", false},
		{"nan_float", ".nan", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := String(tc.val)

			// 1. Standalone scalar
			rendered := formatScalar(s, quotePlain, ctxBlock)
			isPlain := len(rendered) == 0 || (rendered[0] != '"' && rendered[0] != '\'')
			if tc.val == "" {
				isPlain = false
			}
			if isPlain != tc.wantPlain {
				t.Errorf("formatScalar(%q, block) = %s (plain=%v, want %v)", tc.val, rendered, isPlain, tc.wantPlain)
			}
			var gotScalar any
			if err := yaml.Unmarshal([]byte(rendered+"\n"), &gotScalar); err != nil {
				t.Fatalf("unmarshal standalone %s: %v", rendered, err)
			}
			if gs, ok := gotScalar.(string); !ok || gs != tc.val {
				t.Fatalf("standalone decoded to %#v (%T), want %q", gotScalar, gotScalar, tc.val)
			}

			// 2. Flow list item
			flowRendered := formatScalar(s, quotePlain, ctxFlowSeq)
			var gotList []any
			if err := yaml.Unmarshal([]byte("["+flowRendered+"]\n"), &gotList); err != nil {
				t.Fatalf("unmarshal list [%s]: %v", flowRendered, err)
			}
			if len(gotList) != 1 {
				t.Fatalf("list len = %d, want 1", len(gotList))
			}
			if gs, ok := gotList[0].(string); !ok || gs != tc.val {
				t.Fatalf("list item decoded to %#v (%T), want %q", gotList[0], gotList[0], tc.val)
			}

			// 3. Mapping field
			var gotMap map[string]any
			if err := yaml.Unmarshal([]byte("field: "+rendered+" # trailing\n"), &gotMap); err != nil {
				t.Fatalf("unmarshal map field %s: %v", rendered, err)
			}
			if gs, ok := gotMap["field"].(string); !ok || gs != tc.val {
				t.Fatalf("mapping field decoded to %#v (%T), want %q", gotMap["field"], gotMap["field"], tc.val)
			}
		})
	}
}

func TestScalarQuotingStylePreservation(t *testing.T) {
	// Single-quoted preserved when safe, falls back to double-quoted for newline.
	if got := formatScalar(String("hello 'world'"), quoteSingle, ctxBlock); got != "'hello ''world'''" {
		t.Fatalf("single quote = %s", got)
	}
	if got := formatScalar(String("line1\nline2"), quoteSingle, ctxBlock); got != `"line1\nline2"` {
		t.Fatalf("single quote fallback = %s", got)
	}
	// Double-quoted preserved.
	if got := formatScalar(String("10.0.0.5:5060"), quoteDouble, ctxFlowSeq); got != `"10.0.0.5:5060"` {
		t.Fatalf("double quote = %s", got)
	}
	// Int and bool are never quoted even if previous token was quoted.
	if got := formatScalar(Int(5080), quoteDouble, ctxBlock); got != "5080" {
		t.Fatalf("int = %s, want 5080", got)
	}
	if got := formatScalar(Bool(true), quoteSingle, ctxBlock); got != "true" {
		t.Fatalf("bool = %s, want true", got)
	}
}
