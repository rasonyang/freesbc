package yamledit

import (
	"errors"
	"os"
	"testing"
)

func TestLocateAndGetExampleYAML(t *testing.T) {
	src, err := os.ReadFile("../../freesbc.example.yaml")
	if err != nil {
		t.Fatalf("read freesbc.example.yaml: %v", err)
	}

	// Locate mapping key: edge.carriers.secure.transport (line 90, col 7).
	loc, err := Locate(src, KeyPath("edge", "carriers", "secure", "transport"))
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if !loc.Found || loc.Ancestor || loc.Line != 90 || loc.Column != 7 {
		t.Fatalf("got %+v, want Line=90 Column=7 Found=true", loc)
	}

	// Locate flow list item: edge.switch[0] (line 43, col 12).
	loc, err = Locate(src, Path{Key("edge"), Key("switch"), Index(0)})
	if err != nil {
		t.Fatalf("Locate switch[0]: %v", err)
	}
	if !loc.Found || loc.Line != 43 || loc.Column != 12 {
		t.Fatalf("got %+v, want Line=43 Column=12 Found=true", loc)
	}

	// Locate absent key returns ErrNotFound.
	if _, err := Locate(src, KeyPath("edge", "carrier_sources")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Locate absent: got %v, want ErrNotFound", err)
	}

	// Get scalar as written (padded short form with trailing comment).
	got, err := Get(src, KeyPath("edge", "carriers", "mobile"))
	if err != nil {
		t.Fatalf("Get mobile: %v", err)
	}
	if got != "198.51.100.10:16060" {
		t.Fatalf("Get mobile = %q, want %q", got, "198.51.100.10:16060")
	}

	// Get flow sequence.
	got, err = Get(src, KeyPath("edge", "switch"))
	if err != nil {
		t.Fatalf("Get switch: %v", err)
	}
	if got != "[10.77.0.10:5060]" {
		t.Fatalf("Get switch = %q, want %q", got, "[10.77.0.10:5060]")
	}

	// Get flow sequence item.
	got, err = Get(src, Path{Key("edge"), Key("switch"), Index(0)})
	if err != nil {
		t.Fatalf("Get switch[0]: %v", err)
	}
	if got != "10.77.0.10:5060" {
		t.Fatalf("Get switch[0] = %q, want %q", got, "10.77.0.10:5060")
	}
}

func TestLocateLabel(t *testing.T) {
	example, err := os.ReadFile("../../freesbc.example.yaml")
	if err != nil {
		t.Fatalf("read freesbc.example.yaml: %v", err)
	}

	t.Run("switch_index", func(t *testing.T) {
		loc, err := LocateLabel(example, "edge.switch[0]")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if !loc.Found || loc.Ancestor || loc.Line != 43 || loc.Column != 12 {
			t.Fatalf("got %+v, want Line=43 Column=12 Found=true", loc)
		}
	})

	t.Run("nested_carrier_field", func(t *testing.T) {
		loc, err := LocateLabel(example, "edge.carriers.secure.transport")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if !loc.Found || loc.Ancestor || loc.Line != 90 || loc.Column != 7 {
			t.Fatalf("got %+v, want Line=90 Column=7 Found=true", loc)
		}
	})

	t.Run("dotted_carrier_name", func(t *testing.T) {
		src := []byte("edge:\n  carriers:\n    my:\n      transport: udp\n    my.carrier:\n      host: sip.example.com\n      transport: tls\n")
		loc, err := LocateLabel(src, "edge.carriers.my.carrier.transport")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if !loc.Found || loc.Ancestor || loc.Line != 7 || loc.Column != 7 {
			t.Fatalf("got %+v, want Line=7 Column=7 Found=true", loc)
		}
		if loc.Matched.String() != "edge.carriers.my.carrier.transport" || len(loc.Matched) != 4 {
			t.Fatalf("Matched = %#v, want 4 segments", loc.Matched)
		}
		// Locate with explicit Path also resolves dotted key as one segment.
		loc2, err := Locate(src, KeyPath("edge", "carriers", "my.carrier", "transport"))
		if err != nil {
			t.Fatalf("Locate: %v", err)
		}
		if loc2.Line != 7 || loc2.Column != 7 {
			t.Fatalf("Locate got %+v, want Line=7 Column=7", loc2)
		}
	})

	t.Run("quoted_dotted_carrier_name", func(t *testing.T) {
		src := []byte("edge:\n  carriers:\n    \"my.carrier\":\n      transport: tls\n")
		loc, err := LocateLabel(src, "edge.carriers.my.carrier.transport")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if !loc.Found || loc.Line != 4 || loc.Column != 7 {
			t.Fatalf("got %+v, want Line=4 Column=7 Found=true", loc)
		}
	})

	t.Run("absent_key_falls_back_to_ancestor", func(t *testing.T) {
		loc, err := LocateLabel(example, "edge.carriers.secure.client_cert")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if loc.Found || !loc.Ancestor || loc.Line != 88 || loc.Column != 5 {
			t.Fatalf("got %+v, want Ancestor=true Line=88 Column=5", loc)
		}
		if len(loc.Matched) != 3 || loc.Matched[2].Key != "secure" {
			t.Fatalf("Matched = %#v", loc.Matched)
		}
	})

	t.Run("absent_index_falls_back_to_sequence", func(t *testing.T) {
		loc, err := LocateLabel(example, "edge.switch[2]")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if loc.Found || !loc.Ancestor || loc.Line != 43 || loc.Column != 3 {
			t.Fatalf("got %+v, want Ancestor=true Line=43 Column=3", loc)
		}
	})

	t.Run("absent_top_level_key", func(t *testing.T) {
		loc, err := LocateLabel(example, "shield.ban")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if loc.Found || loc.Ancestor || loc.Line != 0 || loc.Column != 0 {
			t.Fatalf("got %+v, want zero Location", loc)
		}
	})

	t.Run("label_deeper_than_scalar_falls_back_to_scalar", func(t *testing.T) {
		loc, err := LocateLabel(example, "edge.carriers.mobile.host")
		if err != nil {
			t.Fatalf("LocateLabel: %v", err)
		}
		if loc.Found || !loc.Ancestor || loc.Line != 83 || loc.Column != 5 {
			t.Fatalf("got %+v, want Ancestor=true Line=83 Column=5", loc)
		}
	})
}
