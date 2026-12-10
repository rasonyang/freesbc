package sip

import (
	"fmt"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
)

// capMsg builds a raw request: the six headers every request here carries,
// then the given lines, each written as is.
func capMsg(lines ...string) string {
	var b strings.Builder
	b.WriteString("INVITE sip:b@example.com SIP/2.0\r\n")
	b.WriteString("From: <sip:a@example.com>;tag=1\r\nTo: <sip:b@example.com>\r\nCall-ID: c1\r\n")
	b.WriteString("CSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n")
	for _, l := range lines {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.String()
}

// capBase is the number of headers capMsg writes itself.
const capBase = 6

func repeat(n int, f func(i int) string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

func viaLine(i int) string {
	return fmt.Sprintf("Via: SIP/2.0/UDP 192.0.2.%d:5060;branch=z9hG4bK%d", i%250+1, i)
}

func viaEntry(i int) string {
	return fmt.Sprintf("SIP/2.0/UDP 192.0.2.%d:5060;branch=z9hG4bK%d", i%250+1, i)
}

func xLines(n int) []string {
	return repeat(n, func(i int) string { return fmt.Sprintf("X-Pad-%d: v", i) })
}

// sized pads prefix with a's to exactly n bytes.
func sized(prefix string, n int) string {
	return prefix + strings.Repeat("a", n-len(prefix))
}

// contactLine is a Contact as sipgo writes it back, n bytes long.
func contactLine(n int) string {
	return sized("Contact: <sip:a@192.0.2.1>;+sip.instance=\"<urn:uuid:00000000-0000-1000-8000-000000000001>\";p=", n)
}

func joinLists(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func parseCap(t *testing.T, raw string) sip.Message {
	t.Helper()
	msg, err := sip.ParseMessage([]byte(raw))
	if err != nil {
		t.Fatalf("sipgo rejects the fixture: %v\n%s", err, raw)
	}
	return msg
}

func TestOverLimit(t *testing.T) {
	commaVias := func(n int) string {
		return "Via: " + strings.Join(repeat(n, viaEntry), ", ")
	}
	// A Via list with no parameters parses as one Via whose host holds the
	// rest of the list.
	paramlessVias := func(n int) string {
		return "Via: " + strings.Join(repeat(n, func(i int) string { return fmt.Sprintf("SIP/2.0/UDP h%d", i) }), ", ")
	}
	routes := func(name string, n int) []string {
		return repeat(n, func(i int) string { return fmt.Sprintf("%s: <sip:p%d.example.com;lr>", name, i) })
	}
	commaRoutes := func(name string, n int) string {
		return name + ": " + strings.Join(repeat(n, func(i int) string { return fmt.Sprintf("<sip:p%d.example.com;lr>", i) }), ", ")
	}
	cases := []struct {
		name  string
		lines []string
		want  Limit
		count int
	}{
		{"plain", []string{viaLine(0)}, LimitNone, 0},

		{"via at cap", repeat(maxVia, viaLine), LimitNone, 0},
		{"via over cap", repeat(maxVia+1, viaLine), limitVia, maxVia + 1},
		{"via comma list at cap", []string{commaVias(maxVia)}, LimitNone, 0},
		{"via comma list over cap", []string{commaVias(maxVia + 1)}, limitVia, maxVia + 1},
		{"via compact form over cap", repeat(maxVia+1, func(i int) string { return "v: " + viaEntry(i) }), limitVia, maxVia + 1},
		{"via paramless list at cap", []string{paramlessVias(maxVia)}, LimitNone, 0},
		{"via paramless list over cap", []string{paramlessVias(maxVia + 1)}, limitVia, maxVia + 1},
		{"via lines and a list", []string{commaVias(10), commaVias(maxVia - 9)}, limitVia, maxVia + 1},

		{"route at cap", routes("Route", maxRoute), LimitNone, 0},
		{"route over cap", routes("Route", maxRoute+1), limitRoute, maxRoute + 1},
		{"route comma list over cap", []string{commaRoutes("Route", maxRoute+1)}, limitRoute, maxRoute + 1},
		// A comma inside angle brackets is part of the URI.
		{"route comma in brackets", repeat(maxRoute, func(i int) string {
			return fmt.Sprintf("Route: <sip:a,b%d@p.example.com;lr>", i)
		}), LimitNone, 0},

		{"record-route at cap", routes("Record-Route", maxRecordRoute), LimitNone, 0},
		{"record-route over cap", routes("Record-Route", maxRecordRoute+1), limitRecordRoute, maxRecordRoute + 1},
		{"record-route comma list over cap", []string{commaRoutes("Record-Route", maxRecordRoute+1)},
			limitRecordRoute, maxRecordRoute + 1},

		{"headers at cap", xLines(maxHeaders - capBase), LimitNone, 0},
		{"headers over cap", xLines(maxHeaders - capBase + 1), limitHeaders, maxHeaders + 1},
		// Via entries count toward the total one by one.
		{"headers over cap by via entries", append(xLines(maxHeaders-capBase-maxVia+1), commaVias(maxVia)),
			limitHeaders, maxHeaders + 1},
		// Contact entries too.
		{"headers over cap by contact entries", append(xLines(maxHeaders-capBase-1),
			"Contact: <sip:a@192.0.2.1>, <sip:b@192.0.2.2>"), limitHeaders, maxHeaders + 1},
		// A folded header is one header however many lines it spans.
		{"folded header is one", append(xLines(maxHeaders-capBase-1), "Subject: a"+strings.Repeat("\r\n b", 50)),
			LimitNone, 0},
		// The specific cap wins over the total.
		{"via and headers over", joinLists(repeat(maxVia+1, viaLine), xLines(maxHeaders)), limitVia, maxVia + 1},
		{"route before record-route", joinLists(routes("Record-Route", maxRecordRoute+1), routes("Route", maxRoute+1)),
			limitRoute, maxRoute + 1},

		{"header line at cap", []string{sized("X-Long: ", maxHeaderLine)}, LimitNone, 0},
		{"header line over cap", []string{sized("X-Long: ", maxHeaderLine+1)}, limitHeaderLine, maxHeaderLine + 1},
		// A typed header is measured as sipgo writes it back; these lines
		// are written in that form.
		{"typed header at cap", []string{contactLine(maxHeaderLine)}, LimitNone, 0},
		{"typed header over cap", []string{contactLine(maxHeaderLine + 1)}, limitHeaderLine, maxHeaderLine + 1},
		{"typed via over cap", []string{sized(viaLine(0)+";x=", maxHeaderLine+1)}, limitHeaderLine, maxHeaderLine + 1},
		// A compact name counts in full: m: is written back as Contact:, so
		// this line of 6 bytes under the cap is measured one over it.
		{"compact name at cap", []string{"m:" + strings.TrimPrefix(contactLine(maxHeaderLine), "Contact:")},
			LimitNone, 0},
		{"compact name over cap", []string{"m:" + strings.TrimPrefix(contactLine(maxHeaderLine+1), "Contact:")},
			limitHeaderLine, maxHeaderLine + 1},
		// Whitespace sipgo trims is not counted: around the colon, at the
		// ends of the value, and each fold's line break and indent, which
		// becomes one space.
		{"trimmed whitespace", []string{"X-Long:" + strings.Repeat(" ", 100) + sized("", maxHeaderLine-len("X-Long: ")) + "\t  "},
			LimitNone, 0},
		{"folded at cap", []string{sized("Subject: ", maxHeaderLine/2) + "\r\n\t\t  " + sized("", maxHeaderLine/2-1)},
			LimitNone, 0},
		{"folded over cap", []string{sized("Subject: ", maxHeaderLine/2) + "\r\n\t\t  " + sized("", maxHeaderLine/2)},
			limitHeaderLine, maxHeaderLine + 1},
		// A list sipgo splits is measured per entry, as it writes one line
		// per entry; any other comma list is one header.
		{"contact list per entry", []string{contactLine(maxHeaderLine) + ", " +
			strings.TrimPrefix(contactLine(maxHeaderLine), "Contact: ")}, LimitNone, 0},
		{"contact list entry over cap", []string{contactLine(100) + ", " +
			strings.TrimPrefix(contactLine(maxHeaderLine+1), "Contact: ")}, limitHeaderLine, maxHeaderLine + 1},
		{"generic list is one header", []string{"Allow: " + strings.Join(repeat(maxHeaderLine/7, func(int) string { return "INVITE" }), ",")},
			limitHeaderLine, len("Allow: ") + maxHeaderLine/7*7 - 1},
		// Entry caps report before the line, the line before the total.
		{"via and header line over", joinLists(repeat(maxVia+1, viaLine), []string{sized("X-Long: ", maxHeaderLine+1)}),
			limitVia, maxVia + 1},
		{"header line and headers over", joinLists(xLines(maxHeaders), []string{sized("X-Long: ", maxHeaderLine+1)}),
			limitHeaderLine, maxHeaderLine + 1},
	}
	for _, c := range cases {
		got, n := OverLimit(parseCap(t, capMsg(c.lines...)).(*sip.Request))
		if got != c.want || n != c.count {
			t.Errorf("%s: OverLimit = %v %d, want %v %d", c.name, got, n, c.want, c.count)
		}
	}
}

// viaEntries exists because sipgo v1.6.0 splits a comma-separated Via list
// only after a parameter: a list of entries with none is one parsed Via. If
// a sipgo upgrade splits it, this fails and viaEntries can go.
func TestSipgoParamlessViaListIsOneHeader(t *testing.T) {
	req := parseCap(t, capMsg("Via: SIP/2.0/UDP h1, SIP/2.0/UDP h2, SIP/2.0/UDP h3")).(*sip.Request)
	vias := req.GetHeaders("Via")
	if len(vias) != 1 {
		t.Fatalf("sipgo parsed %d Via headers, want 1", len(vias))
	}
	if n := viaEntries(vias[0].(*sip.ViaHeader)); n != 3 {
		t.Errorf("viaEntries = %d, want 3", n)
	}
	// With parameters the list is split.
	req = parseCap(t, capMsg("Via: "+viaEntry(1)+", "+viaEntry(2))).(*sip.Request)
	if n := len(req.GetHeaders("Via")); n != 2 {
		t.Errorf("sipgo parsed %d Via headers from a two-entry list, want 2", n)
	}
}

func TestOverLimitResponse(t *testing.T) {
	raw := "SIP/2.0 200 OK\r\n" + strings.Join(repeat(maxRecordRoute+1, func(i int) string {
		return fmt.Sprintf("Record-Route: <sip:p%d.example.com;lr>", i)
	}), "\r\n") + "\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n"
	res, ok := parseCap(t, raw).(*sip.Response)
	if !ok {
		t.Fatal("not a response")
	}
	if got, n := OverLimit(res); got != limitRecordRoute || n != maxRecordRoute+1 {
		t.Errorf("OverLimit = %v %d, want record_route %d", got, n, maxRecordRoute+1)
	}
}

func TestOverLimitBuiltMessage(t *testing.T) {
	req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "example.com"})
	if got, n := OverLimit(req); got != LimitNone || n != 0 {
		t.Errorf("empty request: %v %d", got, n)
	}
	for i := 0; i < maxVia+1; i++ {
		req.AppendHeader(&sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP", Host: "h"})
	}
	if got, _ := OverLimit(req); got != limitVia {
		t.Errorf("built request: %v, want via", got)
	}
}

func TestLimitNames(t *testing.T) {
	want := map[Limit]string{LimitNone: "none", limitVia: "via", limitRoute: "route",
		limitRecordRoute: "record_route", limitHeaderLine: "header_line", limitHeaders: "headers",
		NumLimits: "unknown", -1: "unknown"}
	for l, s := range want {
		if l.String() != s {
			t.Errorf("Limit(%d).String() = %q, want %q", int(l), l.String(), s)
		}
	}
	if LimitNone.Max() != 0 || limitVia.Max() != maxVia || limitRoute.Max() != maxRoute ||
		limitRecordRoute.Max() != maxRecordRoute || limitHeaderLine.Max() != maxHeaderLine ||
		limitHeaders.Max() != maxHeaders || NumLimits.Max() != 0 {
		t.Error("Limit.Max does not match the constants")
	}
}

// OverLimit measures each header through its own StringWrite into a
// counter. It is not allocation-free: the counter is one allocation per
// call, and a typed header costs what its StringWrite costs (most for a
// Via, whose StringWrite builds its value string). A generic header, the
// kind a flood of headers is made of, costs nothing.
func TestOverLimitGenericHeadersDoNotAllocate(t *testing.T) {
	base := parseCap(t, capMsg()).(*sip.Request)
	many := parseCap(t, capMsg(append(xLines(maxHeaders-capBase-1), sized("X-Long: ", maxHeaderLine))...)).(*sip.Request)
	a := testing.AllocsPerRun(100, func() { OverLimit(base) })
	b := testing.AllocsPerRun(100, func() { OverLimit(many) })
	if b != a {
		t.Errorf("allocs = %v with %d generic headers, %v without: want the same", b, maxHeaders-capBase, a)
	}
}

// The header-line measure is the line sipgo writes back for the header.
func TestOverLimitMeasuresWrittenLine(t *testing.T) {
	req := parseCap(t, capMsg(viaLine(3), "m: <sip:a@192.0.2.1>;expires=60, <sip:b@192.0.2.2>",
		"Route: <sip:p1.example.com;lr>", "X-Long:   b  ", "Subject: a\r\n  b")).(*sip.Request)
	for _, h := range req.Headers() {
		var n lineLen
		h.StringWrite(&n)
		if int(n) != len(h.String()) {
			t.Errorf("%s: measured %d, written %d", h.Name(), n, len(h.String()))
		}
	}
}
