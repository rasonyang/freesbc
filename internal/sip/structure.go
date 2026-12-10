package sip

import (
	"strings"

	"github.com/emiago/sipgo/sip"
)

// Structural caps of one SIP message (issue #405). MaxReadSize bounds a
// message's bytes, not its shape: 24 KiB holds thousands of two-byte
// headers, hundreds of Via entries or one header of 24 KiB, each of which
// the next hop parses again. These cap the shape.
//
// They count what sipgo parsed, which is what a proxy forwards: sipgo
// writes one header line per parsed header, so a comma-separated Via,
// Route, Record-Route or Contact list it split into entries leaves as one
// line per entry, and each entry counts as one header. Folded continuation
// lines are one header, as RFC 3261 §7.3.1 makes them.
const (
	// maxHeaders caps the header fields of one message, every Via, Route,
	// Record-Route and Contact entry counted on its own. A browser INVITE
	// (JsSIP, SIP.js) carries about 15, and a carrier INVITE with its Via
	// and Record-Route entries, P-Asserted-Identity, Diversion,
	// History-Info and vendor X- headers stays under 50. AudioCodes'
	// default message policy allows 64 header lines; 100 is above that
	// because entries count here, not lines.
	maxHeaders = 100
	// maxVia caps the Via entries, one per hop the message has crossed.
	// Max-Forwards (70, RFC 3261 §8.1.1.6) is only the upper bound on hops;
	// a real carrier path is a handful of proxies, well under 10.
	maxVia = 20
	// maxRoute caps the Route entries: a preloaded route, or the route set
	// of a dialog, which is its Record-Route list reversed, so it takes the
	// same cap.
	maxRoute = 20
	// maxRecordRoute caps the Record-Route entries, one per proxy that
	// stays on a dialog's path. AudioCodes' default message policy allows
	// 20.
	maxRecordRoute = 20
	// maxHeaderLine caps one header as sipgo writes it back, in bytes: its
	// name, ": " and its value (OverLimit says what is and is not measured).
	// The longest legitimate headers are a digest Authorization or
	// Proxy-Authorization (a few hundred bytes, about 1 KiB with long
	// nonce, opaque and cnonce values), a STIR/SHAKEN Identity (RFC 8224,
	// RFC 8588: a signed PASSporT of about 500 to 900 bytes plus its info,
	// alg and ppt parameters, more for one carrying rich call data), a
	// Contact with +sip.instance, reg-id and GRUU parameters (RFC 5626,
	// RFC 5627), and the User-Agent and Contact lines of browser stacks.
	// AudioCodes' default message policy allows 4096 bytes per header;
	// twice that leaves room for all of these, and a message with two
	// headers at the cap still fits MaxReadSize.
	maxHeaderLine = 8 << 10
)

// Limit names one structural cap. Only LimitNone and NumLimits are
// exported: a plane reads a Limit through String (its metric label) and Max.
type Limit int

const (
	// LimitNone: the message is within every cap.
	LimitNone Limit = iota
	limitVia
	limitRoute
	limitRecordRoute
	limitHeaderLine
	limitHeaders
	// NumLimits is the number of Limit values, LimitNone included.
	NumLimits
)

var limitNames = [NumLimits]string{
	LimitNone:        "none",
	limitVia:         "via",
	limitRoute:       "route",
	limitRecordRoute: "record_route",
	limitHeaderLine:  "header_line",
	limitHeaders:     "headers",
}

var limitMax = [NumLimits]int{
	limitVia:         maxVia,
	limitRoute:       maxRoute,
	limitRecordRoute: maxRecordRoute,
	limitHeaderLine:  maxHeaderLine,
	limitHeaders:     maxHeaders,
}

// String is the limit's name: none, via, route, record_route, header_line or
// headers.
func (l Limit) String() string {
	if l < 0 || l >= NumLimits {
		return "unknown"
	}
	return limitNames[l]
}

// Max is the cap l stands for, 0 for LimitNone.
func (l Limit) Max() int {
	if l < 0 || l >= NumLimits {
		return 0
	}
	return limitMax[l]
}

// OverLimit reports the structural cap msg (a *sip.Request or *sip.Response)
// is over and the count it found for it, or LimitNone and 0. A message
// over several caps reports the first of Via, Route, Record-Route, header
// line and headers: an entry cap says more than a line's length, and a
// line more than the total.
//
// For the header-line cap the count is the longest header's length as
// sipgo writes it back (name, ": " and value, without the CRLF), the line
// the next hop parses. sipgo keeps no raw line, so this is not the line
// read, and the two differ: whitespace sipgo trims (around the colon, at
// either end of the value, and the line break and indent of each fold,
// which it joins with one space) is not counted; a list sipgo splits (a
// Via list after a parameter, Route, Record-Route, Contact) is measured
// one entry at a time, as it is written one line per entry; a typed
// header (Via, From, To, Contact, CSeq, Route and the like) is measured as
// re-serialised, so a compact name counts in full (m: as Contact:). Any
// other header, a comma list included, keeps its name and value as read.
// Trimmed whitespace is the only way a line read can be much longer than
// its measure; it is never forwarded, and the message size caps bound it.
//
// Each header is measured through its own StringWrite into a counter, so
// no line is built for it: a generic header costs no allocation, a typed
// one what its StringWrite costs (a Via's builds its value string).
func OverLimit(msg interface{ Headers() []sip.Header }) (Limit, int) {
	var total, via, route, rr, longest int
	var line lineLen
	for _, h := range msg.Headers() {
		n := 1
		switch h := h.(type) {
		case *sip.ViaHeader:
			n = viaEntries(h)
			via += n
		case *sip.RouteHeader:
			route++
		case *sip.RecordRouteHeader:
			rr++
		}
		total += n
		line = 0
		h.StringWrite(&line)
		longest = max(longest, int(line))
	}
	switch {
	case via > maxVia:
		return limitVia, via
	case route > maxRoute:
		return limitRoute, route
	case rr > maxRecordRoute:
		return limitRecordRoute, rr
	case longest > maxHeaderLine:
		return limitHeaderLine, longest
	case total > maxHeaders:
		return limitHeaders, total
	}
	return LimitNone, 0
}

// lineLen is an io.StringWriter that only counts the bytes written to it.
type lineLen int

func (n *lineLen) WriteString(s string) (int, error) {
	*n += lineLen(len(s))
	return len(s), nil
}

// viaEntries is the number of Via entries one parsed Via stands for. sipgo
// splits a comma-separated Via list only after a parameter, so a list of
// entries with no parameter parses as one Via whose host holds the rest.
// Every comma left in its fields is written back as is and separates one
// more entry for the next parser, so each counts. Route and Record-Route
// need no such count: sipgo splits them outside angle brackets and writes
// each back inside them, where a comma separates nothing.
func viaEntries(v *sip.ViaHeader) int {
	n := 1 + strings.Count(v.ProtocolName, ",") + strings.Count(v.ProtocolVersion, ",") +
		strings.Count(v.Transport, ",") + strings.Count(v.Host, ",")
	for _, kv := range v.Params {
		n += strings.Count(kv.K, ",") + strings.Count(kv.V, ",")
	}
	return n
}
