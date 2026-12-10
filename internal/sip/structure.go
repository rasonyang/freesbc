package sip

import (
	"strings"

	"github.com/emiago/sipgo/sip"
)

// Structural caps of one SIP message (issue #405). MaxReadSize bounds a
// message's bytes, not its shape: 24 KiB holds thousands of two-byte
// headers or hundreds of Via entries, each of which the next hop parses
// again. These cap the shape.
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
	limitHeaders
	// NumLimits is the number of Limit values, LimitNone included.
	NumLimits
)

var limitNames = [NumLimits]string{
	LimitNone:        "none",
	limitVia:         "via",
	limitRoute:       "route",
	limitRecordRoute: "record_route",
	limitHeaders:     "headers",
}

var limitMax = [NumLimits]int{
	limitVia:         maxVia,
	limitRoute:       maxRoute,
	limitRecordRoute: maxRecordRoute,
	limitHeaders:     maxHeaders,
}

// String is the limit's name: none, via, route, record_route or headers.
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
// over several caps reports the first of Via, Route, Record-Route and
// headers: the specific cap says more than the total.
//
// Header-line length is not checked: sipgo keeps no raw line, and the
// length of a header as it is written back differs from the line read
// (whitespace around the colon and in folds is trimmed, a comma list is
// split, typed headers are re-serialised).
func OverLimit(msg interface{ Headers() []sip.Header }) (Limit, int) {
	var total, via, route, rr int
	for _, h := range msg.Headers() {
		n := 1
		switch h := h.(type) {
		case *sip.ViaHeader:
			if h != nil {
				n = viaEntries(h)
			}
			via += n
		case *sip.RouteHeader:
			route++
		case *sip.RecordRouteHeader:
			rr++
		}
		total += n
	}
	switch {
	case via > maxVia:
		return limitVia, via
	case route > maxRoute:
		return limitRoute, route
	case rr > maxRecordRoute:
		return limitRecordRoute, rr
	case total > maxHeaders:
		return limitHeaders, total
	}
	return LimitNone, 0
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
