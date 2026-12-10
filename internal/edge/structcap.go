package edge

import (
	"net"
	"net/netip"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Structural caps on public messages (issue #405). The read filter bounds a
// message's bytes (fsip.MaxReadSize), not its shape: one read can still
// carry thousands of headers or hundreds of Via entries, which the switch
// would parse again. fsip.OverLimit counts the parsed message against fixed
// caps on its header fields, its Via, Route and Record-Route entries and the
// length of each header as it would be written back.
//
// The check runs after parsing, so one check covers udp, tcp, tls, ws and
// wss alike, and only on what a public party sent:
//
//   - a request that arrived on a public socket, in guard, after the
//     scanner check and before any handler;
//   - a public party's response to a request FreeSBC forwarded for the
//     switch (respToSwitch), in relayResponseHide, before it is relayed.
//
// A message over a cap is dropped silently: no response, nothing
// forwarded. A dropped response is treated as one that cannot be routed
// back (errResponseDropped). The drop is also a malformedStrike, so it
// shares shield.admission_ban with the admission drops and malformed reads,
// with the same exemptions (a carrier source, an IP holding a registration)
// and the same ban scope (UDP: that IP on UDP only; any stream transport:
// every one). The trusted private socket is never checked.
//
// Every drop counts in freesbc_edge_structure_drops_total{limit} and logs at
// Debug, with one WARN a minute (structWarn).

// requestOverCap reports whether a public request is over a structural cap,
// and if so counts, strikes and logs its drop; the caller drops it.
func (s *Server) requestOverCap(req *sip.Request, network string, src netip.AddrPort) bool {
	lim, n := fsip.OverLimit(req)
	if lim == fsip.LimitNone {
		return false
	}
	s.structDropped(lim, n, network, src, fsip.CallID(req), "method", req.Method.String())
	return true
}

// responseOverCap is requestOverCap for a public party's response.
func (s *Server) responseOverCap(res *sip.Response) bool {
	lim, n := fsip.OverLimit(res)
	if lim == fsip.LimitNone {
		return false
	}
	src, _ := netip.ParseAddrPort(res.Source())
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	s.structDropped(lim, n, sip.NetworkToLower(res.Transport()), src, fsip.CallID(res), "status", res.StatusCode)
	return true
}

// structDropped counts, strikes and logs one message dropped over limit,
// which counted n.
func (s *Server) structDropped(lim fsip.Limit, n int, network string, src netip.AddrPort, callID string, what ...any) {
	client := s.clientIP(network, src)
	if src.IsValid() {
		// The same strike a malformed public read takes (admission.go), with
		// its exemptions; the read props carry only what it reads.
		s.malformedStrike(sip.TransportReadProps{Transport: network, RemoteAddr: net.TCPAddrFromAddrPort(src)})
	}
	// Counted after the strike, so a count seen means the strike is in.
	s.metrics.StructureDropped(lim)
	attrs := append([]any{"limit", lim.String(), "count", n, "max", lim.Max()}, what...)
	attrs = append(attrs, "transport", network, "public_remote", src.String(), "sip_call_id", callID)
	if client != src.Addr() {
		attrs = append(attrs, "client", client.String())
	}
	if ok, since := s.structWarn.allow(); ok {
		s.log.Warn("public message over a structural cap dropped; further drops this minute are logged at debug",
			append(attrs, "also_dropped_since_last_warn", since)...)
		return
	}
	s.log.Debug("public message over a structural cap dropped", attrs...)
}
