package edge

import (
	"bytes"
	"io"
	"net"

	"github.com/gobwas/ws"

	"github.com/freesbc/freesbc/internal/shield"
)

// A public tls, ws or wss connection that fails before it can carry SIP is a
// strike against its source (issue #404): a TLS handshake that fails after
// the peer sent something (streamListener.prepare), and a WebSocket upgrade
// request that never completes, outgrows streamUpgradeMax (readUpgrade) or is
// one sipgo will refuse (upgradeRefused). Such a connection never produces a
// SIP message, so admission never sees it, and before this a prober of the
// tls and wss ports cost one rate token per attempt and nothing else. A
// connection on which the peer sent nothing (a TCP health check, a port scan,
// a TLS client that closes after its handshake) is not a strike.
//
// The edge strikes only where it holds the source itself. sipgo's own
// "Fail to upgrade" record (sipgoHandler) carries none, so it never strikes:
// the edge runs the same verdict on the request it already read, strikes,
// and hands the connection on unchanged, so sipgo still answers the HTTP
// error, closes, and counts freesbc_sip_upgrade_failures_total as before.

// connectionStrike counts one failed connection setup of c against its source
// in shield.admission_ban, the budget admissionStrike and malformedStrike
// use, under the offender reason shield.StrikeConnection (ban reason
// "connection"). The strike is a stream strike, so a ban covers the source on
// every transport. It never counts:
//
//   - a local source (Server.isLocal, localAddrSet) that has not named a
//     client: a same-host proxy is never struck for what its clients do, and
//     the client of an incomplete upgrade request, or of a failed TLS
//     handshake, is not known. A ws/wss connection whose upgrade request
//     named a client through X-Forwarded-For (bindClient) strikes that
//     client instead;
//   - a carrier source (on the real socket, as every carrier test) or an IP
//     that holds a registration binding on any port.
//
// Each strike is counted, by kind, in the once-a-minute drop summary.
func (s *Server) connectionStrike(c *streamConn) {
	sh := s.currentShield()
	if sh == nil {
		return
	}
	ip := c.clientAddr()
	if !c.forwarded && s.isLocal(ip) {
		return
	}
	if s.carriers.snapshot().isSource(c.ap.Addr()) || s.loc.HasIP(ip) {
		return
	}
	s.dropSummary.addConnection(ip)
	sh.StrikeOn(ip, shield.StrikeConnection, c.l.transport)
}

// upgradeRefused reports whether sipgo will refuse the WebSocket upgrade
// request req, a complete header block as readUpgrade read it. It runs, on a
// copy, the upgrader sipgo's TransportWS.Serve runs (gobwas/ws), whose
// options there never refuse anything, so the verdict is sipgo's own; the
// response it writes is discarded.
func upgradeRefused(req []byte) bool {
	_, err := ws.Upgrader{}.Upgrade(struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(req), io.Discard})
	return err != nil
}

// sawBytesConn records whether the peer sent anything, which tells a failed
// TLS handshake from a connection that closed, or was cut at the handshake
// timeout, before its first byte. Only the goroutine reading the connection
// touches got: prepare during the handshake, sipgo's read loop after the
// connection was handed over.
type sawBytesConn struct {
	net.Conn
	got bool
}

func (c *sawBytesConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.got = true
	}
	return n, err
}
