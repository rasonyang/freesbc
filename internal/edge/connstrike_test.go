package edge

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/shield"
)

// Tests for the connection strike (issue #404): a failed TLS handshake or a
// failed or refused WebSocket upgrade request on a public tls, ws or wss
// listener strikes its source in shield.admission_ban. The suite's clients
// are all on 127.0.0.1, which is a local address, so a test that needs a
// remote source says so with nonLocal. Timing-based over real loopback:
// re-run once before treating a flake as failure.

// nonLocal makes every address non-local, so 127.0.0.1 is an ordinary
// remote source rather than a same-host proxy.
var nonLocal = withLocalAddrs(func(netip.Addr) bool { return false })

// startConnHarness is a harness with tls, ws and wss listeners (strict
// admission unless carrierSources is set) and a one-second handshake bound.
func startConnHarness(t *testing.T, carrierSources string, opts ...Option) *harness {
	t.Helper()
	pubUDP, pubWS, pubWSS, pubTLS := freePort(t), freeTCPPort(t), freeTCPPort(t), freeTCPPort(t)
	priv, up := freePort(t), freePort(t)
	mediaBase := nextMediaBase(t)
	yaml := harnessYAML(t, []string{fmt.Sprintf("127.0.0.1:%d", up)}, pubUDP, pubWS, pubWSS, mediaBase,
		carrierSources, fmt.Sprintf("tls: %d", pubTLS))
	h := newHarness(t, yaml, priv, opts...)
	h.upstream = fmt.Sprintf("127.0.0.1:%d", up)
	h.fs = startFakeSwitch(t, h.upstream)
	h.srv.streamLim.handshake = time.Second
	h.run()
	return h
}

// connAddr is the listener address of a stream transport of a conn harness.
func (h *harness) connAddr(transport string) string {
	switch transport {
	case "tls":
		return h.publicTLS
	case "ws":
		return h.publicWS
	case "wss":
		return h.publicWSS
	}
	h.t.Fatalf("no listener %q", transport)
	return ""
}

// dialConn opens a raw connection to a tls, ws or wss listener, with the TLS
// handshake done for wss (and for tls when handshake is set).
func dialConn(t *testing.T, h *harness, transport string, handshake bool) *rawConn {
	t.Helper()
	tr := "tcp"
	if transport == "wss" || (transport == "tls" && handshake) {
		tr = "tls"
	}
	return dialRaw(t, tr, h.connAddr(transport))
}

// waitClosedByPeer reads and discards until the proxy closes the connection.
func waitClosedByPeer(t *testing.T, c net.Conn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("%s: the connection is still open", what)
		}
	}
}

const plainGET = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"

// upgradeStatus sends req as the upgrade request of a new ws or wss
// connection to addr and returns the status line of the answer ("" when the
// connection closed without one).
func upgradeStatus(t *testing.T, transport, addr, req string) string {
	t.Helper()
	tr := "tcp"
	if transport == "wss" {
		tr = "tls"
	}
	c := dialRaw(t, tr, addr)
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, _ := c.br.ReadString('\n')
	return strings.TrimSpace(line)
}

// refusedUpgrade sends a request that is not a WebSocket upgrade and checks
// that sipgo answered it with an HTTP error, as before the strike existed.
func refusedUpgrade(t *testing.T, transport, addr string) {
	t.Helper()
	st := upgradeStatus(t, transport, addr, plainGET)
	if !strings.HasPrefix(st, "HTTP/1.1 4") {
		t.Fatalf("%s non-upgrade request answered %q, want sipgo's 4xx", transport, st)
	}
}

// failTLSGarbage sends plain text to the tls listener: the handshake fails
// on the first record.
func failTLSGarbage(t *testing.T, h *harness) {
	t.Helper()
	c := dialConn(t, h, "tls", false)
	_, _ = io.WriteString(c, plainGET)
	waitClosedByPeer(t, c, "plain text on the tls port")
}

// failTLSUntrusted is a TLS client that does not trust the listener's
// self-signed certificate, as a phone with no root for it: it aborts the
// handshake with an alert.
func failTLSUntrusted(t *testing.T, h *harness) {
	t.Helper()
	raw := dialConn(t, h, "tls", false)
	tc := tls.Client(raw.Conn, &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatal("a client that trusts no root completed the handshake")
	}
	waitClosedByPeer(t, raw.Conn, "an untrusted-certificate handshake")
}

// failPartialUpgrade sends the start of an upgrade request and ends its side.
func failPartialUpgrade(t *testing.T, h *harness, transport string) {
	t.Helper()
	c := dialConn(t, h, transport, true)
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n")
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	waitClosedByPeer(t, c, transport+" partial upgrade request")
}

// failOversizeUpgrade sends an upgrade request header block longer than
// streamUpgradeMax with no end.
func failOversizeUpgrade(t *testing.T, h *harness, transport string) {
	t.Helper()
	c := dialConn(t, h, transport, true)
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n"+strings.Repeat("X-Pad: "+strings.Repeat("a", 90)+"\r\n", 100))
	waitClosedByPeer(t, c, transport+" oversized upgrade request")
}

// failEveryKind drives each kind of failed connection setup once.
func failEveryKind(t *testing.T, h *harness) int {
	t.Helper()
	failTLSGarbage(t, h)
	failTLSUntrusted(t, h)
	refusedUpgrade(t, "ws", h.publicWS)
	refusedUpgrade(t, "wss", h.publicWSS)
	failPartialUpgrade(t, h, "ws")
	failPartialUpgrade(t, h, "wss")
	failOversizeUpgrade(t, h, "ws")
	return 7
}

func connectionStrikes(h *harness) (n int, rows []shield.OffenderInfo) {
	top, _ := h.srv.currentShield().Offenders(100)
	for _, o := range top {
		if o.Reason == shield.StrikeConnection {
			n += o.Strikes
		}
	}
	return n, top
}

// Each kind of failed setup strikes once, in the stream scope, and shows in
// the offender view and the minute summary under its own kind. A connection
// that sends nothing (a TCP health check, a TLS client that closes after its
// handshake) and a valid upgrade never strike.
func TestConnectionStrikeKinds(t *testing.T) {
	h := startConnHarness(t, "", nonLocal)

	quiet := dialConn(t, h, "tls", false)
	_ = quiet.Close()
	quiet = dialConn(t, h, "ws", false)
	_ = quiet.Close()
	quiet = dialConn(t, h, "wss", true) // TLS handshake done, no upgrade bytes
	_ = quiet.Close()
	waitFor(t, 5*time.Second, "three silent connections closed", func() bool {
		return h.srv.metrics.Snapshot().StreamClosed["handshake"] >= 3
	})
	for _, tr := range []string{"ws", "wss"} {
		if st := upgradeStatus(t, tr, h.connAddr(tr), wsUpgradeRequest); !strings.HasPrefix(st, "HTTP/1.1 101") {
			t.Fatalf("%s valid upgrade answered %q", tr, st)
		}
	}
	if _, total := h.srv.currentShield().Offenders(10); total != 0 {
		t.Fatalf("silent connections or valid upgrades struck: %d offenders", total)
	}

	n := failEveryKind(t, h)
	waitFor(t, 5*time.Second, "a strike per failed setup", func() bool {
		got, _ := connectionStrikes(h)
		return got >= n
	})
	got, rows := connectionStrikes(h)
	if got != n || len(rows) != 1 || rows[0].Source != "127.0.0.1" {
		t.Fatalf("offenders = %+v, want one connection row with %d strikes", rows, n)
	}
	if bannedIP(h, "127.0.0.1") {
		t.Fatal("banned under the default admission_ban")
	}
	msg, ok := h.srv.dropSummary.take(time.Minute)
	want := fmt.Sprintf("admission drops: %d in 1m0s (0 admission, 0 malformed, %d connection) from 1 sources, top=127.0.0.1 (0 admission, 0 malformed, %d connection)", n, n, n)
	if !ok || msg != want {
		t.Fatalf("summary = %q, %v; want %q", msg, ok, want)
	}
}

// Repeated failed TLS handshakes ban the source on every transport, with
// reason "connection", once past shield.admission_ban; a client that does
// not trust the certificate strikes like any other failure (docs/edge.md,
// Known limitations).
func TestConnectionStrikeTLSHandshakesBan(t *testing.T) {
	h := startConnHarness(t, "", nonLocal)
	setAdmissionBan(h, "3/5m")
	for i := 0; i < 3; i++ {
		failTLSGarbage(t, h)
	}
	waitOffenderStrikes(t, h, shield.StrikeConnection, 3)
	if bannedIP(h, "127.0.0.1") {
		t.Fatal("banned at the threshold; want only past it")
	}
	failTLSUntrusted(t, h)
	waitFor(t, 5*time.Second, "the ban", func() bool { return bannedIP(h, "127.0.0.1") })
	page, _, _ := h.srv.Bans(10, 0)
	if len(page) != 1 || page[0].Reason != shield.BanReasonConnection || page[0].Kind != shield.BanKindIP {
		t.Errorf("bans = %+v", page)
	}
	for _, tr := range []string{"udp", "tcp", "tls", "ws", "wss"} {
		if !h.srv.currentShield().BannedFrom(netip.AddrPortFrom(guardSrc, 5999), tr) {
			t.Errorf("the connection ban does not cover %s", tr)
		}
	}
	before := h.srv.metrics.Snapshot().StreamRefused["banned"]
	c := dialConn(t, h, "ws", false)
	waitClosedByPeer(t, c, "a banned source's new connection")
	if n := h.srv.metrics.Snapshot().StreamRefused["banned"]; n != before+1 {
		t.Errorf("banned refusals = %d, want %d", n, before+1)
	}
}

// Repeated requests that are not a WebSocket upgrade ban the source, on ws
// and on wss. sipgo still answers each with its HTTP error.
func TestConnectionStrikeNonUpgradeBans(t *testing.T) {
	for _, tr := range []string{"ws", "wss"} {
		t.Run(tr, func(t *testing.T) {
			h := startConnHarness(t, "", nonLocal)
			setAdmissionBan(h, "3/5m")
			addr := h.connAddr(tr)
			for i := 0; i < 3; i++ {
				refusedUpgrade(t, tr, addr)
			}
			waitOffenderStrikes(t, h, shield.StrikeConnection, 3)
			if bannedIP(h, "127.0.0.1") {
				t.Fatal("banned at the threshold; want only past it")
			}
			refusedUpgrade(t, tr, addr)
			waitFor(t, 5*time.Second, "the ban", func() bool { return bannedIP(h, "127.0.0.1") })
			page, _, _ := h.srv.Bans(10, 0)
			if len(page) != 1 || page[0].Reason != shield.BanReasonConnection || page[0].Kind != shield.BanKindIP {
				t.Errorf("bans = %+v", page)
			}
			// Refused at accept, before any TLS handshake.
			before := h.srv.metrics.Snapshot().StreamRefused["banned"]
			waitClosedByPeer(t, dialRaw(t, "tcp", addr), "a banned source's next connection")
			if n := h.srv.metrics.Snapshot().StreamRefused["banned"]; n != before+1 {
				t.Errorf("banned refusals = %d, want %d", n, before+1)
			}
		})
	}
}

// A carrier source, an IP holding a live registration and a local source are
// never struck, whatever fails.
func TestConnectionStrikeExemptions(t *testing.T) {
	cases := []struct {
		name  string
		start func(t *testing.T) *harness
	}{
		{"carrier source", func(t *testing.T) *harness { return startConnHarness(t, "127.0.0.1", nonLocal) }},
		{"registered IP", func(t *testing.T) *harness {
			h := startConnHarness(t, "", nonLocal)
			auditRegisterPhone(t, h, newUDPClient(t), "1001")
			return h
		}},
		{"local source", func(t *testing.T) *harness { return startConnHarness(t, "") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.start(t)
			setAdmissionBan(h, "1/5m")
			failEveryKind(t, h)
			failEveryKind(t, h)
			if _, total := h.srv.currentShield().Offenders(10); total != 0 {
				t.Errorf("offenders = %d, want none", total)
			}
			if bannedIP(h, "127.0.0.1") {
				t.Error("an exempt source was banned")
			}
			if msg, ok := h.srv.dropSummary.take(time.Minute); ok {
				t.Errorf("an exempt source is in the summary: %q", msg)
			}
		})
	}
}

// Behind a same-host proxy a refused upgrade strikes the client the proxy
// names in X-Forwarded-For, never the proxy; with no usable header nobody is
// struck.
func TestConnectionStrikeForwardedClient(t *testing.T) {
	h := startConnHarness(t, "") // 127.0.0.1 is local: the proxy is on this host
	setAdmissionBan(h, "3/5m")
	const client = "198.51.100.10"
	proxy := xffProxy(t, h.publicWS, client)
	bare := xffProxy(t, h.publicWS, "")
	for i := 0; i < 4; i++ {
		refusedUpgrade(t, "ws", proxy)
		refusedUpgrade(t, "ws", bare)
	}
	waitFor(t, 5*time.Second, "the client's ban", func() bool { return bannedIP(h, client) })
	if bannedIP(h, "127.0.0.1") {
		t.Fatal("the proxy's address was banned")
	}
	top, total := h.srv.currentShield().Offenders(10)
	if total != 1 || top[0].Source != client || top[0].Reason != shield.StrikeConnection || top[0].Strikes != 4 {
		t.Fatalf("offenders = %+v (total %d), want the client's 4 connection strikes only", top, total)
	}
	page, _, _ := h.srv.Bans(10, 0)
	if len(page) != 1 || page[0].Source != client || page[0].Reason != shield.BanReasonConnection {
		t.Errorf("bans = %+v", page)
	}
	// The banned client's next connection is refused once its upgrade names
	// it; the proxy still serves everyone else.
	if st := upgradeStatus(t, "ws", proxy, wsUpgradeRequest); st != "" {
		t.Errorf("the banned client's new connection was answered %q", st)
	}
	other := xffProxy(t, h.publicWS, "198.51.100.20")
	if st := upgradeStatus(t, "ws", other, wsUpgradeRequest); !strings.HasPrefix(st, "HTTP/1.1 101") {
		t.Errorf("another client behind the proxy got %q", st)
	}
}

// upgradeRefused must give sipgo's own verdict: a request it flags and sipgo
// upgrades would strike a working client. If a sipgo upgrade changes its
// upgrader, this fails.
func TestUpgradeRefusedMatchesSipgo(t *testing.T) {
	h := startConnHarness(t, "") // local: nothing is struck here
	head := "GET /sip HTTP/1.1\r\nHost: sbc.example.com\r\n"
	ws := "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	corpus := []string{
		wsUpgradeRequest,
		head + ws + "Sec-WebSocket-Protocol: sip\r\n\r\n",
		head + ws + "\r\n", // no subprotocol
		head + strings.ToLower(ws) + "\r\n",
		head + strings.Replace(ws, "Upgrade\r\n", "keep-alive, Upgrade\r\n", 1) + "\r\n",
		head + strings.Replace(ws, "websocket", "WebSocket", 1) + "\r\n",
		head + "X-Forwarded-For: 198.51.100.7\r\n" + ws + "\r\n",
		plainGET,
		"GET / HTTP/1.0\r\n\r\n",
		"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /sip HTTP/1.1\r\nHost: x\r\n" + ws + "\r\n",
		"GET /sip HTTP/1.1\r\n" + ws + "\r\n", // no Host
		head + strings.Replace(ws, "Version: 13", "Version: 8", 1) + "\r\n",
		head + strings.Replace(ws, "dGhlIHNhbXBsZSBub25jZQ==", "short", 1) + "\r\n",
		head + strings.Replace(ws, "Upgrade: websocket\r\n", "", 1) + "\r\n",
		head + strings.Replace(ws, "Connection: Upgrade\r\n", "Connection: close\r\n", 1) + "\r\n",
		"OPTIONS sip:sbc.example.com SIP/2.0\r\nVia: SIP/2.0/WS x;branch=z9hG4bK1\r\nCall-ID: c\r\nCSeq: 1 OPTIONS\r\n\r\n",
		"\x16\x03\x01\x00\x05hello\r\n\r\n",
	}
	accepted, refused := 0, 0
	for i, req := range corpus {
		for _, tr := range []string{"ws", "wss"} {
			st := upgradeStatus(t, tr, h.connAddr(tr), req)
			upgraded := strings.HasPrefix(st, "HTTP/1.1 101")
			if upgraded == upgradeRefused([]byte(req)) {
				t.Errorf("request %d over %s: sipgo answered %q, upgradeRefused = %v", i, tr, st, !upgraded)
			}
			if upgraded {
				accepted++
			} else {
				refused++
			}
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatalf("corpus not covering both verdicts: %d accepted, %d refused", accepted, refused)
	}
}
