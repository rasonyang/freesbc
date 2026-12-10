package edge

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/shield"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Tests for the structural caps on public messages (issue #405,
// structcap.go). Timing-based over real UDP loopback: re-run once before
// treating a flake as failure.

// capBaseHeaders is the number of headers capRequest writes itself, one of
// them a Via.
const capBaseHeaders = 7

var capSeq atomic.Int64

// capRequest is a raw out-of-dialog request without a body from local over
// transport, with the extra header lines after its own.
func capRequest(method sip.RequestMethod, transport, local string, extra []string) []byte {
	n := capSeq.Add(1)
	var b strings.Builder
	fmt.Fprintf(&b, "%s sip:127.0.0.1 SIP/2.0\r\n"+
		"Via: SIP/2.0/%s %s;branch=z9hG4bKsc%d;rport\r\nMax-Forwards: 70\r\n"+
		"From: <sip:probe@example.com>;tag=sc%d\r\nTo: <sip:127.0.0.1>\r\n"+
		"Call-ID: sc-%d-%d\r\nCSeq: 1 %s\r\n",
		method, strings.ToUpper(transport), local, n, n, n, time.Now().UnixNano(), method)
	for _, l := range extra {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	return []byte(b.String())
}

// capLines is the extra header lines that take capRequest to the cap of
// limit (over: one past it).
func capLines(limit fsip.Limit, over bool) []string {
	n := limit.Max()
	if over {
		n++
	}
	var out []string
	switch limit {
	case capVia:
		for i := 1; i < n; i++ { // capRequest writes the first
			out = append(out, fmt.Sprintf("Via: SIP/2.0/UDP 198.51.100.%d:5060;branch=z9hG4bKhop%d", i, i))
		}
	case capRoute:
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("Route: <sip:p%d.example.com;lr>", i))
		}
	case capRecordRoute:
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("Record-Route: <sip:p%d.example.com;lr>", i))
		}
	case capHeaderLine:
		out = append(out, capLongLine(n))
	case capHeaders:
		for i := capBaseHeaders; i < n; i++ {
			out = append(out, fmt.Sprintf("X-Pad-%d: v", i))
		}
	}
	return out
}

// capLongLine is a generic header line of n bytes, measured as n: sipgo
// writes it back as read.
func capLongLine(n int) string {
	const prefix = "X-Long: "
	return prefix + strings.Repeat("a", n-len(prefix))
}

// capNamed is the structural cap whose label is name; the limit values
// themselves are internal to fsip, as only their labels leave it.
func capNamed(name string) fsip.Limit {
	for l := fsip.LimitNone + 1; l < fsip.NumLimits; l++ {
		if l.String() == name {
			return l
		}
	}
	panic("no structural cap " + name)
}

var (
	capVia         = capNamed("via")
	capRoute       = capNamed("route")
	capRecordRoute = capNamed("record_route")
	capHeaderLine  = capNamed("header_line")
	capHeaders     = capNamed("headers")
	capLimits      = []fsip.Limit{capVia, capRoute, capRecordRoute, capHeaderLine, capHeaders}
)

// Every structural cap is in the snapshot from zero, so its series exists
// before the first drop.
func TestStructCapMetricsFromZero(t *testing.T) {
	drops := NewMetrics().Snapshot().StructureDrops
	if len(drops) != len(capLimits) {
		t.Errorf("StructureDrops has %d labels, want %d: %v", len(drops), len(capLimits), drops)
	}
	for _, l := range capLimits {
		if v, ok := drops[l.String()]; !ok || v != 0 {
			t.Errorf("StructureDrops[%s] = (%d, %v), want (0, true)", l, v, ok)
		}
	}
}

// capConn is one public source: a UDP socket or a TCP connection.
type capConn struct {
	t         *testing.T
	transport string
	conn      net.Conn
	udp       *net.UDPConn
	dest      *net.UDPAddr
}

func dialCap(t *testing.T, transport, dest string) *capConn {
	t.Helper()
	c := &capConn{t: t, transport: transport}
	if transport == "udp" {
		c.udp = auditUDP(t)
		addr, err := net.ResolveUDPAddr("udp", dest)
		if err != nil {
			t.Fatal(err)
		}
		c.dest = addr
		return c
	}
	conn, err := net.DialTimeout(transport, dest, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c.conn = conn
	return c
}

func (c *capConn) local() string {
	if c.udp != nil {
		return c.udp.LocalAddr().String()
	}
	return c.conn.LocalAddr().String()
}

// send writes an OPTIONS at the cap of limit, or one past it.
func (c *capConn) send(limit fsip.Limit, over bool) {
	c.t.Helper()
	c.sendMethod(sip.OPTIONS, limit, over)
}

func (c *capConn) sendMethod(method sip.RequestMethod, limit fsip.Limit, over bool) {
	c.t.Helper()
	data := capRequest(method, c.transport, c.local(), capLines(limit, over))
	if c.transport == "udp" && len(data) > fsip.MaxReadSize {
		c.t.Fatalf("fixture of %d bytes is over the read cap", len(data))
	}
	var err error
	if c.udp != nil {
		_, err = c.udp.WriteToUDP(data, c.dest)
	} else {
		_, err = c.conn.Write(data)
	}
	if err != nil {
		c.t.Fatal(err)
	}
}

// reply returns the status line of the first message read within d, or "".
func (c *capConn) reply(d time.Duration) string {
	buf := make([]byte, 64<<10)
	var n int
	var err error
	if c.udp != nil {
		_ = c.udp.SetReadDeadline(time.Now().Add(d))
		n, _, err = c.udp.ReadFromUDP(buf)
	} else {
		_ = c.conn.SetReadDeadline(time.Now().Add(d))
		n, err = c.conn.Read(buf)
	}
	if err != nil || n == 0 {
		return ""
	}
	line, _, _ := strings.Cut(string(buf[:n]), "\r\n")
	return line
}

func structDrops(h *harness, l fsip.Limit) uint64 {
	return h.srv.metrics.Snapshot().StructureDrops[l.String()]
}

func waitStructDrops(t *testing.T, h *harness, l fsip.Limit, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for structDrops(h, l) < want {
		if time.Now().After(deadline) {
			t.Fatalf("structure drops %s = %d, want %d", l, structDrops(h, l), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// offenderStrikes is the strike count the offender view shows for reason
// from 127.0.0.1.
func offenderStrikes(h *harness, reason string) int {
	top, _ := h.srv.currentShield().Offenders(50)
	for _, o := range top {
		if o.Reason == reason && o.Source == guardSrc.String() {
			return o.Strikes
		}
	}
	return 0
}

func totalAdmissionDrops(h *harness) uint64 {
	var n uint64
	for _, v := range h.srv.metrics.Snapshot().AdmissionDrops {
		n += v
	}
	return n
}

// A public request over each cap is dropped with no response and struck
// exactly once, as a malformed read (malformed_udp over UDP, malformed over
// TCP); it never reaches admission. The same request at the cap passes
// guard and reaches its handler (here admission, which drops an OPTIONS
// from an unregistered source).
func TestStructCapDropsAndStrikesOncePerMessage(t *testing.T) {
	h := startStreamHarness(t, streamOpts{tcp: true})
	setAdmissionBan(h, "50/5m")
	for _, tr := range []struct{ transport, dest, reason string }{
		{"udp", h.publicUDP, shield.StrikeMalformedUDP},
		{"tcp", h.publicTCP, shield.StrikeMalformed},
	} {
		for _, l := range capLimits {
			t.Run(tr.transport+"/"+l.String(), func(t *testing.T) {
				c := dialCap(t, tr.transport, tr.dest)
				strikes := offenderStrikes(h, tr.reason)
				drops := structDrops(h, l)
				adm := totalAdmissionDrops(h)

				c.send(l, true)
				waitStructDrops(t, h, l, drops+1)
				if got := c.reply(300 * time.Millisecond); got != "" {
					t.Fatalf("over the %s cap: got %q, want no response", l, got)
				}
				if got := offenderStrikes(h, tr.reason); got != strikes+1 {
					t.Errorf("%s strikes = %d, want %d (exactly one)", tr.reason, got, strikes+1)
				}
				if got := totalAdmissionDrops(h); got != adm {
					t.Errorf("admission drops = %d, want %d: the request reached a handler", got, adm)
				}

				opts := admissionDrops(h, dropOptions)
				c.send(l, false)
				deadline := time.Now().Add(5 * time.Second)
				for admissionDrops(h, dropOptions) <= opts {
					if time.Now().After(deadline) {
						t.Fatalf("at the %s cap: the request never reached admission", l)
					}
					time.Sleep(10 * time.Millisecond)
				}
				if got := structDrops(h, l); got != drops+1 {
					t.Errorf("structure drops %s = %d after the request at the cap, want %d", l, got, drops+1)
				}
				if got := offenderStrikes(h, tr.reason); got != strikes+1 {
					t.Errorf("%s strikes = %d after the request at the cap, want %d", tr.reason, got, strikes+1)
				}
			})
		}
	}
	if bannedLoopback(h) || bannedLoopbackUDP(h) {
		t.Error("banned below shield.admission_ban")
	}
}

// An INVITE over a cap gets nothing back, not even the 100 Trying sipgo
// sends on its own after 200 ms when a handler has not answered.
func TestStructCapInviteGetsNoTrying(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	c := dialCap(t, "udp", h.publicUDP)
	c.sendMethod(sip.INVITE, capVia, true)
	waitStructDrops(t, h, capVia, 1)
	if got := c.reply(time.Second); got != "" {
		t.Fatalf("INVITE over the via cap: got %q, want no response", got)
	}
	if n := len(h.fs.received(sip.INVITE)); n != 0 {
		t.Errorf("the switch saw %d INVITEs, want 0", n)
	}
}

// A carrier source is never struck: a request at each cap is answered, one
// over it is dropped with no response and counted, and neither strikes nor
// bans, over UDP and TCP.
func TestStructCapCarrierSourceDroppedNotStruck(t *testing.T) {
	h := startStreamHarness(t, streamOpts{tcp: true, carrierSources: "127.0.0.1"})
	setAdmissionBan(h, "1/5m")
	for _, tr := range []struct{ transport, dest string }{{"udp", h.publicUDP}, {"tcp", h.publicTCP}} {
		for _, l := range capLimits {
			t.Run(tr.transport+"/"+l.String(), func(t *testing.T) {
				c := dialCap(t, tr.transport, tr.dest)
				c.send(l, false)
				if got := c.reply(3 * time.Second); !strings.HasPrefix(got, "SIP/2.0 200") {
					t.Fatalf("at the %s cap: got %q, want 200", l, got)
				}
				drops := structDrops(h, l)
				c.send(l, true)
				waitStructDrops(t, h, l, drops+1)
				if got := c.reply(300 * time.Millisecond); got != "" {
					t.Fatalf("over the %s cap: got %q, want no response", l, got)
				}
			})
		}
	}
	if _, total := h.srv.currentShield().Offenders(10); total != 0 {
		t.Errorf("offenders = %d, want none for a carrier source", total)
	}
	if bannedLoopback(h) || bannedLoopbackUDP(h) {
		t.Error("a carrier source was banned")
	}
}

// The trusted private socket is never checked: the same requests over
// every cap are answered.
func TestStructCapPrivateSocketNotChecked(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	for _, l := range capLimits {
		c := dialCap(t, "udp", h.privateSIP)
		c.send(l, true)
		if got := c.reply(3 * time.Second); !strings.HasPrefix(got, "SIP/2.0 ") {
			t.Errorf("over the %s cap on the private socket: got %q, want an answer", l, got)
		}
	}
	for _, l := range capLimits {
		if n := structDrops(h, l); n != 0 {
			t.Errorf("structure drops %s = %d, want 0 on the private socket", l, n)
		}
	}
	if _, total := h.srv.currentShield().Offenders(10); total != 0 {
		t.Errorf("offenders = %d, want none", total)
	}
}

// chromeOfferSDP is an audio offer as Chrome makes it for JsSIP or SIP.js:
// BUNDLE, several codecs with RED and two telephone-events, host, srflx and
// tcp candidates, a fingerprint, rtcp-fb, extmap, msid and ssrc lines.
func chromeOfferSDP(rtpPort int) string {
	lines := []string{
		"v=0",
		"o=- 7193547464913485519 2 IN IP4 127.0.0.1",
		"s=-",
		"t=0 0",
		"a=group:BUNDLE 0",
		"a=extmap-allow-mixed",
		"a=msid-semantic: WMS 5b6d1f8e-0b7c-4a7e-9d1e-3f9a2c8b4d61",
		fmt.Sprintf("m=audio %d UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126", rtpPort),
		"c=IN IP4 192.168.44.44",
		"a=rtcp:9 IN IP4 0.0.0.0",
		fmt.Sprintf("a=candidate:1467250027 1 udp 2122260223 192.168.44.44 %d typ host generation 0 network-id 1 network-cost 10", rtpPort),
		fmt.Sprintf("a=candidate:3061537402 1 udp 2122194687 10.0.0.7 %d typ host generation 0 network-id 2 network-cost 50", rtpPort+2),
		fmt.Sprintf("a=candidate:2867396839 1 udp 1686052607 203.0.113.99 %d typ srflx raddr 192.168.44.44 rport %d generation 0 network-id 1 network-cost 10", rtpPort, rtpPort),
		"a=candidate:435653019 1 tcp 1518280447 192.168.44.44 9 typ host tcptype active generation 0 network-id 1 network-cost 10",
		"a=ice-ufrag:F7gI",
		"a=ice-pwd:x9cmlYzichV2XlhiMu8gAA",
		"a=ice-options:trickle",
		"a=fingerprint:sha-256 6B:8B:F0:65:5F:78:E2:51:3B:AC:6F:F3:3F:46:1B:35:DC:B8:5F:64:1A:24:C2:43:F0:A1:58:D0:A1:2C:19:08",
		"a=setup:actpass",
		"a=mid:0",
		"a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
		"a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
		"a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
		"a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
		"a=sendrecv",
		"a=msid:5b6d1f8e-0b7c-4a7e-9d1e-3f9a2c8b4d61 9f3e2a7c-1d4b-4c8e-8a6f-2b5d7e9c1a30",
		"a=rtcp-mux",
		"a=rtpmap:111 opus/48000/2",
		"a=rtcp-fb:111 transport-cc",
		"a=fmtp:111 minptime=10;useinbandfec=1",
		"a=rtpmap:63 red/48000/2",
		"a=fmtp:63 111/111",
		"a=rtpmap:9 G722/8000",
		"a=rtpmap:0 PCMU/8000",
		"a=rtpmap:8 PCMA/8000",
		"a=rtpmap:13 CN/8000",
		"a=rtpmap:110 telephone-event/48000",
		"a=rtpmap:126 telephone-event/8000",
		"a=ssrc:3570614608 cname:4TOk42mSjXCkVIa6",
		"a=ssrc:3570614608 msid:5b6d1f8e-0b7c-4a7e-9d1e-3f9a2c8b4d61 9f3e2a7c-1d4b-4c8e-8a6f-2b5d7e9c1a30",
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

// A browser INVITE as JsSIP sends it after a proxy challenge, with Chrome's
// full audio offer, passes every cap and is answered.
func TestStructCapBrowserInvitePasses(t *testing.T) {
	h := startHarness(t, true)
	browser := newWSClient(t)
	invite := browser.buildInvite("1001", "2002", "example.com", chromeOfferSDP(51234))
	for _, hdr := range []sip.Header{
		sip.NewHeader("Session-Expires", "90"),
		sip.NewHeader("Allow", "INVITE,ACK,CANCEL,BYE,UPDATE,MESSAGE,OPTIONS,REFER,INFO,NOTIFY"),
		sip.NewHeader("Supported", "timer,ice,replaces,outbound"),
		sip.NewHeader("User-Agent", "JsSIP 3.10.1"),
		sip.NewHeader("Proxy-Authorization", `Digest algorithm=MD5, username="1001", realm="example.com", `+
			`nonce="Z3x9bWQ1LXN0YWxlLW5vbmNlLWZvci10ZXN0cw", uri="sip:2002@example.com", `+
			`response="6629fae49393a05397450978507c4ef1", qop=auth, cnonce="9s2l1kq0h7ba", nc=00000001`),
		sip.NewHeader("X-App-Session", "c1f0e2d3-4b5a-6978-8a9b-0c1d2e3f4a5b"),
	} {
		invite.AppendHeader(hdr)
	}
	if l, _ := fsip.OverLimit(invite); l != fsip.LimitNone {
		t.Fatalf("the fixture itself is over the %s cap", l)
	}
	res := browser.do(t, invite, h.publicWS)
	if res.StatusCode != 200 {
		t.Fatalf("browser INVITE: got %d, want 200", res.StatusCode)
	}
	if got := h.fs.waitFor(sip.INVITE, 1, 3*time.Second); len(got) != 1 {
		t.Fatalf("the switch saw %d INVITEs, want 1", len(got))
	}
	for _, l := range capLimits {
		if n := structDrops(h, l); n != 0 {
			t.Errorf("structure drops %s = %d, want 0", l, n)
		}
	}
	sendAck(t, browser, invite, res, h.publicWS)
	if r := browser.do(t, buildBye(browser, invite, res), h.publicWS); r.StatusCode != 200 {
		t.Errorf("BYE: got %d", r.StatusCode)
	}
	waitForRelease(t, h)
}

// shakenIdentity is an Identity header value (RFC 8224, RFC 8588) the size
// carriers send: a PASSporT for ES256 with its info, alg and ppt
// parameters. The signature is zero bytes: nothing here verifies it.
func shakenIdentity(orig, dest string) string {
	const cert = "https://cert.carrier.example/shaken/2026/sti-cert.pem"
	enc := base64.RawURLEncoding
	header := `{"alg":"ES256","ppt":"shaken","typ":"passport","x5u":"` + cert + `"}`
	payload := fmt.Sprintf(`{"attest":"A","dest":{"tn":["%s"]},"iat":1765324800,`+
		`"orig":{"tn":"%s"},"origid":"4437c7eb-8f7a-4f0e-a863-f53a0e60251a"}`, dest, orig)
	return enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload)) + "." +
		enc.EncodeToString(make([]byte, 64)) + ";info=<" + cert + ">;alg=ES256;ppt=shaken"
}

// A carrier INVITE that has crossed MaxVia hops, with the Record-Route
// entries and identity headers carriers add (a STIR/SHAKEN Identity
// among them), passes and is answered; the switch sees every Via.
func TestStructCapCarrierInviteLongViaChainPasses(t *testing.T) {
	h := startHarness(t, false)
	carrier := newUDPClient(t)
	invite := carrier.buildInvite("+15551230000", "+15559870000", "example.com", phoneOfferSDP(40000))
	for i := 1; i < capVia.Max(); i++ {
		v := &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP",
			Host: fmt.Sprintf("198.51.100.%d", i), Port: 5060, Params: sip.NewParams()}
		v.Params.Add("branch", fmt.Sprintf("z9hG4bKhop%d", i))
		invite.AppendHeader(v)
	}
	for i := 0; i < 4; i++ {
		u := sip.Uri{Host: fmt.Sprintf("sbc%d.carrier.example", i), UriParams: sip.NewParams()}
		u.UriParams.Add("lr", "")
		invite.AppendHeader(&sip.RecordRouteHeader{Address: u})
	}
	for _, hdr := range []sip.Header{
		sip.NewHeader("Identity", shakenIdentity("15551230000", "15559870000")),
		sip.NewHeader("P-Asserted-Identity", "<sip:+15551230000@carrier.example;user=phone>"),
		sip.NewHeader("Remote-Party-ID", `"Caller" <sip:+15551230000@carrier.example>;party=calling;screen=yes;privacy=off`),
		sip.NewHeader("Diversion", "<sip:+15550001111@carrier.example>;reason=unconditional;counter=1"),
		sip.NewHeader("Diversion", "<sip:+15550002222@carrier.example>;reason=no-answer;counter=1"),
		sip.NewHeader("History-Info", "<sip:+15550001111@carrier.example>;index=1"),
		sip.NewHeader("History-Info", "<sip:+15559870000@carrier.example?Reason=SIP%3Bcause%3D302>;index=1.1"),
		sip.NewHeader("P-Charging-Vector", "icid-value=1a2b3c4d5e6f;icid-generated-at=203.0.113.5;orig-ioi=carrier.example"),
		sip.NewHeader("Privacy", "none"),
		sip.NewHeader("Supported", "timer,replaces"),
		sip.NewHeader("Allow", "INVITE,ACK,CANCEL,BYE,OPTIONS,UPDATE,INFO,PRACK,REFER,NOTIFY"),
		sip.NewHeader("Session-Expires", "1800;refresher=uac"),
		sip.NewHeader("Min-SE", "90"),
		sip.NewHeader("Accept", "application/sdp"),
		sip.NewHeader("P-Early-Media", "supported"),
		sip.NewHeader("X-Carrier-Trunk", "trunk-7"),
		sip.NewHeader("X-Carrier-Route", "us-east-2"),
	} {
		invite.AppendHeader(hdr)
	}
	if l, n := fsip.OverLimit(invite); l != fsip.LimitNone {
		t.Fatalf("the fixture itself is over the %s cap (%d)", l, n)
	}
	res := carrier.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("carrier INVITE: got %d, want 200", res.StatusCode)
	}
	got := h.fs.waitFor(sip.INVITE, 1, 3*time.Second)
	if len(got) != 1 {
		t.Fatalf("the switch saw %d INVITEs, want 1", len(got))
	}
	if n := len(got[0].GetHeaders("Via")); n < capVia.Max() {
		t.Errorf("the switch saw %d Via entries, want the carrier's %d and FreeSBC's", n, capVia.Max())
	}
	for _, l := range capLimits {
		if n := structDrops(h, l); n != 0 {
			t.Errorf("structure drops %s = %d, want 0", l, n)
		}
	}
	sendAck(t, carrier, invite, res, h.publicUDP)
	if r := carrier.do(t, buildBye(carrier, invite, res), h.publicUDP); r.StatusCode != 200 {
		t.Errorf("BYE: got %d", r.StatusCode)
	}
	waitForRelease(t, h)
}

// A public party's response over a cap is not relayed to the switch (the
// relay treats it as unroutable) and is counted; the registered client that
// sent it is not struck. Its answer at the cap passes.
func TestStructCapPublicResponseNotRelayed(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	setAdmissionBan(h, "1/5m")
	phone := newUDPClient(t)
	ruri := auditRegisterPhone(t, h, phone, "1001")
	drain(phone.inbound)
	// A response with a header near maxHeaderLine is past sipgo's UDP send
	// ceiling (raiseUDPSendLimit), so the phone writes it itself, from
	// another port of its IP.
	raw := auditUDP(t)
	pub, err := net.ResolveUDPAddr("udp", h.publicUDP)
	if err != nil {
		t.Fatal(err)
	}
	var rrs, long atomic.Int64
	phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, 200, "OK", nil)
		for i := 0; i < int(rrs.Load()); i++ {
			u := sip.Uri{Host: fmt.Sprintf("p%d.example.com", i), UriParams: sip.NewParams()}
			u.UriParams.Add("lr", "")
			res.AppendHeader(&sip.RecordRouteHeader{Address: u})
		}
		if n := int(long.Load()); n > 0 {
			name, value, _ := strings.Cut(capLongLine(n), ": ")
			res.AppendHeader(sip.NewHeader(name, value))
			_, _ = raw.WriteToUDP([]byte(res.String()), pub)
			return
		}
		_ = tx.Respond(res)
	})
	message := func(wait time.Duration) *sip.Response {
		t.Helper()
		req := h.fs.callRequest(ruri, h.privateSIP, "hello phone")
		req.Method = sip.MESSAGE
		req.CSeq().MethodName = sip.MESSAGE
		req.RemoveHeader("Content-Type")
		req.AppendHeader(sip.NewHeader("Content-Type", "text/plain"))
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		tx, err := h.fs.cli.TransactionRequest(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Terminate()
		for {
			select {
			case res := <-tx.Responses():
				if res != nil && res.StatusCode >= 200 {
					return res
				}
			case <-tx.Done():
				return nil
			case <-ctx.Done():
				return nil
			}
		}
	}

	// The header-line case is past the send ceiling as well, so only its
	// drop count tells the cap's drop from a failed send.
	for _, c := range []struct {
		limit     fsip.Limit
		rrs, long int
	}{
		{capRecordRoute, capRecordRoute.Max() + 1, 0},
		{capHeaderLine, 0, capHeaderLine.Max() + 1},
	} {
		rrs.Store(int64(c.rrs))
		long.Store(int64(c.long))
		drops := structDrops(h, c.limit)
		if res := message(1500 * time.Millisecond); res != nil {
			t.Fatalf("over the %s cap: the switch got %d, want nothing", c.limit, res.StatusCode)
		}
		if waitInbound(phone, sip.MESSAGE, time.Second) == nil {
			t.Fatal("the phone never received the MESSAGE")
		}
		waitStructDrops(t, h, c.limit, drops+1)
	}
	if _, total := h.srv.currentShield().Offenders(10); total != 0 {
		t.Errorf("offenders = %d, want none for a registered client", total)
	}

	rrs.Store(int64(capRecordRoute.Max()))
	long.Store(0)
	if res := message(5 * time.Second); res == nil || res.StatusCode != 200 {
		t.Fatalf("at the record_route cap: the switch got %v, want 200", res)
	}

	// At the header-line cap the response passes the cap and is relayed
	// (counted out); the private socket's send ceiling, not the cap, stops
	// it reaching the switch.
	rrs.Store(0)
	long.Store(int64(capHeaderLine.Max()))
	out := h.srv.metrics.Snapshot().ResponsesOut["2xx"]
	drops := structDrops(h, capHeaderLine)
	_ = message(1500 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for h.srv.metrics.Snapshot().ResponsesOut["2xx"] <= out {
		if time.Now().After(deadline) {
			t.Fatal("at the header_line cap: the response was never relayed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := structDrops(h, capHeaderLine); got != drops {
		t.Errorf("structure drops header_line = %d at the cap, want %d", got, drops)
	}
}

// guard's drop and its strike reach the drop summary as malformed reads.
func TestStructCapInDropSummary(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	h.srv.dropSummary.take(time.Minute)
	c := dialCap(t, "udp", h.publicUDP)
	c.send(capHeaders, true)
	waitStructDrops(t, h, capHeaders, 1)
	msg, ok := h.srv.dropSummary.take(time.Minute)
	want := "admission drops: 1 in 1m0s (0 admission, 1 malformed, 0 connection) from 1 sources, top=127.0.0.1 (0 admission, 1 malformed, 0 connection)"
	if !ok || msg != want {
		t.Fatalf("summary = %q, %v; want %q", msg, ok, want)
	}
}
