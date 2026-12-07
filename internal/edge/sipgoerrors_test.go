package edge

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Contract tests guarding the sipgoHandler rewrite of the six sipgo v1.6.0
// Error records a remote peer can trigger on public listeners (issue #317).
// Each end-to-end test drives real sipgo over loopback sockets through a
// harness whose logger is wrapped by newSipgoHandler, and fails if a sipgo
// upgrade changes the message strings, levels or attributes, or lets request
// or response text reach a log record.

const canary317 = "canary317"

var rawSipgoPeerErrorMsgs = map[string]bool{
	sipgoTCPReadErrMsg:       true,
	sipgoWSReadErrMsg:        true,
	sipgoKeepalivePongErrMsg: true,
	sipgoServerTxErrMsg:      true,
	sipgoStateless400ErrMsg:  true,
	sipgoClientTxErrMsg:      true,
}

func dialRawTCP(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	tcpConn, ok := raw.(*net.TCPConn)
	if !ok {
		_ = raw.Close()
		t.Fatalf("dial %s: expected *net.TCPConn, got %T", addr, raw)
	}
	return tcpConn
}

func resetTCP(t *testing.T, tcpConn *net.TCPConn) {
	t.Helper()
	if err := tcpConn.SetLinger(0); err != nil {
		t.Fatalf("SetLinger(0): %v", err)
	}
	_ = tcpConn.Close()
}

func upgradeWS(t *testing.T, conn net.Conn, addr string) {
	t.Helper()
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Protocol: sip\r\n\r\n", addr)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read ws upgrade response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade status = %d, want 101", resp.StatusCode)
	}
}

// partialWSFrame builds a masked RFC 6455 client text frame header declaring
// declaredLen bytes of payload (supporting 7-bit, 16-bit and 64-bit length
// encodings), followed by only sentPayload bytes.
func partialWSFrame(t *testing.T, declaredLen int, sentPayload []byte) []byte {
	t.Helper()
	if declaredLen <= len(sentPayload) {
		t.Fatalf("partialWSFrame: declaredLen %d must exceed len(sentPayload) %d", declaredLen, len(sentPayload))
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	var hdr []byte
	switch {
	case declaredLen < 126:
		hdr = []byte{0x81, 0x80 | byte(declaredLen)}
	case declaredLen <= 0xffff:
		hdr = []byte{0x81, 0x80 | 126, 0, 0}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(declaredLen))
	default:
		hdr = make([]byte, 10)
		hdr[0] = 0x81
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(declaredLen))
	}
	out := make([]byte, 0, len(hdr)+4+len(sentPayload))
	out = append(out, hdr...)
	out = append(out, mask[:]...)
	for i, b := range sentPayload {
		out = append(out, b^mask[i%4])
	}
	return out
}

// assertPeerErrorContract checks the invariants every peer-error contract test
// shares:
//   - (a) none of the six raw sipgo messages reached the inner handler at any
//     level, and no record at Error or above was logged;
//   - (b) the rewritten Debug record is present with the expected kind and
//     either cause (transaction kinds, with error/req/reason absent) or
//     transport + error (stream kinds);
//   - (c) PeerErrors[kind] >= 1 and every fixed kind is exported from zero;
//   - (d) neither canary317 nor canary appears in any record at any level.
func assertPeerErrorContract(t *testing.T, rec *logRecorder, snap Snapshot, wantKind, wantCause, wantTransport string) {
	t.Helper()
	assertNoPayloadLogged(t, rec)

	txKind := wantCause != ""
	wantMsg := sipgoTransportPeerErrMsg
	if txKind {
		wantMsg = sipgoTxPeerErrMsg
	}

	var matchedDebug bool
	for _, r := range rec.snapshot() {
		if rawSipgoPeerErrorMsgs[r.msg] {
			t.Errorf("raw sipgo peer error record reached inner handler: level=%s msg=%q attrs=%v", r.level, r.msg, r.attrs)
		}
		if r.level >= slog.LevelError {
			t.Errorf("ERROR record reached inner handler: msg=%q attrs=%v", r.msg, r.attrs)
		}
		if strings.Contains(r.msg, canary317) {
			t.Errorf("record message leaks canary: %q", r.msg)
		}
		for k, v := range r.attrs {
			if strings.Contains(k, canary317) || strings.Contains(v, canary317) {
				t.Errorf("record %q (level=%s) leaks canary in attribute %s=%q", r.msg, r.level, k, v)
			}
		}
		if r.level == slog.LevelDebug && r.msg == wantMsg && r.attrs["kind"] == wantKind {
			if txKind {
				if r.attrs["cause"] != wantCause {
					t.Errorf("Debug record cause = %q, want %q (attrs=%v)", r.attrs["cause"], wantCause, r.attrs)
				}
				for _, forbidden := range []string{"error", "req", "reason"} {
					if _, ok := r.attrs[forbidden]; ok {
						t.Errorf("transaction Debug record carries forbidden attr %q: %v", forbidden, r.attrs)
					}
				}
			} else {
				if r.attrs["transport"] != wantTransport {
					t.Errorf("Debug record transport = %q, want %q (attrs=%v)", r.attrs["transport"], wantTransport, r.attrs)
				}
				if r.attrs["error"] == "" {
					t.Errorf("stream Debug record missing error attr: %v", r.attrs)
				}
			}
			matchedDebug = true
		}
	}
	if !matchedDebug {
		t.Errorf("missing Debug rewrite %q for kind=%q cause=%q transport=%q", wantMsg, wantKind, wantCause, wantTransport)
	}
	if snap.PeerErrors[wantKind] < 1 {
		t.Errorf("PeerErrors[%q] = %d, want >= 1", wantKind, snap.PeerErrors[wantKind])
	}
	for _, label := range peerErrorKindLabels {
		if _, ok := snap.PeerErrors[label]; !ok {
			t.Errorf("PeerErrors missing exported zero label %q", label)
		}
	}
}

// UDP OPTIONS missing Via with canary in the Request-URI: sipgo's
// TransactionLayer.handleRequestBackground logs "Server tx failed to handle
// request", which sipgoHandler rewrites to Debug kind=request_tx
// cause=make_key with no Request-URI text in any record.
func TestSipgoPeerErrorLogContractRequestTx(t *testing.T) {
	rec := newLogRecorder()
	h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
	c := dialRawUDP(t, freePort(t), portOf(h.publicUDP))
	defer c.Close()

	req := fmt.Sprintf("OPTIONS sip:%s@%s SIP/2.0\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:probe@example.com>;tag=tx1\r\n"+
		"To: <sip:%s@%s>\r\n"+
		"Call-ID: reqtx-1\r\n"+
		"CSeq: 1 OPTIONS\r\n"+
		"Content-Length: 0\r\n\r\n",
		canary317, h.publicUDP, canary317, h.publicUDP)
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "request_tx counter", func() bool {
		return h.srv.metrics.Snapshot().PeerErrors["request_tx"] >= 1
	})
	assertPeerErrorContract(t, rec, h.srv.metrics.Snapshot(), "request_tx", "make_key", "")
}

// Oversized (~8.4 KiB) UDP request missing CSeq whose stateless 400 exceeds
// UDPMTUSize-200: TransactionLayer.rejectMalformedRequest logs "Failed to send
// stateless 400 for malformed request", rewritten to Debug kind=stateless_400
// cause=mtu with no Request-URI text in any record.
func TestSipgoPeerErrorLogContractStateless400(t *testing.T) {
	rec := newLogRecorder()
	h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
	c := dialRawUDP(t, freePort(t), portOf(h.publicUDP))
	defer c.Close()

	var b strings.Builder
	fmt.Fprintf(&b, "OPTIONS sip:%s@%s SIP/2.0\r\n", canary317, h.publicUDP)
	fmt.Fprintf(&b, "Via: SIP/2.0/UDP %s;branch=z9hG4bK-mtu400\r\n", c.LocalAddr())
	// 72 Record-Route headers put the request around 8.4 KiB: above
	// UDPMTUSize-200, below macOS's default net.inet.udp.maxdgram, and under
	// fsip.MaxReadSize.
	for i := range 72 {
		fmt.Fprintf(&b, "Record-Route: <sip:pad%03d.example.invalid;lr;p=%s>\r\n", i, strings.Repeat("a", 64))
	}
	fmt.Fprintf(&b, "Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <sip:probe@example.com>;tag=mtu400\r\n")
	fmt.Fprintf(&b, "To: <sip:%s@%s>\r\n", canary317, h.publicUDP)
	fmt.Fprintf(&b, "Call-ID: mtu400-1\r\n")
	fmt.Fprintf(&b, "Content-Length: 0\r\n\r\n")

	if _, err := c.Write([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "stateless_400 and request_tx counters", func() bool {
		snap := h.srv.metrics.Snapshot()
		return snap.PeerErrors["stateless_400"] >= 1 && snap.PeerErrors["request_tx"] >= 1
	})
	snap := h.srv.metrics.Snapshot()
	assertPeerErrorContract(t, rec, snap, "stateless_400", "mtu", "")
	assertPeerErrorContract(t, rec, snap, "request_tx", "make_key", "")
}

// UDP SIP response missing CSeq with canary as the status reason phrase:
// TransactionLayer.handleResponseBackground logs "Client tx failed to handle
// response", rewritten to Debug kind=response_tx cause=make_key with no
// response text in any record.
func TestSipgoPeerErrorLogContractResponseTx(t *testing.T) {
	rec := newLogRecorder()
	h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
	c := dialUDP(t, h.publicUDP)

	resp := fmt.Sprintf("SIP/2.0 200 %s\r\n"+
		"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-resp317\r\n"+
		"From: <sip:a@example.com>;tag=f1\r\n"+
		"To: <sip:b@example.com>;tag=t1\r\n"+
		"Call-ID: resp317-1\r\n"+
		"Content-Length: 0\r\n\r\n", canary317)
	if _, err := c.Write([]byte(resp)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "response_tx counter", func() bool {
		return h.srv.metrics.Snapshot().PeerErrors["response_tx"] >= 1
	})
	assertPeerErrorContract(t, rec, h.srv.metrics.Snapshot(), "response_tx", "make_key", "")
}

// TCP peer RST: TransportTCP.readConnection logs "Read error", rewritten to
// Debug kind=stream_read with transport=TCP and the socket error.
func TestSipgoPeerErrorLogContractStreamReadTCP(t *testing.T) {
	rec := newLogRecorder()
	h := startStreamHarness(t, streamOpts{tcp: true, log: rec})
	tcpConn := dialRawTCP(t, h.publicTCP)
	rc := &rawConn{Conn: tcpConn, br: bufio.NewReader(tcpConn)}

	// Prove the connection is past accept and inside sipgo's read loop without
	// relying on sipgo's Debug log messages.
	rc.expectServing(t, "tcp", 1)
	waitFor(t, 3*time.Second, "stream open", func() bool { return h.srv.streams.open() == 1 })

	resetTCP(t, tcpConn)
	waitFor(t, 3*time.Second, "stream_read counter and close", func() bool {
		return h.srv.streams.open() == 0 && h.srv.metrics.Snapshot().PeerErrors["stream_read"] >= 1
	})
	assertPeerErrorContract(t, rec, h.srv.metrics.Snapshot(), "stream_read", "", "TCP")
}

// WS peer FIN partway through a frame after the upgrade: WSConnection.Read
// returns io.ErrUnexpectedEOF and TransportWS.readConnection logs "Got TCP
// error", rewritten to Debug kind=stream_read with transport=WS.
func TestSipgoPeerErrorLogContractStreamReadWS(t *testing.T) {
	rec := newLogRecorder()
	h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
	tcpConn := dialRawTCP(t, h.publicWS)
	upgradeWS(t, tcpConn, h.publicWS)
	waitFor(t, 3*time.Second, "ws stream open", func() bool { return h.srv.streams.open() == 1 })

	if _, err := tcpConn.Write(partialWSFrame(t, 40, []byte("OPTIONS si"))); err != nil {
		t.Fatal(err)
	}
	_ = tcpConn.Close()
	waitFor(t, 3*time.Second, "ws stream_read counter and close", func() bool {
		return h.srv.streams.open() == 0 && h.srv.metrics.Snapshot().PeerErrors["stream_read"] >= 1
	})
	assertPeerErrorContract(t, rec, h.srv.metrics.Snapshot(), "stream_read", "", "WS")
}

// TCP double-CRLF keep-alive ping followed immediately by a peer RST:
// TransportTCP.readConnection fails to write the pong and logs "Failed to pong
// keep alive", rewritten to Debug kind=keepalive_pong with transport=TCP.
func TestSipgoPeerErrorLogContractKeepalivePong(t *testing.T) {
	rec := newLogRecorder()
	h := startStreamHarness(t, streamOpts{tcp: true, log: rec})

	// Writing "\r\n\r\n" and resetting right away hits pong write failure on
	// the first attempt in practice; allow a few attempts in case an RST
	// overtakes the read on a loaded machine.
	for range 8 {
		tcpConn := dialRawTCP(t, h.publicTCP)
		waitFor(t, 3*time.Second, "tcp stream open", func() bool { return h.srv.streams.open() >= 1 })
		if _, err := tcpConn.Write([]byte("\r\n\r\n")); err != nil {
			_ = tcpConn.Close()
			t.Fatalf("write keep-alive: %v", err)
		}
		resetTCP(t, tcpConn)
		waitFor(t, 3*time.Second, "tcp stream closed", func() bool { return h.srv.streams.open() == 0 })
		if h.srv.metrics.Snapshot().PeerErrors["keepalive_pong"] >= 1 {
			break
		}
	}
	assertPeerErrorContract(t, rec, h.srv.metrics.Snapshot(), "keepalive_pong", "", "TCP")
}

// Unit test for sipgoHandler.handlePeerError: exercises every kind and every
// cause (including the racy get_connection path and stateless_400
// no_connection/other), verifies no canary leaks from req/reason/error,
// checks the once-a-minute Warn dedupe, and confirms unrelated records pass
// through unchanged.
func TestSipgoPeerErrorHandlerUnit(t *testing.T) {
	rec := newLogRecorder()
	var mu sync.Mutex
	counts := map[string]int{}
	h := newSipgoHandler(rec, sipgoCounts{
		peerError: func(kind string) {
			mu.Lock()
			counts[kind]++
			mu.Unlock()
		},
	})
	now := time.Unix(2000, 0)
	h.peerErr.now = func() time.Time { return now }

	root := slog.New(h).With("caller", "sipgo")
	tcpLog := root.With("caller", "Transport<TCP>")
	tlsLog := root.With("caller", "Transport<TLS>")
	wsLog := root.With("caller", "Transport<WS>")
	wssLog := root.With("caller", "Transport<WSS>")
	txLog := root.With("caller", "TransactionLayer")

	type unitCase struct {
		name          string
		emit          func()
		wantMsg       string
		wantKind      string
		wantCause     string
		wantTransport string
	}
	cases := []unitCase{
		{
			name:          "tcp_read_error",
			emit:          func() { tcpLog.Error(sipgoTCPReadErrMsg, "error", errors.New("read: connection reset by peer")) },
			wantMsg:       sipgoTransportPeerErrMsg,
			wantKind:      "stream_read",
			wantTransport: "TCP",
		},
		{
			name:          "tls_read_error",
			emit:          func() { tlsLog.Error(sipgoTCPReadErrMsg, "error", errors.New("read: connection reset by peer")) },
			wantMsg:       sipgoTransportPeerErrMsg,
			wantKind:      "stream_read",
			wantTransport: "TLS",
		},
		{
			name:          "ws_got_tcp_error",
			emit:          func() { wsLog.Error(sipgoWSReadErrMsg, "error", io.ErrUnexpectedEOF) },
			wantMsg:       sipgoTransportPeerErrMsg,
			wantKind:      "stream_read",
			wantTransport: "WS",
		},
		{
			name:          "wss_got_tcp_error",
			emit:          func() { wssLog.Error(sipgoWSReadErrMsg, "error", errors.New("read: connection reset by peer")) },
			wantMsg:       sipgoTransportPeerErrMsg,
			wantKind:      "stream_read",
			wantTransport: "WSS",
		},
		{
			name:          "tcp_keepalive_pong",
			emit:          func() { tcpLog.Error(sipgoKeepalivePongErrMsg, "error", errors.New("write: broken pipe")) },
			wantMsg:       sipgoTransportPeerErrMsg,
			wantKind:      "keepalive_pong",
			wantTransport: "TCP",
		},
		{
			name: "request_tx_make_key",
			emit: func() {
				txLog.Error(sipgoServerTxErrMsg,
					"error", fmt.Errorf("make key failed: 'Via' header not found in message 'Recipient=sip:%s@127.0.0.1'", canary317),
					"req", fmt.Sprintf("OPTIONS sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "request_tx",
			wantCause: "make_key",
		},
		{
			name: "request_tx_get_connection",
			emit: func() {
				txLog.Error(sipgoServerTxErrMsg,
					"error", fmt.Errorf("server tx get connection failed: dial tcp 127.0.0.1:1: connect: connection refused (%s)", canary317),
					"req", fmt.Sprintf("OPTIONS sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "request_tx",
			wantCause: "get_connection",
		},
		{
			name: "request_tx_other",
			emit: func() {
				txLog.Error(sipgoServerTxErrMsg,
					"error", fmt.Errorf("unexpected message error %s", canary317),
					"req", fmt.Sprintf("INVITE sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "request_tx",
			wantCause: "other",
		},
		{
			name: "stateless_400_mtu",
			emit: func() {
				txLog.Error(sipgoStateless400ErrMsg,
					"error", errors.New("size of packet larger than MTU"),
					"reason", fmt.Sprintf("'CSeq' header not found in message 'Recipient=sip:%s@127.0.0.1'", canary317),
					"req", fmt.Sprintf("OPTIONS sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "stateless_400",
			wantCause: "mtu",
		},
		{
			name: "stateless_400_no_connection",
			emit: func() {
				txLog.Error(sipgoStateless400ErrMsg,
					"error", errors.New("connection does not exists"),
					"reason", fmt.Sprintf("'Via' header not found in message 'Recipient=sip:%s@127.0.0.1'", canary317),
					"req", fmt.Sprintf("OPTIONS sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "stateless_400",
			wantCause: "no_connection",
		},
		{
			name: "stateless_400_other",
			emit: func() {
				txLog.Error(sipgoStateless400ErrMsg,
					"error", fmt.Errorf("write failed %s", canary317),
					"reason", fmt.Sprintf("malformed %s", canary317),
					"req", fmt.Sprintf("OPTIONS sip:%s@127.0.0.1 SIP/2.0", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "stateless_400",
			wantCause: "other",
		},
		{
			name: "response_tx_make_key",
			emit: func() {
				txLog.Error(sipgoClientTxErrMsg,
					"error", fmt.Errorf("make key failed: 'CSeq' header not found in message 'response status=200 reason=%s'", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "response_tx",
			wantCause: "make_key",
		},
		{
			name: "response_tx_other",
			emit: func() {
				txLog.Error(sipgoClientTxErrMsg,
					"error", fmt.Errorf("other response failure %s", canary317))
			},
			wantMsg:   sipgoTxPeerErrMsg,
			wantKind:  "response_tx",
			wantCause: "other",
		},
	}

	for _, tc := range cases {
		before := len(rec.snapshot())
		tc.emit()
		got := rec.snapshot()[before:]
		var foundDebug bool
		for _, r := range got {
			if r.level >= slog.LevelError {
				t.Errorf("%s: emitted ERROR %q %v", tc.name, r.msg, r.attrs)
			}
			if rawSipgoPeerErrorMsgs[r.msg] {
				t.Errorf("%s: raw sipgo msg %q leaked", tc.name, r.msg)
			}
			if strings.Contains(r.msg, canary317) {
				t.Errorf("%s: msg leaks canary: %q", tc.name, r.msg)
			}
			for k, v := range r.attrs {
				if strings.Contains(k, canary317) || strings.Contains(v, canary317) {
					t.Errorf("%s: attr %s=%q leaks canary", tc.name, k, v)
				}
			}
			if r.level == slog.LevelDebug && r.msg == tc.wantMsg {
				if r.attrs["kind"] != tc.wantKind {
					t.Errorf("%s: kind=%q, want %q", tc.name, r.attrs["kind"], tc.wantKind)
				}
				if tc.wantCause != "" {
					if r.attrs["cause"] != tc.wantCause {
						t.Errorf("%s: cause=%q, want %q", tc.name, r.attrs["cause"], tc.wantCause)
					}
					for _, forbidden := range []string{"error", "req", "reason"} {
						if _, ok := r.attrs[forbidden]; ok {
							t.Errorf("%s: transaction Debug record carries forbidden attr %q", tc.name, forbidden)
						}
					}
				} else {
					if r.attrs["transport"] != tc.wantTransport || r.attrs["error"] == "" {
						t.Errorf("%s: stream Debug attrs = %v, want transport=%q and error", tc.name, r.attrs, tc.wantTransport)
					}
				}
				foundDebug = true
			}
		}
		if !foundDebug {
			t.Errorf("%s: missing Debug record %q", tc.name, tc.wantMsg)
		}
	}

	// All cases above fell inside one parseFailWarnEvery window: exactly one
	// Warn so far, and len(cases)-1 suppressed. Advance past the window and
	// emit one more to verify the second Warn reports the suppressed count.
	now = now.Add(parseFailWarnEvery + time.Second)
	txLog.Error(sipgoClientTxErrMsg, "error", fmt.Errorf("make key failed: %s", canary317))

	// Unrelated records still pass through untouched.
	tlsLog.Warn("connection pool not clean cleanup", "error", errors.New("tls: failed to send closeNotify alert"))

	var peerWarns []recordedLog
	var sawPoolWarn bool
	for _, r := range rec.snapshot() {
		if r.level == slog.LevelWarn && strings.Contains(r.msg, "sip peer errors") {
			peerWarns = append(peerWarns, r)
		}
		if r.level == slog.LevelWarn && r.msg == "connection pool not clean cleanup" {
			sawPoolWarn = true
		}
	}
	if len(peerWarns) != 2 {
		t.Fatalf("peer-error WARN count = %d, want 2 (one per interval)", len(peerWarns))
	}
	if peerWarns[0].attrs["suppressed"] != "0" {
		t.Errorf("first WARN suppressed = %q, want 0", peerWarns[0].attrs["suppressed"])
	}
	wantSuppressed := strconv.Itoa(len(cases) - 1)
	if peerWarns[1].attrs["suppressed"] != wantSuppressed {
		t.Errorf("second WARN suppressed = %q, want %s", peerWarns[1].attrs["suppressed"], wantSuppressed)
	}
	if !sawPoolWarn {
		t.Error("unrelated WARN record did not pass through unchanged")
	}

	mu.Lock()
	defer mu.Unlock()
	wantCounts := map[string]int{
		"stream_read":    4,
		"keepalive_pong": 1,
		"request_tx":     3,
		"stateless_400":  3,
		"response_tx":    3,
	}
	for k, want := range wantCounts {
		if counts[k] != want {
			t.Errorf("count[%q] = %d, want %d", k, counts[k], want)
		}
	}
}
