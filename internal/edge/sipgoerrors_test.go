package edge

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Issue #317 verification phase: observe which sipgo v1.6.0 Error-level log
// records a remote peer can trigger through FreeSBC's public listeners on real
// loopback sockets, on which transports, and whether request/response-derived
// text (the Request-URI or status reason) leaks into the log.
//
// These tests observe rather than judge: they assert only that the setup
// worked, and log structured observations via t.Logf for both macOS and Linux.

const canary317 = "canary317"

// dialTCPWithTLS connects a raw *net.TCPConn to addr, and when secure is true
// completes a TLS handshake on top. It returns both the active conn (TLS or
// plain) and the underlying *net.TCPConn so the caller can force a raw TCP RST
// via SetLinger(0)+Close without sending a TLS close_notify.
func dialTCPWithTLS(t *testing.T, addr string, secure bool) (net.Conn, *net.TCPConn) {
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
	if !secure {
		return tcpConn, tcpConn
	}
	tc := tls.Client(tcpConn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // self-signed test listener
	if err := tc.Handshake(); err != nil {
		_ = tcpConn.Close()
		t.Fatalf("tls handshake %s: %v", addr, err)
	}
	return tc, tcpConn
}

// resetTCP forces an immediate TCP RST (SO_LINGER=0 then close) on the
// underlying TCP socket.
func resetTCP(t *testing.T, tcpConn *net.TCPConn) {
	t.Helper()
	if err := tcpConn.SetLinger(0); err != nil {
		t.Fatalf("SetLinger(0): %v", err)
	}
	_ = tcpConn.Close()
}

// upgradeWS performs a WebSocket upgrade handshake over an already-connected
// TCP or TLS conn and returns the buffered reader for subsequent WS frames.
func upgradeWS(t *testing.T, conn net.Conn, addr string) *bufio.Reader {
	t.Helper()
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Protocol: sip\r\n\r\n", addr)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read ws upgrade response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade status = %d, want 101", resp.StatusCode)
	}
	return br
}

// maskWSFrame builds a masked RFC 6455 client text frame of up to 65535 bytes.
func maskWSFrame(payload []byte) []byte {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	var hdr []byte
	switch {
	case len(payload) < 126:
		hdr = []byte{0x81, 0x80 | byte(len(payload))}
	default:
		hdr = []byte{0x81, 0x80 | 126, 0, 0}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	}
	out := make([]byte, 0, len(hdr)+4+len(payload))
	out = append(out, hdr...)
	out = append(out, mask[:]...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	return out
}

// partialWSFrame builds a masked RFC 6455 client text frame header declaring
// declaredLen bytes of payload, followed by only sentPayload bytes (where
// len(sentPayload) < declaredLen).
func partialWSFrame(declaredLen int, sentPayload []byte) []byte {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	hdr := []byte{0x81, 0x80 | byte(declaredLen)}
	out := make([]byte, 0, len(hdr)+4+len(sentPayload))
	out = append(out, hdr...)
	out = append(out, mask[:]...)
	for i, b := range sentPayload {
		out = append(out, b^mask[i%4])
	}
	return out
}

// readWSResponse reads one unmasked server-to-client WebSocket frame within d.
func readWSResponse(conn net.Conn, br *bufio.Reader, d time.Duration) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(d))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return "", err
	}
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(br, ext); err != nil {
			return "", err
		}
		n = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(br, ext); err != nil {
			return "", err
		}
		n = int(binary.BigEndian.Uint64(ext))
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func formatAttrs(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func logCapturedRecords(t *testing.T, label string, recs []recordedLog, marker string) {
	t.Helper()
	var errCount int
	var leaked []string
	for _, r := range recs {
		if r.level >= slog.LevelError {
			errCount++
		}
		if marker != "" {
			if strings.Contains(r.msg, marker) {
				leaked = append(leaked, "msg")
			}
			for k, v := range r.attrs {
				if strings.Contains(k, marker) || strings.Contains(v, marker) {
					leaked = append(leaked, fmt.Sprintf("%s(msg=%q,level=%s)", k, r.msg, r.level))
				}
			}
		}
	}
	t.Logf("SUMMARY %s: total=%d errors=%d canary_leaks=%v", label, len(recs), errCount, leaked)
	for _, r := range recs {
		t.Logf("  REC %s: level=%s msg=%q %s", label, r.level, r.msg, formatAttrs(r.attrs))
	}
}

func waitForRec(rec *logRecorder, from int, d time.Duration, match func(recordedLog) bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		snap := rec.snapshot()
		for i := from; i < len(snap); i++ {
			if match(snap[i]) {
				return true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func waitForStreamsOpen(h *harness, want int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if h.srv.streams.open() == want {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// TestSipgoPeerResetRecords reproduces peer TCP resets (SO_LINGER=0 + Close)
// against FreeSBC's tcp, tls, ws and wss public listeners in every connection
// state and records every log line that reaches the production log handler
// (after newSipgoHandler).
func TestSipgoPeerResetRecords(t *testing.T) {
	type resetCase struct {
		transport string
		state     string
	}
	cases := []resetCase{
		{"tcp", "idle"},
		{"tcp", "partial_sip"},
		{"tls", "idle"},
		{"tls", "partial_sip"},
		{"ws", "pre_upgrade_idle"},
		{"ws", "pre_upgrade_partial_sip"},
		{"ws", "upgraded_idle"},
		{"ws", "upgraded_partial_frame"},
		{"ws", "upgraded_partial_frame_fin"},
		{"wss", "pre_upgrade_idle"},
		{"wss", "pre_upgrade_partial_sip"},
		{"wss", "upgraded_idle"},
		{"wss", "upgraded_partial_frame"},
		{"wss", "upgraded_partial_frame_fin"},
	}

	for _, tc := range cases {
		name := tc.transport + "/" + tc.state
		t.Run(name, func(t *testing.T) {
			rec := newLogRecorder()
			var h *harness
			var addr string
			var secure bool
			switch tc.transport {
			case "tcp":
				h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
				addr = h.publicTCP
			case "tls":
				h = startStreamHarness(t, streamOpts{tls: true, log: rec})
				addr = h.publicTLS
				secure = true
			case "ws":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
				addr = h.publicWS
			case "wss":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, true, rec)
				addr = h.publicWSS
				secure = true
			}

			base := len(rec.snapshot())
			conn, tcpConn := dialTCPWithTLS(t, addr, secure)
			localAddr := tcpConn.LocalAddr().String()

			switch tc.state {
			case "idle":
				// Wait until sipgo's read loop has accepted the connection.
				if !waitForRec(rec, base, 3*time.Second, func(r recordedLog) bool {
					return r.msg == "New connection" && r.attrs["raddr"] == localAddr
				}) {
					t.Fatalf("sipgo never logged New connection for %s", localAddr)
				}
				time.Sleep(25 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "partial_sip":
				if !waitForRec(rec, base, 3*time.Second, func(r recordedLog) bool {
					return r.msg == "New connection" && r.attrs["raddr"] == localAddr
				}) {
					t.Fatalf("sipgo never logged New connection for %s", localAddr)
				}
				if _, err := io.WriteString(conn, "INVITE sip:alice@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1"); err != nil {
					t.Fatalf("write partial SIP: %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "pre_upgrade_idle":
				if !waitForStreamsOpen(h, 1, 3*time.Second) {
					t.Fatalf("stream never opened on %s", tc.transport)
				}
				time.Sleep(50 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "pre_upgrade_partial_sip":
				if !waitForStreamsOpen(h, 1, 3*time.Second) {
					t.Fatalf("stream never opened on %s", tc.transport)
				}
				if _, err := io.WriteString(conn, "INVITE sip:alice@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/WS 127.0.0.1"); err != nil {
					t.Fatalf("write partial pre-upgrade SIP: %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "upgraded_idle":
				_ = upgradeWS(t, conn, addr)
				if !waitForRec(rec, base, 3*time.Second, func(r recordedLog) bool {
					return r.msg == "New WS connection" && r.attrs["raddr"] == localAddr
				}) {
					t.Fatalf("sipgo never logged New WS connection for %s", localAddr)
				}
				time.Sleep(25 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "upgraded_partial_frame":
				_ = upgradeWS(t, conn, addr)
				if !waitForRec(rec, base, 3*time.Second, func(r recordedLog) bool {
					return r.msg == "New WS connection" && r.attrs["raddr"] == localAddr
				}) {
					t.Fatalf("sipgo never logged New WS connection for %s", localAddr)
				}
				if _, err := conn.Write(partialWSFrame(40, []byte("OPTIONS si"))); err != nil {
					t.Fatalf("write partial WS frame: %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				resetTCP(t, tcpConn)

			case "upgraded_partial_frame_fin":
				_ = upgradeWS(t, conn, addr)
				if !waitForRec(rec, base, 3*time.Second, func(r recordedLog) bool {
					return r.msg == "New WS connection" && r.attrs["raddr"] == localAddr
				}) {
					t.Fatalf("sipgo never logged New WS connection for %s", localAddr)
				}
				if _, err := conn.Write(partialWSFrame(40, []byte("OPTIONS si"))); err != nil {
					t.Fatalf("write partial WS frame: %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				_ = conn.Close()
			}

			if !waitForStreamsOpen(h, 0, 3*time.Second) {
				t.Fatalf("stream did not close after peer reset")
			}
			// Let the read goroutine finish logging after streamConn.Close.
			time.Sleep(50 * time.Millisecond)

			snap := rec.snapshot()[base:]
			logCapturedRecords(t, name, snap, "")
		})
	}
}

func buildMissingViaReq(edgeAddr, tag string) []byte {
	return []byte(fmt.Sprintf("OPTIONS sip:%s@%s SIP/2.0\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:probe@example.com>;tag=%s\r\n"+
		"To: <sip:%s@%s>\r\n"+
		"Call-ID: call-%s-%d\r\n"+
		"CSeq: 1 OPTIONS\r\n"+
		"Content-Length: 0\r\n\r\n",
		canary317, edgeAddr, tag, canary317, edgeAddr, tag, time.Now().UnixNano()))
}

func buildMissingCSeqReq(transport, edgeAddr, localAddr, tag string) []byte {
	return []byte(fmt.Sprintf("OPTIONS sip:%s@%s SIP/2.0\r\n"+
		"Via: SIP/2.0/%s %s;branch=z9hG4bK-%s\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:probe@example.com>;tag=%s\r\n"+
		"To: <sip:%s@%s>\r\n"+
		"Call-ID: call-%s-%d\r\n"+
		"Content-Length: 0\r\n\r\n",
		canary317, edgeAddr, strings.ToUpper(transport), localAddr, tag, tag, canary317, edgeAddr, tag, time.Now().UnixNano()))
}

// buildOversizeMissingCSeqReq builds a ~9 KiB UDP request without CSeq whose
// stateless 400 response exceeds UDPMTUSize-200 (7992 B) while staying well
// under fsip.MaxReadSize (24 KiB). NewResponseFromRequest copies Record-Route
// headers into the 400 response.
func buildOversizeMissingCSeqReq(edgeAddr, localAddr, tag string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "OPTIONS sip:%s@%s SIP/2.0\r\n", canary317, edgeAddr)
	fmt.Fprintf(&b, "Via: SIP/2.0/UDP %s;branch=z9hG4bK-%s\r\n", localAddr, tag)
	// 72 Record-Route headers put the request around 8.4 KiB: above
	// UDPMTUSize-200 (7992 B), below macOS's default net.inet.udp.maxdgram
	// (9216 B) and well under fsip.MaxReadSize (24 KiB).
	for i := range 72 {
		fmt.Fprintf(&b, "Record-Route: <sip:pad%03d.example.invalid;lr;p=%s>\r\n", i, strings.Repeat("a", 64))
	}
	fmt.Fprintf(&b, "Max-Forwards: 70\r\n")
	fmt.Fprintf(&b, "From: <sip:probe@example.com>;tag=%s\r\n", tag)
	fmt.Fprintf(&b, "To: <sip:%s@%s>\r\n", canary317, edgeAddr)
	fmt.Fprintf(&b, "Call-ID: call-%s-%d\r\n", tag, time.Now().UnixNano())
	fmt.Fprintf(&b, "Content-Length: 0\r\n\r\n")
	return []byte(b.String())
}

// TestSipgoMissingViaCSeqRecords sends requests lacking Via and requests
// lacking CSeq (with a Request-URI canary) on every public transport (udp,
// tcp, tls, ws, wss) and observes which layer stops each request, whether a
// stateless 400 is sent, whether sending the 400 can fail, and whether the
// Request-URI canary reaches the log.
func TestSipgoMissingViaCSeqRecords(t *testing.T) {
	transports := []string{"udp", "tcp", "tls", "ws", "wss"}

	for _, tr := range transports {
		for _, kind := range []string{"missing_via", "missing_cseq"} {
			name := tr + "/" + kind
			t.Run(name, func(t *testing.T) {
				rec := newLogRecorder()
				var h *harness
				var addr string
				switch tr {
				case "udp":
					h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
					addr = h.publicUDP
				case "tcp":
					h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
					addr = h.publicTCP
				case "tls":
					h = startStreamHarness(t, streamOpts{tls: true, log: rec})
					addr = h.publicTLS
				case "ws":
					h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
					addr = h.publicWS
				case "wss":
					h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, true, rec)
					addr = h.publicWSS
				}

				base := len(rec.snapshot())
				var respLine string
				var respErr error

				switch tr {
				case "udp":
					_, rportStr, err := net.SplitHostPort(addr)
					if err != nil {
						t.Fatal(err)
					}
					rport, err := strconv.Atoi(rportStr)
					if err != nil {
						t.Fatal(err)
					}
					c := dialRawUDP(t, freePort(t), rport)
					defer c.Close()
					var msg []byte
					if kind == "missing_via" {
						msg = buildMissingViaReq(addr, kind)
					} else {
						msg = buildMissingCSeqReq(tr, addr, c.LocalAddr().String(), kind)
					}
					if _, err := c.Write(msg); err != nil {
						t.Fatalf("udp write: %v", err)
					}
					buf := make([]byte, 4096)
					_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
					n, err := c.Read(buf)
					if err == nil {
						respLine, _, _ = strings.Cut(string(buf[:n]), "\r\n")
					} else {
						respErr = err
					}

				case "tcp", "tls":
					rc := dialRaw(t, tr, addr)
					var msg []byte
					if kind == "missing_via" {
						msg = buildMissingViaReq(addr, kind)
					} else {
						msg = buildMissingCSeqReq(tr, addr, rc.LocalAddr().String(), kind)
					}
					if _, err := rc.Write(msg); err != nil {
						t.Fatalf("%s write: %v", tr, err)
					}
					respLine, respErr = rc.readStatus(400 * time.Millisecond)

				case "ws", "wss":
					conn, _ := dialTCPWithTLS(t, addr, tr == "wss")
					defer conn.Close()
					br := upgradeWS(t, conn, addr)
					var msg []byte
					if kind == "missing_via" {
						msg = buildMissingViaReq(addr, kind)
					} else {
						msg = buildMissingCSeqReq(tr, addr, conn.LocalAddr().String(), kind)
					}
					if _, err := conn.Write(maskWSFrame(msg)); err != nil {
						t.Fatalf("%s write: %v", tr, err)
					}
					rawResp, err := readWSResponse(conn, br, 400*time.Millisecond)
					if err == nil {
						respLine, _, _ = strings.Cut(rawResp, "\r\n")
					} else {
						respErr = err
					}
				}

				// Allow background transaction goroutine to finish logging.
				waitForRec(rec, base, 500*time.Millisecond, func(r recordedLog) bool {
					return r.level >= slog.LevelError
				})
				time.Sleep(50 * time.Millisecond)

				offenders, _ := h.srv.Offenders(10)
				t.Logf("WIRE %s: resp=%q respErr=%v parseFailures=%d admissionDrops=%d offenders=%d",
					name, respLine, respErr, h.parseFailures(strings.ToUpper(tr)),
					h.srv.metrics.Snapshot().AdmissionDrops[dropReasonLabels[dropOptions]], len(offenders))
				logCapturedRecords(t, name, rec.snapshot()[base:], canary317)
			})
		}
	}

	// Trigger "Failed to send stateless 400 for malformed request" on UDP via
	// an oversized (> UDPMTUSize-200 = 7992 B) missing-CSeq request.
	t.Run("udp/stateless_400_oversize_mtu", func(t *testing.T) {
		rec := newLogRecorder()
		h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
		_, rportStr, err := net.SplitHostPort(h.publicUDP)
		if err != nil {
			t.Fatal(err)
		}
		rport, _ := strconv.Atoi(rportStr)
		c := dialRawUDP(t, freePort(t), rport)
		defer c.Close()

		base := len(rec.snapshot())
		msg := buildOversizeMissingCSeqReq(h.publicUDP, c.LocalAddr().String(), "oversize400")
		t.Logf("udp oversize missing-CSeq len=%d", len(msg))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		waitForRec(rec, base, time.Second, func(r recordedLog) bool {
			return r.msg == "Failed to send stateless 400 for malformed request"
		})
		time.Sleep(50 * time.Millisecond)
		logCapturedRecords(t, "udp/stateless_400_oversize_mtu", rec.snapshot()[base:], canary317)
	})

	// Trigger "Failed to send stateless 400 for malformed request" on stream
	// transports by sending a missing-Via request and immediately resetting
	// the socket. Because handleRequestBackground races with readConnection's
	// close/pool-delete, run a small burst of attempts and log every hit.
	for _, tr := range []string{"tcp", "tls", "ws", "wss"} {
		t.Run(tr+"/stateless_400_immediate_rst", func(t *testing.T) {
			rec := newLogRecorder()
			var h *harness
			var addr string
			switch tr {
			case "tcp":
				h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
				addr = h.publicTCP
			case "tls":
				h = startStreamHarness(t, streamOpts{tls: true, log: rec})
				addr = h.publicTLS
			case "ws":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
				addr = h.publicWS
			case "wss":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, true, rec)
				addr = h.publicWSS
			}
			base := len(rec.snapshot())
			const attempts = 5
			for i := range attempts {
				conn, tcpConn := dialTCPWithTLS(t, addr, tr == "tls" || tr == "wss")
				if tr == "ws" || tr == "wss" {
					_ = upgradeWS(t, conn, addr)
				}
				msg := buildMissingViaReq(addr, fmt.Sprintf("rst400-%d", i))
				if tr == "ws" || tr == "wss" {
					msg = maskWSFrame(msg)
				}
				if _, err := conn.Write(msg); err != nil {
					t.Fatalf("%s write: %v", tr, err)
				}
				resetTCP(t, tcpConn)
			}
			waitForStreamsOpen(h, 0, 3*time.Second)
			time.Sleep(100 * time.Millisecond)

			snap := rec.snapshot()[base:]
			var failed400, failedServerTx int
			for _, r := range snap {
				switch r.msg {
				case "Failed to send stateless 400 for malformed request":
					failed400++
				case "Server tx failed to handle request":
					failedServerTx++
				}
			}
			t.Logf("RACE %s/stateless_400_immediate_rst: attempts=%d failed400=%d failedServerTx=%d",
				tr, attempts, failed400, failedServerTx)
			logCapturedRecords(t, tr+"/stateless_400_immediate_rst", snap, canary317)
		})
	}

	// Registered source over UDP: confirm registration makes no difference
	// because TransactionLayer runs before edge handlers and Location.
	t.Run("udp/registered_source", func(t *testing.T) {
		rec := newLogRecorder()
		h := startStreamHarness(t, streamOpts{log: rec})
		_, rportStr, err := net.SplitHostPort(h.publicUDP)
		if err != nil {
			t.Fatal(err)
		}
		rport, _ := strconv.Atoi(rportStr)
		c := dialRawUDP(t, freePort(t), rport)
		defer c.Close()

		localAddr := c.LocalAddr().String()
		reg := fmt.Sprintf("REGISTER sip:example.com SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP %s;branch=z9hG4bK-reg317;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"From: <sip:1001@example.com>;tag=reg317\r\n"+
			"To: <sip:1001@example.com>\r\n"+
			"Call-ID: reg317-%d\r\n"+
			"CSeq: 1 REGISTER\r\n"+
			"Contact: <sip:1001@%s>\r\n"+
			"Expires: 600\r\n"+
			"Authorization: Digest username=\"1001\", realm=\"example.com\", nonce=\"n\", uri=\"sip:example.com\", response=\"00000000000000000000000000000000\"\r\n"+
			"Content-Length: 0\r\n\r\n",
			localAddr, time.Now().UnixNano(), localAddr)
		if _, err := c.Write([]byte(reg)); err != nil {
			t.Fatalf("register write: %v", err)
		}
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err != nil || !strings.Contains(string(buf[:n]), "200") {
			t.Fatalf("register response: %q err=%v", string(buf[:n]), err)
		}
		ap := netip.MustParseAddrPort(localAddr)
		if !h.srv.loc.HasSource("udp", ap) {
			t.Fatalf("expected live registration binding for %s", ap)
		}

		for _, kind := range []string{"missing_via", "missing_cseq"} {
			base := len(rec.snapshot())
			var msg []byte
			if kind == "missing_via" {
				msg = buildMissingViaReq(h.publicUDP, "reg-"+kind)
			} else {
				msg = buildMissingCSeqReq("udp", h.publicUDP, localAddr, "reg-"+kind)
			}
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("write %s: %v", kind, err)
			}
			_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			n, err := c.Read(buf)
			var respLine string
			if err == nil {
				respLine, _, _ = strings.Cut(string(buf[:n]), "\r\n")
			}
			waitForRec(rec, base, 500*time.Millisecond, func(r recordedLog) bool {
				return r.level >= slog.LevelError
			})
			time.Sleep(30 * time.Millisecond)
			t.Logf("WIRE udp/registered/%s: resp=%q err=%v", kind, respLine, err)
			logCapturedRecords(t, "udp/registered/"+kind, rec.snapshot()[base:], canary317)
		}
	})
}

// TestSipgoExtraErrorRecords checks additional Error-level records found while
// reading sipgo v1.6.0's sip/transport_*.go and sip/transaction*.go:
//   - "Client tx failed to handle response" (sip/transaction_layer.go:280)
//   - "Failed to pong keep alive" (sip/transport_tcp.go:224)
//   - "Server tx failed to handle request" via non-RFC3261 Via (missing From)
//     and via stream conn gone before serverRequestConnection.
func TestSipgoExtraErrorRecords(t *testing.T) {
	// 1. "Client tx failed to handle response" on all five public transports:
	//    an unauthenticated peer sends a SIP response lacking CSeq (or Via),
	//    with a canary in the status reason phrase.
	const respCanary = "canary317-resp"
	respNoCSeq := []byte(fmt.Sprintf("SIP/2.0 200 %s\r\n"+
		"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-r317\r\n"+
		"From: <sip:a@example.com>;tag=f1\r\n"+
		"To: <sip:b@example.com>;tag=t1\r\n"+
		"Call-ID: resp317-1\r\n"+
		"Content-Length: 0\r\n\r\n", respCanary))

	for _, tr := range []string{"udp", "tcp", "tls", "ws", "wss"} {
		name := "client_tx_response/" + tr
		t.Run(name, func(t *testing.T) {
			rec := newLogRecorder()
			var h *harness
			var addr string
			switch tr {
			case "udp":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
				addr = h.publicUDP
			case "tcp":
				h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
				addr = h.publicTCP
			case "tls":
				h = startStreamHarness(t, streamOpts{tls: true, log: rec})
				addr = h.publicTLS
			case "ws":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
				addr = h.publicWS
			case "wss":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, true, rec)
				addr = h.publicWSS
			}
			base := len(rec.snapshot())
			switch tr {
			case "udp":
				c := dialUDP(t, addr)
				if _, err := c.Write(respNoCSeq); err != nil {
					t.Fatal(err)
				}
			case "tcp", "tls":
				rc := dialRaw(t, tr, addr)
				if _, err := rc.Write(respNoCSeq); err != nil {
					t.Fatal(err)
				}
			case "ws", "wss":
				conn, _ := dialTCPWithTLS(t, addr, tr == "wss")
				defer conn.Close()
				_ = upgradeWS(t, conn, addr)
				if _, err := conn.Write(maskWSFrame(respNoCSeq)); err != nil {
					t.Fatal(err)
				}
			}
			waitForRec(rec, base, time.Second, func(r recordedLog) bool {
				return r.msg == "Client tx failed to handle response"
			})
			time.Sleep(50 * time.Millisecond)
			logCapturedRecords(t, name, rec.snapshot()[base:], respCanary)
		})
	}

	// 2. "Failed to pong keep alive" on tcp/tls: peer sends "\r\n\r\n" (4-byte
	//    RFC 5626 double-CRLF ping) and immediately resets the TCP connection
	//    so conn.Write(data[:2]) races into ECONNRESET/EPIPE.
	for _, tr := range []string{"tcp", "tls"} {
		name := "keepalive_pong_fail/" + tr
		t.Run(name, func(t *testing.T) {
			rec := newLogRecorder()
			var h *harness
			var addr string
			if tr == "tcp" {
				h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
				addr = h.publicTCP
			} else {
				h = startStreamHarness(t, streamOpts{tls: true, log: rec})
				addr = h.publicTLS
			}
			base := len(rec.snapshot())
			const attempts = 10
			for range attempts {
				conn, tcpConn := dialTCPWithTLS(t, addr, tr == "tls")
				if _, err := conn.Write([]byte("\r\n\r\n")); err != nil {
					_ = tcpConn.Close()
					continue
				}
				resetTCP(t, tcpConn)
			}
			waitForStreamsOpen(h, 0, 3*time.Second)
			time.Sleep(100 * time.Millisecond)
			snap := rec.snapshot()[base:]
			var pongFails, readErrs int
			for _, r := range snap {
				switch r.msg {
				case "Failed to pong keep alive":
					pongFails++
				case "Read error":
					readErrs++
				}
			}
			t.Logf("RACE %s: attempts=%d pongFails=%d readErrs=%d", name, attempts, pongFails, readErrs)
			logCapturedRecords(t, name, snap, "")
		})
	}

	// 3. "Server tx failed to handle request" via non-RFC3261 Via (no z9hG4bK
	//    magic cookie) + missing From header on UDP.
	t.Run("non_rfc3261_via_missing_from/udp", func(t *testing.T) {
		rec := newLogRecorder()
		h := startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, false, rec)
		c := dialUDP(t, h.publicUDP)
		base := len(rec.snapshot())
		req := []byte(fmt.Sprintf("OPTIONS sip:%s@%s SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=legacy123\r\n"+
			"To: <sip:%s@%s>\r\n"+
			"Call-ID: legacy-1\r\n"+
			"CSeq: 1 OPTIONS\r\n"+
			"Content-Length: 0\r\n\r\n",
			canary317, h.publicUDP, canary317, h.publicUDP))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		waitForRec(rec, base, time.Second, func(r recordedLog) bool {
			return r.msg == "Server tx failed to handle request"
		})
		time.Sleep(50 * time.Millisecond)
		logCapturedRecords(t, "non_rfc3261_via_missing_from/udp", rec.snapshot()[base:], canary317)
	})

	// 4. "Server tx failed to handle request" via valid request (has Via and
	//    CSeq) on a stream transport followed immediately by peer RST, racing
	//    serverRequestConnection to dial the Via sent-by (closed loopback port).
	for _, tr := range []string{"tcp", "tls", "ws", "wss"} {
		name := "valid_req_immediate_rst/" + tr
		t.Run(name, func(t *testing.T) {
			rec := newLogRecorder()
			var h *harness
			var addr string
			switch tr {
			case "tcp":
				h = startStreamHarness(t, streamOpts{tcp: true, log: rec})
				addr = h.publicTCP
			case "tls":
				h = startStreamHarness(t, streamOpts{tls: true, log: rec})
				addr = h.publicTLS
			case "ws":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", true, false, rec)
				addr = h.publicWS
			case "wss":
				h = startShieldHarness(t, "1000/s per_ip", "1000/s per_ip", "", false, true, rec)
				addr = h.publicWSS
			}
			closedPort := freeTCPPort(t)
			base := len(rec.snapshot())
			const attempts = 5
			for i := range attempts {
				conn, tcpConn := dialTCPWithTLS(t, addr, tr == "tls" || tr == "wss")
				if tr == "ws" || tr == "wss" {
					_ = upgradeWS(t, conn, addr)
				}
				msg := []byte(fmt.Sprintf("OPTIONS sip:%s@%s SIP/2.0\r\n"+
					"Via: SIP/2.0/%s 127.0.0.1:%d;branch=z9hG4bK-vrst%d\r\n"+
					"Max-Forwards: 70\r\n"+
					"From: <sip:probe@example.com>;tag=vr%d\r\n"+
					"To: <sip:%s@%s>\r\n"+
					"Call-ID: vrst-%d-%d\r\n"+
					"CSeq: 1 OPTIONS\r\n"+
					"Content-Length: 0\r\n\r\n",
					canary317, addr, strings.ToUpper(tr), closedPort, i, i, canary317, addr, i, time.Now().UnixNano()))
				if tr == "ws" || tr == "wss" {
					msg = maskWSFrame(msg)
				}
				if _, err := conn.Write(msg); err != nil {
					_ = tcpConn.Close()
					continue
				}
				resetTCP(t, tcpConn)
			}
			waitForStreamsOpen(h, 0, 3*time.Second)
			time.Sleep(100 * time.Millisecond)
			snap := rec.snapshot()[base:]
			var serverTxFails int
			for _, r := range snap {
				if r.msg == "Server tx failed to handle request" {
					serverTxFails++
				}
			}
			t.Logf("RACE %s: attempts=%d serverTxFails=%d", name, attempts, serverTxFails)
			logCapturedRecords(t, name, snap, canary317)
		})
	}
}
