package edge

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/gobwas/ws"
)

// These tests cover the ws/wss keep-alive and the frame gate (wsping.go).
// The ping interval and pong deadline are shortened through
// Server.streamLim, as the other stream tests shorten theirs.

// wsPingTune pings every 200 ms and allows 150 ms for the pong.
func wsPingTune(l *streamLimits) {
	l.ping = 200 * time.Millisecond
	l.pong = 150 * time.Millisecond
}

// wsPeer is a raw ws client whose own goroutine reads the proxy's frames and,
// while answer is set, answers each ping with a pong.
type wsPeer struct {
	c      *rawConn
	wmu    sync.Mutex
	answer atomic.Bool
	pings  atomic.Int64
	msgs   chan string   // text frame payloads
	closed chan struct{} // the read loop ended: the connection is gone
}

func dialWSPeer(t *testing.T, h *harness) *wsPeer {
	t.Helper()
	c := dialRaw(t, "ws", h.publicWS)
	wsUpgrade(t, c)
	_ = c.SetReadDeadline(time.Time{})
	p := &wsPeer{c: c, msgs: make(chan string, 256), closed: make(chan struct{})}
	p.answer.Store(true)
	go p.read()
	return p
}

func (p *wsPeer) read() {
	defer close(p.closed)
	for {
		hd, err := ws.ReadHeader(p.c.br)
		if err != nil {
			return
		}
		payload := make([]byte, hd.Length)
		if _, err := io.ReadFull(p.c.br, payload); err != nil {
			return
		}
		switch hd.OpCode {
		case ws.OpPing:
			p.pings.Add(1)
			if p.answer.Load() {
				_ = p.send(ws.OpPong, payload)
			}
		case ws.OpText:
			p.msgs <- string(payload)
		}
	}
}

// send writes one masked frame.
func (p *wsPeer) send(op ws.OpCode, payload []byte) error {
	b, err := ws.CompileFrame(ws.MaskFrame(ws.NewFrame(op, true, payload)))
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err = p.c.Write(b)
	return err
}

// request sends a SIP request and returns the status line of the next
// message the proxy sends.
func (p *wsPeer) request(t *testing.T, msg string) string {
	t.Helper()
	if err := p.send(ws.OpText, []byte(msg)); err != nil {
		t.Fatalf("send: %v", err)
	}
	select {
	case m := <-p.msgs:
		line, _, _ := strings.Cut(m, "\r\n")
		return line
	case <-p.closed:
		t.Fatal("the connection closed before the answer")
	case <-time.After(3 * time.Second):
		t.Fatal("no answer")
	}
	return ""
}

func (p *wsPeer) register(t *testing.T, h *harness) {
	t.Helper()
	if st := p.request(t, rawRegister("ws")); !strings.Contains(st, "200") {
		t.Fatalf("REGISTER: %q", st)
	}
	waitFor(t, 3*time.Second, "the binding", func() bool { return h.srv.loc.Count() == 1 })
}

// A client that answers every ping keeps its connection and its binding
// through many intervals, and the keep-alive ends when the client leaves.
func TestWSPingAnsweredKeepsConnection(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: wsPingTune})
	p := dialWSPeer(t, h)
	p.register(t, h)
	lim := h.srv.streamLim
	time.Sleep(6 * lim.ping)
	if n := p.pings.Load(); n < 4 {
		t.Fatalf("%d pings in %v, want at least 4", n, 6*lim.ping)
	}
	if h.srv.streams.open() != 1 || h.srv.loc.Count() != 1 {
		t.Fatalf("an answering client lost its connection: %d connections, %d bindings",
			h.srv.streams.open(), h.srv.loc.Count())
	}
	if n := h.srv.metrics.Snapshot().StreamClosed["no_pong"]; n != 0 {
		t.Fatalf("no_pong closes = %d, want 0", n)
	}
	if st := p.request(t, probeMsg("ws", 1, 0)); !strings.Contains(st, "481") {
		t.Fatalf("probe after the pings: %q, want 481", st)
	}

	_ = p.c.Close()
	waitFor(t, 3*time.Second, "the keep-alive to end with its connection", func() bool {
		return h.srv.streams.open() == 0 && h.srv.streams.pinging.Load() == 0
	})
}

// A client that stops answering is closed within one interval and one
// deadline, and its binding goes with the connection.
func TestWSPingUnansweredClosesConnection(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: wsPingTune})
	p := dialWSPeer(t, h)
	p.register(t, h)
	lim := h.srv.streamLim
	waitFor(t, 3*time.Second, "an answered ping", func() bool { return p.pings.Load() >= 1 })

	p.answer.Store(false)
	stop := time.Now()
	select {
	case <-p.closed:
	case <-time.After(lim.ping + lim.pong + 3*time.Second):
		t.Fatal("the connection is still open")
	}
	// Timing-based over real loopback: re-run once before treating a
	// flake as failure.
	if took, bound := time.Since(stop), lim.ping+lim.pong+500*time.Millisecond; took > bound {
		t.Errorf("closed %v after the last pong, want within %v", took, bound)
	}
	waitFor(t, 3*time.Second, "the binding to go with the connection", func() bool {
		return h.srv.loc.Count() == 0 && h.srv.streams.open() == 0
	})
	if n := h.srv.metrics.Snapshot().StreamClosed["no_pong"]; n != 1 {
		t.Errorf("no_pong closes = %d, want 1", n)
	}
	waitFor(t, 3*time.Second, "the keep-alive to end", func() bool { return h.srv.streams.pinging.Load() == 0 })
}

// pipeWSConn is an accepted ws streamConn over net.Pipe, counted in the
// harness's tables like a real one; cli is the client's end.
func pipeWSConn(t *testing.T, h *harness, lim streamLimits) (c *streamConn, cli net.Conn) {
	t.Helper()
	srv, cli := net.Pipe()
	ap := netip.MustParseAddrPort("127.0.0.1:40000")
	if _, ok := h.srv.streams.acquire(ap.Addr(), false, lim); !ok {
		t.Fatal("no connection slot")
	}
	h.srv.metrics.StreamConnOpened("ws")
	c = &streamConn{Conn: srv, l: &streamListener{s: h.srv, transport: "ws"}, ap: ap,
		remote: ap.String(), lim: lim, slotIP: ap.Addr(), out: newWSOut()}
	c.fr = &wsFramer{max: int64(lim.maxMessage), pongs: &c.out.pongs}
	t.Cleanup(func() { _ = c.Close(); _ = cli.Close() })
	return c, cli
}

const wsUpgradeResponse = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"

// The keep-alive starts when the 101 has been written in full, never before,
// and never after a response that refuses the upgrade.
func TestWSKeepaliveStartsAfterUpgrade(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping = time.Hour
	for _, tc := range []struct {
		resp string
		ping bool
	}{
		{wsUpgradeResponse, true},
		{"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", false},
	} {
		c, cli := pipeWSConn(t, h, lim)
		go func() { _, _ = io.Copy(io.Discard, cli) }()
		half := len(tc.resp) - 3
		if _, err := c.Write([]byte(tc.resp[:half])); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		if n := h.srv.streams.pinging.Load(); n != 0 {
			t.Fatalf("%q: keep-alive running before the response ended", tc.resp[:12])
		}
		if _, err := c.Write([]byte(tc.resp[half:])); err != nil {
			t.Fatal(err)
		}
		want := int64(0)
		if tc.ping {
			want = 1
		}
		waitFor(t, 3*time.Second, "the keep-alive count", func() bool { return h.srv.streams.pinging.Load() == want })
		_ = c.Close()
		waitFor(t, 3*time.Second, "the keep-alive to end", func() bool { return h.srv.streams.pinging.Load() == 0 })
	}
}

// sipgo writes a frame as two Writes and holds no lock: many transactions
// writing to one connection at once, with pings written all the while, must
// still put whole frames on the wire. Run under -race.
func TestWSPingNeverSplitsAFrame(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping = time.Hour // the pings below are written by hand, back to back
	c, cli := pipeWSConn(t, h, lim)

	const writers, each = 8, 150
	msg := func(w, i int) string {
		// 2-, 4- and 10-byte frame headers.
		pad := []int{10, 400, 70000}[(w+i)%3]
		if pad == 70000 && i%10 != 0 {
			pad = 900
		}
		return fmt.Sprintf("SIP/2.0 200 OK\r\nCSeq: %d %d\r\nX-Pad: %s\r\nContent-Length: 0\r\n\r\n", w, i, strings.Repeat("p", pad))
	}
	want := map[string]bool{}
	for w := range writers {
		for i := range each {
			want[msg(w, i)] = true
		}
	}

	type result struct {
		texts, pings int
		err          error
	}
	got := make(chan result, 1)
	go func() {
		var r result
		br := bufio.NewReader(cli)
		head, err := br.ReadString('\n')
		for err == nil && head != "\r\n" {
			head, err = br.ReadString('\n')
		}
		for r.err == nil && err == nil {
			var hd ws.Header
			if hd, err = ws.ReadHeader(br); err != nil {
				break
			}
			payload := make([]byte, hd.Length)
			if _, err = io.ReadFull(br, payload); err != nil {
				break
			}
			switch {
			case hd.OpCode == ws.OpPing && hd.Fin && hd.Length == 0 && !hd.Masked:
				r.pings++
			case hd.OpCode == ws.OpText && hd.Fin && want[string(payload)]:
				r.texts++
			default:
				r.err = fmt.Errorf("frame %d: op %v fin %v len %d payload %.40q", r.texts+r.pings, hd.OpCode, hd.Fin, hd.Length, payload)
			}
		}
		if r.err == nil && !isClosed(err) {
			r.err = err
		}
		// Keep reading, so the writers end and the test reports at once.
		_, _ = io.Copy(io.Discard, br)
		got <- r
	}()

	if _, err := c.Write([]byte(wsUpgradeResponse)); err != nil {
		t.Fatal(err)
	}
	wsc := &sip.WSConnection{Conn: c} // sipgo's own server-side frame writer
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				if _, err := wsc.Write([]byte(msg(w, i))); err != nil {
					t.Errorf("writer %d: %v", w, err)
					return
				}
			}
		})
	}
	stop := make(chan struct{})
	var pinger sync.WaitGroup
	pinger.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := c.writePing(); err != nil {
				t.Errorf("ping: %v", err)
				return
			}
		}
	})
	wg.Wait()
	close(stop)
	pinger.Wait()
	_ = c.Close()

	r := <-got
	if r.err != nil {
		t.Fatalf("after %d whole frames: %v", r.texts+r.pings, r.err)
	}
	if r.texts != writers*each {
		t.Errorf("%d SIP frames arrived, want %d", r.texts, writers*each)
	}
	if r.pings == 0 {
		t.Error("no ping was written between the frames")
	}
}

func isClosed(err error) bool {
	return err == nil || err == io.EOF || err == io.ErrClosedPipe || strings.Contains(err.Error(), "closed")
}

// wsFrameHeader takes exactly the headers gobwas/ws writes for a final frame
// and nothing a SIP payload could be, however short.
func TestWSFrameHeader(t *testing.T) {
	header := func(op ws.OpCode, n int64) []byte {
		var b bytes.Buffer
		if err := ws.WriteHeader(&b, ws.Header{Fin: true, OpCode: op, Length: n}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	for name, p := range map[string][]byte{
		"text, 2-byte header":  header(ws.OpText, 5),
		"text, 4-byte header":  header(ws.OpText, 300),
		"text, 10-byte header": header(ws.OpText, 70000),
		"binary":               header(ws.OpBinary, 5),
		"empty text":           header(ws.OpText, 0),
		"ping":                 header(ws.OpPing, 0),
		"pong":                 header(ws.OpPong, 0),
		"close":                header(ws.OpClose, 2),
	} {
		if !wsFrameHeader(p) {
			t.Errorf("%s % x: not taken for a header", name, p)
		}
	}
	notFin := header(ws.OpText, 5)
	notFin[0] &^= 0x80
	masked := header(ws.OpText, 5)
	masked[1] |= 0x80
	for name, p := range map[string][]byte{
		"CRLF":                      []byte("\r\n"),
		"double CRLF":               []byte("\r\n\r\n"),
		"2-byte ASCII":              []byte("OK"),
		"4-byte ASCII":              []byte("SIP/"),
		"10-byte ASCII":             []byte("INVITE sip"),
		"low control bytes":         {0x01, 0x05},
		"FIN clear":                 notFin,
		"continuation":              {0x80, 0x05},
		"reserved opcode":           {0x83, 0x05},
		"RSV set":                   {0xc1, 0x05},
		"masked":                    masked,
		"control, extended length":  {0x89, 126, 0, 200},
		"length byte says 4 bytes":  {0x81, 126},
		"one byte short of 4 bytes": {0x81, 126, 1},
		"header plus a byte":        {0x81, 0x05, 'x'},
		"one byte":                  {0x81},
	} {
		if wsFrameHeader(p) {
			t.Errorf("%s % x: taken for a header", name, p)
		}
	}
}

// A frame whose payload is as short as a header, such as a bare CRLF, still
// goes out whole and at once: its payload is not taken for a second header,
// which would wait for the gate its own frame holds.
func TestWSShortPayloadIsNotAHeader(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping, lim.write = time.Hour, time.Second
	c, cli := pipeWSConn(t, h, lim)
	frames := make(chan []byte, 8)
	go func() {
		br := bufio.NewReader(cli)
		for line, err := br.ReadString('\n'); err == nil && line != "\r\n"; line, err = br.ReadString('\n') {
		}
		for {
			hd, err := ws.ReadHeader(br)
			if err != nil {
				close(frames)
				return
			}
			payload := make([]byte, hd.Length)
			if _, err := io.ReadFull(br, payload); err != nil {
				close(frames)
				return
			}
			frames <- payload
		}
	}()
	if _, err := c.Write([]byte(wsUpgradeResponse)); err != nil {
		t.Fatal(err)
	}
	wsc := &sip.WSConnection{Conn: c}
	for _, p := range []string{"\r\n", "\r\n\r\n", "OK", "SIP/"} {
		begin := time.Now()
		if _, err := wsc.Write([]byte(p)); err != nil {
			t.Fatalf("frame %q: %v", p, err)
		}
		if took := time.Since(begin); took > lim.write/2 {
			t.Fatalf("frame %q took %v: its payload waited for the gate", p, took)
		}
		select {
		case got := <-frames:
			if string(got) != p {
				t.Fatalf("frame %q arrived as %q", p, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("frame %q never arrived", p)
		}
	}
}

// wsFramer counts every pong it reads, wherever reads cut it.
func TestWSFramerCountsPongs(t *testing.T) {
	var pongs atomic.Uint64
	f := &wsFramer{max: 4096, pongs: &pongs}
	f.feed([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	in := append(wsFrame(true, 0x9, ""), wsFrame(true, 0xA, "")...)
	in = append(in, wsFrame(true, 0x1, "hello")...)
	in = append(in, wsFrame(true, 0xA, "")...)
	for _, b := range in {
		if _, bad := f.feed([]byte{b}); bad != closeNone {
			t.Fatal(bad)
		}
	}
	if n := pongs.Load(); n != 2 {
		t.Errorf("pongs = %d, want 2", n)
	}
}

// recWriteConn records the Writes made on it.
type recWriteConn struct {
	net.Conn
	writes [][]byte
}

func (r *recWriteConn) Write(p []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(p))
	return len(p), nil
}

var recWriteAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}

func (r *recWriteConn) LocalAddr() net.Addr  { return recWriteAddr }
func (r *recWriteConn) RemoteAddr() net.Addr { return recWriteAddr }

// The frame gate rests on two behaviours of sipgo's WSConnection (sipgo
// sip/transport_ws.go): Write makes a frame as a header Write then a payload
// Write, the header that of a final, unmasked text frame (wsFrameHeader
// relies on the FIN bit), and Read steps over an empty control frame to the
// next data frame. If a sipgo upgrade changes either, revisit wsping.go.
func TestSipgoWSFrameContract(t *testing.T) {
	msg := []byte("SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n")
	rec := &recWriteConn{}
	if _, err := (&sip.WSConnection{Conn: rec}).Write(msg); err != nil {
		t.Fatal(err)
	}
	if len(rec.writes) != 2 || !wsFrameHeader(rec.writes[0]) || !bytes.Equal(rec.writes[1], msg) {
		t.Fatalf("sipgo wrote a frame as %d writes %q; want a header then the payload", len(rec.writes), rec.writes)
	}
	hd, err := ws.ReadHeader(bytes.NewReader(rec.writes[0]))
	if err != nil || !hd.Fin || hd.OpCode != ws.OpText || hd.Masked || hd.Rsv != 0 || hd.Length != int64(len(msg)) {
		t.Fatalf("sipgo's frame header %+v, %v; want a final unmasked text frame of %d bytes", hd, err, len(msg))
	}

	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	go func() {
		pong, _ := ws.CompileFrame(ws.MaskFrame(ws.NewPongFrame(nil)))
		text, _ := ws.CompileFrame(ws.MaskFrame(ws.NewTextFrame(msg)))
		_, _ = cli.Write(append(pong, text...))
	}()
	_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	n, err := (&sip.WSConnection{Conn: srv}).Read(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("sipgo read %q, %v after an empty pong; want the next message", buf[:n], err)
	}
}
