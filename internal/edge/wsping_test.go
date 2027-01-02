package edge

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/gobwas/ws"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/shield"
)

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
	pongs  chan string   // pong frame payloads
	closed chan struct{} // the read loop ended: the connection is gone
}

func dialWSPeer(t *testing.T, h *harness) *wsPeer {
	t.Helper()
	return dialWSPeerOver(t, h, "ws")
}

// dialWSPeerOver is dialWSPeer over ws or wss.
func dialWSPeerOver(t *testing.T, h *harness, transport string) *wsPeer {
	t.Helper()
	return newWSPeer(t, dialConn(t, h, transport, true))
}

// newWSPeer upgrades c and starts its read loop.
func newWSPeer(t *testing.T, c *rawConn) *wsPeer {
	t.Helper()
	wsUpgrade(t, c)
	_ = c.SetReadDeadline(time.Time{})
	p := &wsPeer{c: c, msgs: make(chan string, 256), pongs: make(chan string, 256), closed: make(chan struct{})}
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
		case ws.OpPong:
			p.pongs <- string(payload)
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
func (p *wsPeer) request(t *testing.T, op ws.OpCode, msg string) string {
	t.Helper()
	if err := p.send(op, []byte(msg)); err != nil {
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
	p.registerOver(t, h, "ws")
}

func (p *wsPeer) registerOver(t *testing.T, h *harness, transport string) {
	t.Helper()
	if st := p.request(t, ws.OpText, rawRegister(transport)); !strings.Contains(st, "200") {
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
	if st := p.request(t, ws.OpText, probeMsg("ws", 1, 0)); !strings.Contains(st, "481") {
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
	c.fr = &wsFramer{max: int64(lim.maxMessage), pongs: &c.out.pongs, wire: srv}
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
// relies on the FIN bit). readControl rests on a third: Read does not skip a
// control frame's payload. If a sipgo upgrade changes one, revisit wsping.go.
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
	go func() { _, _ = cli.Write(append(wsFrame(true, 0xA, "pong"), wsFrame(true, 0x1, string(msg))...)) }()
	_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	if n, err := (&sip.WSConnection{Conn: srv}).Read(buf); err == nil {
		t.Fatalf("sipgo read %q after a pong with a payload; want its reader out of step", buf[:n])
	}
}

const crlfPing, crlfPong = "\r\n\r\n", "\r\n"

// overWSAndWSS runs f for each transport on a harness of its own.
func overWSAndWSS(t *testing.T, o streamOpts, f func(t *testing.T, h *harness, tr string)) {
	for _, tr := range []string{"ws", "wss"} {
		t.Run(tr, func(t *testing.T) {
			o := o
			o.ws, o.wss = tr == "ws", tr == "wss"
			f(t, startStreamHarness(t, o), tr)
		})
	}
}

func (p *wsPeer) text(t *testing.T, payload string) {
	t.Helper()
	if err := p.send(ws.OpText, []byte(payload)); err != nil {
		t.Fatalf("send %q: %v", payload, err)
	}
}

// expectPong sends a double CRLF and expects a CRLF as the next message.
func (p *wsPeer) expectPong(t *testing.T) {
	t.Helper()
	p.text(t, crlfPing)
	select {
	case m := <-p.msgs:
		if m != crlfPong {
			t.Fatalf("answer to a double CRLF = %q", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer to a double CRLF")
	}
}

// pongsBefore sends a request and returns how many CRLF pongs arrive before
// its answer. The read loop handles one message at a time, so every pong for
// what was sent earlier is counted.
func (p *wsPeer) pongsBefore(t *testing.T, tr string, n int) (pongs int) {
	t.Helper()
	p.text(t, probeMsg(tr, n, 0))
	tag := fmt.Sprintf(";tag=t%d\r\n", n)
	for {
		select {
		case m := <-p.msgs:
			switch {
			case m == crlfPong:
				pongs++
			case strings.HasPrefix(m, "SIP/2.0 481") && strings.Contains(m, tag):
				return pongs
			}
		case <-p.closed:
			t.Fatal("the connection closed before the answer")
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
		}
	}
}

// serverConn is the proxy's one open ws or wss connection, as sipgo pools it.
func serverConn(t *testing.T, h *harness, tr string, p *wsPeer) (*sip.WSConnection, *streamConn) {
	t.Helper()
	c, err := h.srv.srv.TransportLayer().GetConnection(tr, p.c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.TryClose()
	wsc := c.(*sip.WSConnection)
	return wsc, wsc.Conn.(*streamConn)
}

// The connection and the binary REGISTER use one token each. The answer
// comes back as text (the only data frames wsPeer.read delivers).
func TestWSBinaryRegister(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		auditReplaceConfig(h, func(c *config.Config) { c.Shield.RateLimit = "2/h" })
		p := dialWSPeerOver(t, h, tr)
		if st := p.request(t, ws.OpBinary, rawRegister(tr)); !strings.HasPrefix(st, "SIP/2.0 200") {
			t.Fatalf("binary REGISTER: %q", st)
		}
		waitFor(t, 3*time.Second, "the binding", func() bool { return h.srv.loc.Count() == 1 })
		p.text(t, crlfPing)
		waitFor(t, 3*time.Second, "the next frame to be rate limited", func() bool { return h.rateDrops() == 1 })
	})
}

func clientFrame(op ws.OpCode, fin bool, payload string) []byte {
	return ws.MustCompileFrame(ws.MaskFrame(ws.NewFrame(op, fin, []byte(payload))))
}

// Exercise sipgo's own reader with a split header, an empty first fragment,
// different masks and bytes that need not be UTF-8 (RFC 7118 §4.2).
func TestWSBinaryPayload(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	c, cli := pipeWSConn(t, h, h.srv.streamLim)
	const upgrade = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	const body = "\xff\x00\x82\xfe"
	go func() {
		defer cli.Close()
		first := clientFrame(ws.OpBinary, false, "")
		// The first header byte arrives with the HTTP request.
		_, _ = cli.Write(append([]byte(upgrade), first[0]))
		_, _ = cli.Write(first[1:])
		_, _ = cli.Write(clientFrame(ws.OpContinuation, false, body[:1]))
		_, _ = cli.Write(clientFrame(ws.OpContinuation, true, body[1:]))
		next := clientFrame(ws.OpBinary, true, body)
		_, _ = cli.Write(next[:1])
		_, _ = cli.Write(next[1:])
	}()
	if !c.readUpgrade() {
		t.Fatal("upgrade not read")
	}
	if _, err := io.ReadFull(c, make([]byte, len(upgrade))); err != nil {
		t.Fatal(err)
	}
	reader := &sip.WSConnection{Conn: c}
	buf := make([]byte, 64)
	for i := range 2 {
		n, err := reader.Read(buf)
		if err != nil || string(buf[:n]) != body {
			t.Fatalf("message %d: %x, %v; want %x", i, buf[:n], err, body)
		}
	}
}

// The REGISTER must reach sipgo in full without waiting for another message.
// The connection, three fragments and the interleaved pong cost five tokens.
func TestWSFragmentedRegister(t *testing.T) {
	for name, op := range map[string]ws.OpCode{"binary": ws.OpBinary, "text": ws.OpText} {
		t.Run(name, func(t *testing.T) {
			overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
				auditReplaceConfig(h, func(c *config.Config) { c.Shield.RateLimit = "5/h" })
				p := dialWSPeerOver(t, h, tr)
				msg := rawRegister(tr)
				in := clientFrame(op, false, msg[:3])
				in = append(in, clientFrame(ws.OpPong, true, "pong")...)
				in = append(in, clientFrame(ws.OpContinuation, false, msg[3:17])...)
				in = append(in, clientFrame(ws.OpContinuation, true, msg[17:])...)
				if _, err := p.c.Write(in); err != nil {
					t.Fatal(err)
				}
				select {
				case m := <-p.msgs:
					if !strings.HasPrefix(m, "SIP/2.0 200") {
						t.Fatalf("fragmented REGISTER: %.60q", m)
					}
				case <-p.closed:
					t.Fatal("connection closed before the answer")
				case <-time.After(3 * time.Second):
					t.Fatal("no answer to fragmented REGISTER")
				}
				waitFor(t, 3*time.Second, "the binding", func() bool { return h.srv.loc.Count() == 1 })
				_, c := serverConn(t, h, tr, p)
				if got := c.out.pongs.Load(); got != 1 {
					t.Errorf("interleaved pongs = %d, want 1", got)
				}
				p.text(t, crlfPing)
				waitFor(t, 3*time.Second, "the next frame to be rate limited", func() bool { return h.rateDrops() == 1 })
			})
		})
	}
}

// A fragmented binary message and the next text REGISTER are independent
// even when all three frames arrive in one write.
func TestWSRegisterAfterFragmentedBinary(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		probe := probeMsg(tr, 1, 0)
		in := clientFrame(ws.OpBinary, false, probe[:3])
		in = append(in, clientFrame(ws.OpContinuation, true, probe[3:])...)
		in = append(in, clientFrame(ws.OpText, true, rawRegister(tr))...)
		if _, err := p.c.Write(in); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "the following REGISTER to bind", func() bool { return h.srv.loc.Count() == 1 })
		want := map[string]bool{"481": true, "200": true}
		for len(want) > 0 {
			select {
			case m := <-p.msgs:
				fields := strings.Fields(m)
				if len(fields) < 2 || !want[fields[1]] {
					t.Fatalf("unexpected answer: %.60q", m)
				}
				delete(want, fields[1])
			case <-time.After(3 * time.Second):
				t.Fatalf("missing answers: %v", want)
			}
		}
	})
}

// The bound applies across fragments. A missing continuation times out
// even if the opening fragment ended exactly on a frame boundary.
func TestWSFragmentBounds(t *testing.T) {
	for _, why := range []string{"oversize", "slow"} {
		t.Run(why, func(t *testing.T) {
			o := streamOpts{tune: func(l *streamLimits) {
				l.maxMessage = 32
				l.message = 250 * time.Millisecond
			}}
			overWSAndWSS(t, o, func(t *testing.T, h *harness, tr string) {
				p := dialWSPeerOver(t, h, tr)
				in := clientFrame(ws.OpBinary, false, strings.Repeat("x", 20))
				if why == "oversize" {
					// Leave FIN clear so readFragments must reject the message
					// before wsFramer can check the reassembled frame.
					in = append(in, clientFrame(ws.OpContinuation, false, strings.Repeat("y", 13))...)
				}
				if _, err := p.c.Write(in); err != nil {
					t.Fatal(err)
				}
				waitFor(t, 3*time.Second, why+" close", func() bool {
					return h.srv.metrics.Snapshot().StreamClosed[why] == 1
				})
			})
		})
	}
}

// Each frame costs one token and meets the ban check, but none of these
// payloads is a SIP message that can keep an unused connection open.
func TestWSNonSIPFrames(t *testing.T) {
	for name, tc := range map[string]struct {
		op      ws.OpCode
		payload string
		pongs   int // CRLF pongs
		wsPongs int
	}{
		"binary CRLF": {ws.OpBinary, crlfPing, 4, 0},
		"binary NUL":  {ws.OpBinary, "\x00\x00", 0, 0},
		"text NUL":    {ws.OpText, "\x00\x00", 0, 0},
		"ping":        {ws.OpPing, "data", 0, 4},
		"pong":        {ws.OpPong, "data", 0, 0},
	} {
		t.Run(name+"/rate", func(t *testing.T) {
			overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
				auditReplaceConfig(h, func(c *config.Config) { c.Shield.RateLimit = "6/h per_ip" })
				p := dialWSPeerOver(t, h, tr)
				for range 4 {
					if err := p.send(tc.op, []byte(tc.payload)); err != nil {
						t.Fatal(err)
					}
				}
				// The connection and four frames leave just enough for the probe.
				if got := p.pongsBefore(t, tr, 1); got != tc.pongs {
					t.Errorf("pongs = %d, want %d", got, tc.pongs)
				}
				if err := p.send(tc.op, []byte(tc.payload)); err != nil {
					t.Fatal(err)
				}
				waitFor(t, 3*time.Second, "a rate drop", func() bool { return h.rateDrops() == 1 })
				if tc.op.IsControl() {
					p.waitClosed(t)
				}
				if got := len(p.pongs); got != tc.wsPongs {
					t.Errorf("WebSocket pongs = %d, want %d", got, tc.wsPongs)
				}
			})
		})
		t.Run(name+"/idle", func(t *testing.T) {
			o := streamOpts{tune: func(l *streamLimits) { l.idle = 250 * time.Millisecond }}
			overWSAndWSS(t, o, func(t *testing.T, h *harness, tr string) {
				p := dialWSPeerOver(t, h, tr)
				idle := h.srv.streamLim.idle
				for end := time.Now().Add(8 * idle); h.srv.metrics.Snapshot().StreamClosed["idle"] == 0; time.Sleep(idle / 4) {
					if time.Now().After(end) {
						t.Fatal("no idle close")
					}
					_ = p.send(tc.op, []byte(tc.payload))
				}
			})
		})
		t.Run(name+"/ban", func(t *testing.T) {
			overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
				p := dialWSPeerOver(t, h, tr)
				p.expectPong(t)
				src := netip.MustParseAddrPort(p.c.LocalAddr().String())
				h.srv.shield.CheckScanner(src, "friendly-scanner", tr)
				if err := p.send(tc.op, []byte(tc.payload)); err != nil {
					t.Fatal(err)
				}
				p.waitClosed(t)
				if len(p.msgs) != 0 || len(p.pongs) != 0 || h.srv.ShieldStats().DropsByReason["banned"] != 1 {
					t.Fatal("expected a silent ban drop")
				}
			})
		})
	}
}

// A message of exactly a double CRLF gets exactly one CRLF back, registered
// or not. A single CRLF, and CRLFs around a SIP message, get none.
func TestWSCRLFPing(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		n := 0
		check := func(p *wsPeer, who string) {
			t.Helper()
			for _, tc := range []struct {
				sent string
				want int
			}{
				{crlfPing, 1},
				{crlfPong, 0},
				{crlfPing, 1},
				{crlfPing + crlfPong, 0},
				{crlfPing + probeMsg(tr, 9000+n, 0), 0},
				{probeMsg(tr, 9100+n, 0) + crlfPing, 0},
			} {
				p.text(t, tc.sent)
				n++
				if got := p.pongsBefore(t, tr, n); got != tc.want {
					t.Errorf("%s client: %d pongs for %.12q, want %d", who, got, tc.sent, tc.want)
				}
			}
		}
		check(dialWSPeerOver(t, h, tr), "unregistered")
		p := dialWSPeerOver(t, h, tr)
		p.registerOver(t, h, tr)
		check(p, "registered")
	})
}

// A pong and the SIP messages other goroutines write to the same connection
// all arrive as whole frames. Run under -race.
func TestWSCRLFPongNeverSplitsAFrame(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		p.expectPong(t) // the connection is pooled
		wsc, _ := serverConn(t, h, tr, p)

		const writers, each, pings = 8, 100, 400
		msg := func(w, i int) string {
			return fmt.Sprintf("SIP/2.0 200 OK\r\nCSeq: %d %d\r\nX-Pad: %s\r\n\r\n", w, i, strings.Repeat("p", []int{10, 400, 9000}[(w+i)%3]))
		}
		want := map[string]bool{}
		var wg sync.WaitGroup
		for w := range writers {
			for i := range each {
				want[msg(w, i)] = true
			}
			wg.Go(func() {
				for i := range each {
					if _, err := wsc.Write([]byte(msg(w, i))); err != nil {
						t.Errorf("writer %d: %v", w, err)
						return
					}
				}
			})
		}
		wg.Go(func() {
			for range pings {
				if err := p.send(ws.OpText, []byte(crlfPing)); err != nil {
					t.Errorf("ping: %v", err)
					return
				}
			}
		})
		defer wg.Wait()
		for pongs := 0; pongs < pings || len(want) > 0; {
			select {
			case m := <-p.msgs:
				if m == crlfPong {
					pongs++
				} else if want[m] {
					delete(want, m)
				} else {
					t.Fatalf("a frame that was never written: %.60q", m)
				}
			case <-p.closed:
				t.Fatalf("the frame stream broke with %d pongs read and %d messages missing", pongs, len(want))
			case <-time.After(5 * time.Second):
				t.Fatalf("%d of %d pongs, %d messages missing", pongs, pings, len(want))
			}
		}
	})
}

// CRLF keep-alives, answered or not, do not hold an unused ws or wss
// connection open; one with a registration lives on them alone.
func TestWSIdleNotHeldByCRLF(t *testing.T) {
	o := streamOpts{tune: func(l *streamLimits) { l.idle = 250 * time.Millisecond }}
	for name, ka := range map[string]string{"double": crlfPing, "single": crlfPong} {
		t.Run(name, func(t *testing.T) {
			overWSAndWSS(t, o, func(t *testing.T, h *harness, tr string) {
				idle := h.srv.streamLim.idle
				idleCloses := func() int64 { return int64(h.srv.metrics.Snapshot().StreamClosed["idle"]) }

				p := dialWSPeerOver(t, h, tr)
				for end := time.Now().Add(8 * idle); idleCloses() == 0; time.Sleep(idle / 4) {
					if time.Now().After(end) {
						t.Fatalf("still open after %v of keep-alives", 8*idle)
					}
					_ = p.send(ws.OpText, []byte(ka)) // fails once the proxy has closed
				}

				p = dialWSPeerOver(t, h, tr)
				p.registerOver(t, h, tr)
				for end := time.Now().Add(4 * idle); time.Now().Before(end); time.Sleep(idle / 4) {
					p.text(t, ka)
				}
				if h.srv.loc.Count() != 1 || idleCloses() != 1 {
					t.Fatalf("a registered connection was lost on keep-alives: %d bindings, %d idle closes",
						h.srv.loc.Count(), idleCloses())
				}
			})
		})
	}
}

// A CRLF ping is not the answer to a WebSocket ping.
func TestWSCRLFPingIsNoPong(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true, tune: wsPingTune})
	p := dialWSPeer(t, h)
	p.answer.Store(false)
	for end := time.Now().Add(3 * time.Second); h.srv.metrics.Snapshot().StreamClosed["no_pong"] == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("CRLF pings held a connection that answers no WebSocket ping")
		}
		_ = p.send(ws.OpText, []byte(crlfPing))
	}
}

// Every ping costs a rate token: with the bucket empty there is no pong. A
// banned source gets none either, and its connection is closed.
func TestWSCRLFPingShield(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		p.expectPong(t)
		auditReplaceConfig(h, func(c *config.Config) { c.Shield.RateLimit = "6/h per_ip" })
		const sent = 40
		drops := func() int64 { return h.srv.shield.Stats().DropsByReason["rate"] }
		for range sent {
			p.text(t, crlfPing)
		}
		waitFor(t, 3*time.Second, "the bucket to run dry", func() bool { return drops() >= sent-6 })
		before := drops()
		for len(p.msgs) > 0 {
			<-p.msgs
		}
		p.text(t, crlfPing)
		waitFor(t, 3*time.Second, "the ping to be dropped", func() bool { return drops() == before+1 })

		auditReplaceConfig(h, func(c *config.Config) {
			c.Shield.RateLimit = "5000/s per_ip"
			c.Shield.AdmissionBan = "1/1m"
		})
		self := netip.MustParseAddr("127.0.0.1")
		for i := 0; !h.srv.shield.Strike(self, shield.StrikeAdmission); i++ {
			if i == 10 {
				t.Fatal("the source was not banned")
			}
		}
		p.text(t, crlfPing)
		select {
		case <-p.closed:
		case <-time.After(3 * time.Second):
			t.Fatal("a banned source kept its connection")
		}
		if n := len(p.msgs); n != 0 {
			t.Errorf("%d pongs for a source with no token or a ban, want 0", n)
		}
	})
}

// A pong that cannot be written closes the connection, with nothing logged
// above Debug and no close reason. Until then the client's further pings wait
// unread: no goroutine is started for them.
func TestWSCRLFPongUnwritable(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, _ *harness, tr string) {
		rec := newLogRecorder()
		h := startStreamHarness(t, streamOpts{ws: tr == "ws", wss: tr == "wss", log: rec,
			tune: func(l *streamLimits) { l.write = time.Second }})
		p := dialWSPeerOver(t, h, tr)
		p.registerOver(t, h, tr)
		_, c := serverConn(t, h, tr, p)
		logged := len(rec.snapshot())
		c.out.gate <- struct{}{} // another frame is stuck on its way out
		owned, _ := auditOwnedGoroutines()
		for range 200 {
			p.text(t, crlfPing)
		}
		time.Sleep(200 * time.Millisecond)
		if n, dump := auditOwnedGoroutines(); n > owned+2 {
			t.Errorf("%d goroutines for 200 unanswered pings, %d before them:\n%s", n, owned, dump)
		}
		select {
		case <-p.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the connection is still open")
		}
		waitFor(t, 3*time.Second, "the binding and the slot to go", func() bool {
			return h.srv.loc.Count() == 0 && h.srv.streams.open() == 0
		})
		time.Sleep(50 * time.Millisecond) // sipgo's read loop ends
		for _, r := range rec.snapshot()[logged:] {
			if r.level > slog.LevelDebug {
				t.Errorf("logged at %v: %s %v", r.level, r.msg, r.attrs)
			}
		}
		for why, n := range h.srv.metrics.Snapshot().StreamClosed {
			if n != 0 {
				t.Errorf("%s closes = %d, want 0", why, n)
			}
		}
	})

	// Part of the frame is on the wire when the client stops reading.
	t.Run("half written", func(t *testing.T) {
		h := startStreamHarness(t, streamOpts{ws: true})
		lim := h.srv.streamLim
		lim.ping, lim.write = time.Hour, 100*time.Millisecond
		c, cli := pipeWSConn(t, h, lim)
		c.out.state = wsOutFrames
		go func() { _, _ = io.ReadFull(cli, make([]byte, 1)) }()
		if err := c.writePong(wsCRLFPong); !errors.Is(err, net.ErrClosed) {
			t.Errorf("writePong: %v, want net.ErrClosed", err)
		}
		select {
		case <-c.out.done:
		default:
			t.Fatal("the connection is still open after half a frame")
		}
	})
}

func (p *wsPeer) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-p.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection is still open")
	}
}

func (p *wsPeer) expectWSPong(t *testing.T, payload string) {
	t.Helper()
	select {
	case got := <-p.pongs:
		if got != payload {
			t.Fatalf("pong payload = %q, want %q", got, payload)
		}
	case <-p.closed:
		t.Fatalf("the connection closed on a ping with payload %q", payload)
	case <-time.After(3 * time.Second):
		t.Fatalf("no pong for a ping with payload %q", payload)
	}
}

// A client's ping gets its payload back in one pong, a client's pong gets
// nothing, and neither costs the client its connection or its binding.
func TestWSClientPingPong(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		p.registerOver(t, h, tr)
		for i, payload := range []string{"", "ping", strings.Repeat("x", ws.MaxControlFramePayloadSize)} {
			if err := p.send(ws.OpPong, []byte(payload)); err != nil {
				t.Fatal(err)
			}
			if err := p.send(ws.OpPing, []byte(payload)); err != nil {
				t.Fatal(err)
			}
			p.expectWSPong(t, payload)
			if st := p.request(t, ws.OpText, probeMsg(tr, i, 0)); !strings.Contains(st, "481") {
				t.Fatalf("probe after %d bytes of payload: %q, want 481", len(payload), st)
			}
		}
		if n := len(p.pongs); n != 0 {
			t.Errorf("%d pongs too many", n)
		}
		if h.srv.loc.Count() != 1 || h.srv.streams.open() != 1 {
			t.Errorf("%d bindings and %d connections, want 1 and 1", h.srv.loc.Count(), h.srv.streams.open())
		}
	})
}

// A ping between two fragments is answered before the message is complete,
// and is no part of it.
func TestWSPingBetweenFragments(t *testing.T) {
	overWSAndWSS(t, streamOpts{}, func(t *testing.T, h *harness, tr string) {
		p := dialWSPeerOver(t, h, tr)
		msg := rawRegister(tr)
		if _, err := p.c.Write(clientFrame(ws.OpText, false, msg[:9])); err != nil {
			t.Fatal(err)
		}
		for _, payload := range []string{"", "ping"} {
			if err := p.send(ws.OpPing, []byte(payload)); err != nil {
				t.Fatal(err)
			}
			p.expectWSPong(t, payload)
		}
		if _, err := p.c.Write(clientFrame(ws.OpContinuation, true, msg[9:])); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "the REGISTER to bind", func() bool { return h.srv.loc.Count() == 1 })
	})
}

// A ping is read and answered whole wherever the reads cut it, with the SIP
// messages around it intact.
func TestWSPingCutAnywhere(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping = time.Hour
	c, cli := pipeWSConn(t, h, lim)
	c.fr.(*wsFramer).feed([]byte("GET / HTTP/1.1\r\n\r\n"))
	c.out.state = wsOutFrames
	go func() {
		in := append(clientFrame(ws.OpText, true, "one"), clientFrame(ws.OpPing, true, "ping")...)
		for _, b := range append(in, clientFrame(ws.OpText, true, "two")...) {
			_, _ = cli.Write([]byte{b})
		}
	}()
	pong := make(chan string, 1)
	go func() {
		f, _ := ws.ReadFrame(cli)
		pong <- fmt.Sprintf("%v %q", f.Header.OpCode == ws.OpPong && !f.Header.Masked, f.Payload)
	}()
	reader := &sip.WSConnection{Conn: c}
	buf := make([]byte, 64)
	for _, want := range []string{"one", "two"} {
		if n, err := reader.Read(buf); err != nil || string(buf[:n]) != want {
			t.Fatalf("read %q, %v; want %q", buf[:n], err, want)
		}
	}
	if got := <-pong; got != `true "ping"` {
		t.Errorf("the answer to the ping: %s", got)
	}
}

// A client that pings and does not read stalls its own connection until the
// write timeout closes it, and no other.
func TestWSPingUnreadStallsOnlyItself(t *testing.T) {
	overWSAndWSS(t, streamOpts{tune: func(l *streamLimits) { l.write = time.Second }}, func(t *testing.T, h *harness, tr string) {
		p, other := dialWSPeerOver(t, h, tr), dialWSPeerOver(t, h, tr)
		p.registerOver(t, h, tr)
		_, c := serverConn(t, h, tr, p)
		c.out.gate <- struct{}{} // another frame is stuck on its way out
		if err := p.send(ws.OpPing, []byte("ping")); err != nil {
			t.Fatal(err)
		}
		if err := other.send(ws.OpPing, []byte("other")); err != nil {
			t.Fatal(err)
		}
		other.expectWSPong(t, "other")
		select {
		case <-p.closed:
			t.Error("closed before the other connection was served")
		default:
		}
		p.waitClosed(t)
		waitFor(t, 3*time.Second, "its binding to go", func() bool { return h.srv.loc.Count() == 0 })
		if st := other.request(t, ws.OpText, probeMsg(tr, 1, 0)); !strings.Contains(st, "481") {
			t.Errorf("probe on the other connection: %q, want 481", st)
		}
	})
}

// A control frame that breaks RFC 6455 or never ends closes the connection,
// without a pong.
func TestWSBadControlFrame(t *testing.T) {
	unmasked := ws.MustCompileFrame(ws.NewPingFrame([]byte("ping")))
	for name, tc := range map[string]struct {
		in  []byte
		why string
	}{
		"payload over 125 bytes": {clientFrame(ws.OpPing, true, strings.Repeat("x", 126)), ""},
		"unmasked":               {unmasked, ""},
		"fragmented":             {clientFrame(ws.OpPing, false, "ping"), ""},
		"unfinished header":      {clientFrame(ws.OpPing, true, "ping")[:1], "slow"},
		"unfinished payload":     {clientFrame(ws.OpPing, true, "ping")[:8], "slow"},
	} {
		t.Run(name, func(t *testing.T) {
			h := startStreamHarness(t, streamOpts{ws: true, tune: func(l *streamLimits) { l.message = 250 * time.Millisecond }})
			p := dialWSPeer(t, h)
			if _, err := p.c.Write(tc.in); err != nil {
				t.Fatal(err)
			}
			p.waitClosed(t)
			if n := len(p.pongs); n != 0 {
				t.Errorf("%d pongs, want 0", n)
			}
			if got := h.srv.metrics.Snapshot().StreamClosed["slow"]; (got == 1) != (tc.why == "slow") {
				t.Errorf("slow closes = %d", got)
			}
		})
	}
}

// A connection that ends anywhere inside a ping between two fragments ends
// with an error: the part of the message it had is never passed on.
func TestWSFragmentsCutInPing(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping = time.Hour
	ping := clientFrame(ws.OpPing, true, "ping")
	for cut := range len(ping) + 1 {
		c, cli := pipeWSConn(t, h, lim)
		c.fr.(*wsFramer).feed([]byte("GET / HTTP/1.1\r\n\r\n"))
		c.out.state = wsOutFrames
		go func() { _, _ = io.Copy(io.Discard, cli) }() // the pong, if any
		go func() {
			_, _ = cli.Write(append(clientFrame(ws.OpText, false, "partial"), ping[:cut]...))
			_ = cli.Close()
		}()
		buf := make([]byte, 64)
		if n, err := c.Read(buf); n != 0 || err == nil {
			t.Errorf("cut after %d of %d bytes of the ping: read %x, %v; want an error", cut, len(ping), buf[:n], err)
		}
	}
}

// Once a pong could not be written, nothing more is read from the connection,
// though all the client sent is already buffered, as in one TLS record.
func TestWSNothingReadAfterFailedPong(t *testing.T) {
	h := startStreamHarness(t, streamOpts{ws: true})
	lim := h.srv.streamLim
	lim.ping, lim.write = time.Hour, 50*time.Millisecond
	ping := clientFrame(ws.OpPing, true, "ping")
	for name, frames := range map[string][][]byte{
		"ping":                   {ping},
		"ping between fragments": {clientFrame(ws.OpText, false, "la"), ping, clientFrame(ws.OpContinuation, true, "te")},
		"double CRLF":            {clientFrame(ws.OpText, true, crlfPing)},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := pipeWSConn(t, h, lim)
			f := c.fr.(*wsFramer)
			f.feed([]byte("GET / HTTP/1.1\r\n\r\n"))
			f.wire = bytes.NewReader(bytes.Join(append(frames, clientFrame(ws.OpText, true, "late")), nil))
			c.out.state = wsOutFrames
			c.out.gate <- struct{}{} // another frame is stuck on its way out
			buf := make([]byte, 64)
			if name == "double CRLF" {
				// sipgo reads it as a message, and the read filter answers it.
				if _, err := (&sip.WSConnection{Conn: c}).Read(buf); err != nil {
					t.Fatal(err)
				}
				_ = c.writePong(wsCRLFPong)
			}
			if n, err := c.Read(buf); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Errorf("read %x, %v; want net.ErrClosed", buf[:n], err)
			}
		})
	}
}

// A REGISTER sent right behind a ping whose pong cannot be written leaves no
// binding: the close has already dropped the connection's bindings, once.
func TestWSFailedPongLeavesNoBinding(t *testing.T) {
	for name, ping := range map[string][]byte{
		"ping":        clientFrame(ws.OpPing, true, "ping"),
		"double CRLF": clientFrame(ws.OpText, true, crlfPing),
	} {
		t.Run(name, func(t *testing.T) {
			h := startStreamHarness(t, streamOpts{wss: true, tune: func(l *streamLimits) { l.write = 200 * time.Millisecond }})
			p := dialWSPeerOver(t, h, "wss")
			if st := p.request(t, ws.OpText, probeMsg("wss", 1000, 0)); !strings.Contains(st, "481") {
				t.Fatalf("probe: %q, want 481", st)
			}
			_, c := serverConn(t, h, "wss", p)
			c.out.gate <- struct{}{} // another frame is stuck on its way out
			in := append(ping, clientFrame(ws.OpText, true, rawRegister("wss"))...)
			for i := range 30 {
				in = append(in, clientFrame(ws.OpText, true, probeMsg("wss", i, 0))...)
			}
			if _, err := p.c.Write(in); err != nil {
				t.Fatal(err)
			}
			p.waitClosed(t)
			waitFor(t, 3*time.Second, "the slot to go", func() bool { return h.srv.streams.open() == 0 })
			time.Sleep(200 * time.Millisecond) // time for the REGISTER to reach the switch
			if r, b := len(h.fs.received(sip.REGISTER)), h.srv.loc.Count(); r != 0 || b != 0 {
				t.Errorf("%d REGISTERs at the switch and %d bindings, want none", r, b)
			}
		})
	}
}
