package edge

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/gobwas/ws"
)

// This file is the write side of a ws or wss connection and its keep-alive.
//
// A browser that vanishes leaves a half-open connection: nothing arrives, the
// idle timeout spares a connection with a live binding, and TCP can hold the
// socket for many minutes. The edge therefore pings every ws/wss connection
// at wsPingInterval, and when an INVITE to the client has gone out over it
// (pingNow), and closes it when no pong has arrived wsPongTimeout later.
// streamConn.Close then drops its bindings, so the switch's next INVITE for
// that client gets a 404 at once, and ends the INVITEs under way on it that
// have drawn no response (pumpInvite), instead of leaving them to wait out a
// transaction on a dead connection.
//
// Writing a ping on a connection sipgo also writes needs care, because of how
// sipgo v1.6.0 writes and reads frames (sipgo sip/transport_ws.go):
//
//   - WSConnection.Write hands each SIP message to gobwas/ws's WriteFrame,
//     which makes two Writes on the streamConn: the frame header, then the
//     payload. sipgo holds no lock around them, so a ping written between
//     the two would land inside a frame (and so could another transaction's
//     frame, which is sipgo's own race). streamConn holds a frame header,
//     with the write gate, until its payload comes, writes both at once, and
//     the ping takes the same gate: one frame on the wire at a time.
//   - WSConnection.Read skips a control frame's header but not its payload,
//     and answers no ping. streamConn.readControl therefore keeps pings and
//     pongs from it, and answers a client's ping with a pong that echoes its
//     payload (RFC 6455 §5.5.3). streamConn.readFragments does the same for
//     one between two fragments. The pong takes the same gate.
//
// wsFramer counts the pongs streamConn.readControl reads, and
// streamConn.readFragments counts pongs between fragments. Both update
// wsOut.pongs. Any pong read after a ping answers it. Each ping or pong costs
// a rate token like every control frame.
//
// A browser's script sees none of this, so it may send the RFC 5626 keep-alive
// instead: a double CRLF, which sipgo answers on tcp and tls but only discards
// on ws and wss. The edge answers it there (answerCRLFPing), from the read
// filter, once the ban check and the rate token have let the read through.

// wsPing is the ping the edge sends: unmasked (server to client, RFC 6455
// §5.1) and empty.
var wsPing = ws.MustCompileFrame(ws.NewPingFrame(nil))

// wsCRLFPong answers a double CRLF: a single CRLF in a text frame of its own.
var wsCRLFPong = ws.MustCompileFrame(ws.NewTextFrame([]byte("\r\n")))

// wsOut states: the HTTP upgrade response is being written, frames follow a
// 101, or the response refused the upgrade (writes pass through, no ping).
const (
	wsOutHTTP = iota
	wsOutFrames
	wsOutRefused
)

// wsOut is the write side of one ws or wss connection.
type wsOut struct {
	// gate is held by one frame on its way to the wire (capacity 1).
	gate chan struct{}
	// done is closed by streamConn.Close: the keep-alive ends, a writer
	// waiting for the gate gives up, and so does an INVITE sent over the
	// connection that has drawn no response (pumpInvite).
	done chan struct{}
	// poke asks the keep-alive for a ping now (pingNow; capacity 1).
	poke chan struct{}
	// reading is held by the read loop from the moment streamConn.Read hands
	// sipgo the end of a message until the next Read, by when every message
	// handler has run (awaitReader).
	reading sync.Mutex
	// pongs counts pong frames read by wsFramer and streamConn.readFragments.
	pongs atomic.Uint64

	mu    sync.Mutex
	state int
	resp  []byte                 // the upgrade response so far (wsOutHTTP)
	hdr   [ws.MaxHeaderSize]byte // a frame header held for its payload
	hn    int                    // its length; 0 when none is held
}

func newWSOut() *wsOut {
	return &wsOut{gate: make(chan struct{}, 1), done: make(chan struct{}), poke: make(chan struct{}, 1)}
}

func (o *wsOut) closed() bool {
	select {
	case <-o.done:
		return true
	default:
		return false
	}
}

// awaitReader returns once the message the read loop is handling, if any, has
// been through the transport layer's handlers (provTable.observe). Called
// after done has closed, it leaves no message to come: Read hands out none
// from then on.
func (o *wsOut) awaitReader() {
	o.reading.Lock()
	defer o.reading.Unlock()
}

func (o *wsOut) release() { <-o.gate }

// takeGate waits for the write gate within the write timeout.
func (c *streamConn) takeGate() error {
	o := c.out
	select {
	case o.gate <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(c.lim.write)
	defer t.Stop()
	select {
	case o.gate <- struct{}{}:
		return nil
	case <-o.done:
		return net.ErrClosed
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

// writeWS is a write sipgo makes on a ws or wss connection: the HTTP upgrade
// response (from sipgo's accept loop, the only writer until the connection
// is pooled), then frames, each as a header Write and a payload Write.
func (c *streamConn) writeWS(p []byte) (int, error) {
	o := c.out
	o.mu.Lock()
	state := o.state
	o.mu.Unlock()
	if state != wsOutFrames {
		n, err := c.writeRaw(p)
		if state == wsOutHTTP && o.sawResponse(p[:n]) {
			go c.keepalive()
		}
		return n, err
	}
	if wsFrameHeader(p) {
		// Hold the header, and the gate, until the payload: nothing may
		// be written between the two.
		if err := c.takeGate(); err != nil {
			return 0, err
		}
		o.mu.Lock()
		o.hn = copy(o.hdr[:], p)
		o.mu.Unlock()
		return len(p), nil
	}
	o.mu.Lock()
	hdr, hn := o.hdr, o.hn
	o.hn = 0
	o.mu.Unlock()
	if hn == 0 {
		// Not the payload of a held header (sipgo writes none such): a
		// unit of its own.
		if len(p) == 0 {
			return 0, nil
		}
		if err := c.takeGate(); err != nil {
			return 0, err
		}
		defer o.release()
		return c.writeRaw(p)
	}
	defer o.release()
	// One writev on ws; on wss, tls.Conn takes the two as two records.
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.lim.write))
	bufs := net.Buffers{hdr[:hn], p}
	n, err := bufs.WriteTo(c.Conn)
	return max(int(n)-hn, 0), err
}

// sawResponse follows the upgrade response sipgo's upgrader writes. It
// reports true once, when a 101 has been written in full: from then on the
// connection carries frames. Any other response refuses the upgrade.
func (o *wsOut) sawResponse(p []byte) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.resp = append(o.resp, p...)
	if !bytes.Contains(o.resp, crlfcrlf) {
		if len(o.resp) > streamUpgradeMax {
			o.state, o.resp = wsOutRefused, nil
		}
		return false
	}
	o.state = wsOutRefused
	if bytes.HasPrefix(o.resp, []byte("HTTP/1.1 101 ")) {
		o.state = wsOutFrames
	}
	o.resp = nil
	return o.state == wsOutFrames
}

// wsFrameHeader reports whether p is exactly one unmasked final frame header
// of a data or control frame, as gobwas/ws's WriteHeader hands it to Write.
// sipgo writes every frame as one final text frame (WSConnection.Write), so
// its first byte has the FIN bit set, which no ASCII byte has: the payload
// sipgo writes next, a SIP message, is never taken for a header.
func wsFrameHeader(p []byte) bool {
	// FIN set, RSV clear, unmasked.
	if len(p) < 2 || p[0]&0xf0 != 0x80 || p[1]&0x80 != 0 {
		return false
	}
	switch ws.OpCode(p[0] & 0x0f) {
	case ws.OpText, ws.OpBinary:
	case ws.OpClose, ws.OpPing, ws.OpPong:
		return len(p) == 2 && p[1] < 126 // a control payload is at most 125 bytes
	default:
		return false // a continuation or a reserved opcode
	}
	switch p[1] & 0x7f {
	case 126:
		return len(p) == 4
	case 127:
		return len(p) == 10
	}
	return len(p) == 2
}

// writePing writes one ping between two whole frames.
func (c *streamConn) writePing() error { return c.writeFrame(wsPing) }

// writeFrame writes one compiled frame, header and payload, between two
// whole frames.
func (c *streamConn) writeFrame(frame []byte) error {
	if err := c.takeGate(); err != nil {
		return err
	}
	defer c.out.release()
	_, err := c.writeRaw(frame)
	return err
}

// isCRLFPing reports whether a read is the RFC 5626 keep-alive ping on ws or
// wss: a message of exactly a double CRLF.
func isCRLFPing(transport string, data []byte) bool {
	return bytes.Equal(data, crlfcrlf) &&
		(strings.EqualFold(transport, "ws") || strings.EqualFold(transport, "wss"))
}

// answerCRLFPing sends the pong for a ping read from raddr. It runs on the
// connection's own read loop, so a client that pings and does not read stalls
// only itself, with one pong at most waiting to be written.
func (s *Server) answerCRLFPing(network string, raddr net.Addr) {
	if s.srv == nil || raddr == nil {
		return
	}
	conn, err := s.srv.TransportLayer().GetConnection(network, raddr.String())
	if err != nil {
		return
	}
	// GetConnection took a reference. Hand it back before the write, which
	// may block: the read loop this runs on holds the connection.
	_, _ = conn.TryClose()
	if c := wsStream(conn); c != nil {
		_ = c.writePong(wsCRLFPong) // the next Read sees the close
	}
}

// wsStream is the accepted ws or wss connection under sipgo's conn, or nil.
func wsStream(conn sip.Connection) *streamConn {
	if wsc, ok := conn.(*sip.WSConnection); ok {
		if c, ok := wsc.Conn.(*streamConn); ok && c.out != nil {
			return c
		}
	}
	return nil
}

// wsFlow is the connection the ws or wss client of b registered on, or nil
// when it is gone.
//
// The binding is looked up again after the connection: Close drops a
// connection's bindings before it frees the port, so while b still stands, the
// connection found at its source is the one it was made on and not a later one
// from the same IP and port.
func (s *Server) wsFlow(b Binding) *streamConn {
	conn, err := s.srv.TransportLayer().GetConnection(b.Transport, b.Source.String())
	if err != nil {
		return nil
	}
	_, _ = conn.TryClose() // GetConnection took a reference; hand it back
	if cur, ok := s.loc.ByToken(b.Token); !ok || cur.Source != b.Source || cur.Transport != b.Transport {
		return nil
	}
	return wsStream(conn)
}

// noDial is a context that has ended. Passed to sipgo's NewClientTransaction,
// which uses it only to open a connection, it makes sipgo fail instead.
var noDial = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()

// inviteOver starts the client transaction of an INVITE to a client over c,
// the connection the client registered on, then has c pinged. It fails with
// errNoFlow when c is gone or cannot be written. The INVITE never goes out on
// another connection, and sipgo never dials one.
func (s *Server) inviteOver(c *streamConn, out *sip.Request) (sip.ClientTransaction, error) {
	tx, err := s.srv.TransactionLayer().NewClientTransaction(noDial, out)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoFlow, err)
	}
	if wsStream(tx.Connection()) != c {
		tx.Terminate()
		return nil, errNoFlow
	}
	if err := tx.Init(); err != nil {
		tx.Terminate()
		return nil, fmt.Errorf("%w: %w", errNoFlow, err)
	}
	// After the INVITE is written, so that it never waits for the ping.
	c.pingNow()
	return tx, nil
}

// answerPing sends the pong for a client's WebSocket ping. Like
// answerCRLFPing it runs on the connection's own read loop.
func (c *streamConn) answerPing(payload []byte) error {
	frame, err := ws.CompileFrame(ws.NewPongFrame(payload))
	if err != nil {
		return err
	}
	return c.writePong(frame)
}

// writePong writes the answer to a client's ping, and closes the connection
// when it cannot: part of the frame may be on the wire. It then returns
// net.ErrClosed, which ends the read loop.
func (c *streamConn) writePong(frame []byte) error {
	if err := c.writeFrame(frame); err != nil {
		c.l.s.log.Debug("pong not written; connection closed",
			"transport", c.l.transport, "public_remote", c.remote, "err", err)
		_ = c.Close()
		return net.ErrClosed
	}
	return nil
}

// pingNow asks the keep-alive for a ping without waiting for the next tick. It
// never blocks. While a ping is unanswered it causes none: that ping's
// deadline decides.
func (c *streamConn) pingNow() {
	select {
	case c.out.poke <- struct{}{}:
	default: // one is already asked for
	}
}

// keepalive pings the client every lim.ping, and when pingNow asks, and closes
// the connection when no pong has been read lim.pong after a ping, whatever it
// carries. At most one ping is unanswered at a time: none is sent while
// another is. It starts once the 101 has been written and ends with the
// connection.
func (c *streamConn) keepalive() {
	o, t := c.out, c.l.s.streams
	t.pinging.Add(1)
	defer t.pinging.Add(-1)
	tick := time.NewTicker(c.lim.ping)
	defer tick.Stop()
	// deadline runs from the last ping, seen is the pong count before it. It
	// is not stopped by the pong: it finds the count moved.
	deadline := time.NewTimer(c.lim.pong)
	deadline.Stop()
	defer deadline.Stop()
	var seen uint64
	pinged := false
	for {
		select {
		case <-o.done:
			return
		case <-tick.C:
		case <-o.poke:
		case <-deadline.C:
			if o.pongs.Load() == seen {
				c.l.s.log.Debug("websocket ping not answered; connection closed",
					"transport", c.l.transport, "public_remote", c.remote, "timeout", c.lim.pong)
				c.closeFor(closeNoPong)
				return
			}
			continue
		}
		pongs := o.pongs.Load()
		if pinged && pongs == seen {
			continue
		}
		pinged, seen = true, pongs
		deadline.Reset(c.lim.pong)
		// A ping that cannot be written gets no pong either; the deadline
		// closes the connection.
		_ = c.writePing()
	}
}
