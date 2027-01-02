package edge

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/freesbc/freesbc/internal/shield"
	fsip "github.com/freesbc/freesbc/internal/sip"
)

// This file is the connection plane of every stream transport the edge
// serves on the public side: tcp, tls, ws and wss. sipgo hands a listener's
// connections to its read loop with no limits at all (no cap, no deadline,
// and for ws/wss an upgrade done inline in the accept loop), so FreeSBC owns
// the listener sipgo is given and applies, in one place:
//
//   - a cap on open connections per source IP and in all, and a per-source
//     rate on new connections (the token every datagram costs, so a
//     connection flood and a handshake flood meet the shield's budget);
//   - the TLS handshake and the WebSocket upgrade request, done here, before
//     sipgo sees the connection, each within streamHandshakeTimeout, so a
//     stalled client can neither hold sipgo's accept loop nor reach its read
//     loop, and a failure of either strikes the source (connstrike.go);
//   - an idle timeout, and a bound on how long one started message may take
//     to arrive (the slow-loris guard), enforced with read deadlines driven
//     by a small framer that follows message boundaries in the byte stream;
//   - a write deadline, so a client that stops reading cannot hold a
//     transaction goroutine;
//   - on ws and wss, a keep-alive ping (wsping.go);
//   - the registration-binding cleanup when a connection closes.
//
// None of this parses SIP: a framer only finds where a message ends
// (Content-Length) and how big it is. The parser stays sipgo's.

// Stream connection bounds. They are constants, not configuration: they are
// there so the edge stays up under a connection flood (docs/design.md §15.2).
const (
	// streamMaxConnsPerIP caps open stream connections from one source
	// address (an IPv6 source by its /64), across tcp, tls, ws and wss.
	streamMaxConnsPerIP = 256
	// streamMaxConns caps open stream connections in all. Each costs a
	// goroutine, a 32 KiB read buffer and a file descriptor, so the process
	// needs a matching file-descriptor limit.
	streamMaxConns = 10000
	// streamMaxCarrierConns caps open stream connections to and from
	// carriers in all: the connections FreeSBC dials to a carrier and those
	// accepted from a carrier source. They are counted apart from
	// streamMaxConns so public junk filling that pool cannot starve
	// switch-to-carrier calls or a carrier's own connections; each source
	// address is still bounded by streamMaxConnsPerIP.
	streamMaxCarrierConns = 1024
	// streamHandshakeTimeout bounds the TLS handshake and the WebSocket
	// upgrade request of a new connection.
	streamHandshakeTimeout = 10 * time.Second
	// streamIdleTimeout closes a connection that has been silent this long
	// and is carrying nothing (streamBusy). It is longer than the 32 s
	// transaction timers so a request waiting on the switch does not lose its
	// connection.
	streamIdleTimeout = 60 * time.Second
	// streamMessageTimeout bounds how long one message may take to arrive
	// once its first byte has, measured from that byte (not reset by later
	// bytes), so a client trickling a message cannot hold a connection.
	streamMessageTimeout = 15 * time.Second
	// streamWriteTimeout bounds one write to a client.
	streamWriteTimeout = 10 * time.Second
	// streamUpgradeMax bounds a WebSocket upgrade request.
	streamUpgradeMax = 8 << 10
	// wsPingInterval is how often a ws or wss connection is pinged, from the
	// end of its upgrade. An INVITE sent over it causes a ping in between
	// (streamConn.pingNow).
	wsPingInterval = 30 * time.Second
	// wsPongTimeout is how long a ping waits for a pong before the
	// connection is closed, whatever it carries. No other ping is sent while
	// one is unanswered (streamConn.keepalive). It bounds how long an INVITE
	// waits for a client that has vanished.
	wsPongTimeout = 10 * time.Second
)

// streamLimits is the set of bounds one Server applies. Tests shorten the
// durations on the Server before Run.
type streamLimits struct {
	maxPerIP   int
	maxTotal   int
	maxCarrier int // connections to and from carriers, apart from maxTotal
	handshake  time.Duration
	idle       time.Duration
	message    time.Duration
	write      time.Duration
	maxMessage int           // one SIP message (stream) or one WebSocket frame payload
	ping       time.Duration // ws/wss ping interval
	pong       time.Duration // ws/wss pong deadline
}

func defaultStreamLimits() streamLimits {
	return streamLimits{
		maxPerIP: streamMaxConnsPerIP, maxTotal: streamMaxConns, maxCarrier: streamMaxCarrierConns,
		handshake: streamHandshakeTimeout, idle: streamIdleTimeout,
		message: streamMessageTimeout, write: streamWriteTimeout,
		maxMessage: fsip.MaxReadSize,
		ping:       wsPingInterval, pong: wsPongTimeout,
	}
}

// streamTransports are the transports this file serves, in metric order.
var streamTransports = [...]string{"tcp", "tls", "ws", "wss"}

func streamIndex(transport string) int {
	for i, t := range streamTransports {
		if t == transport {
			return i
		}
	}
	return -1
}

// streamRefusal is why a new connection was refused at accept; streamClose
// is why an established one was closed by policy.
type streamRefusal uint8

const (
	refuseGlobalCap streamRefusal = iota
	refuseIPCap
	refuseBanned
	refuseRate
	numStreamRefusals
)

var streamRefusalLabels = [numStreamRefusals]string{"global_cap", "ip_cap", "banned", "rate"}

type streamClose uint8

const (
	closeNone streamClose = iota
	closeIdle
	closeSlow
	closeOversize
	closeMalformed
	closeHandshake
	closeRate
	closeNoPong
	numStreamCloses
)

var streamCloseLabels = [numStreamCloses]string{"", "idle", "slow", "oversize", "malformed", "handshake", "rate", "no_pong"}

// streamTable counts open stream connections per source and in all.
type streamTable struct {
	mu      sync.Mutex
	total   int // every open connection
	carrier int // the part of total that is to or from a carrier
	perIP   map[netip.Addr]int
	// pinging is the number of ws/wss keep-alive loops running
	// (streamConn.keepalive), which end with their connection.
	pinging atomic.Int64
}

func newStreamTable() *streamTable { return &streamTable{perIP: map[netip.Addr]int{}} }

// streamKey is the per-source key: an IPv6 source by its /64, so one host
// cannot multiply its allowance by address.
func streamKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip.WithZone(""), 64).Masked().Addr()
	}
	return ip
}

// acquire takes a connection slot for ip, or says which cap refuses it. A
// carrier connection counts against the carrier cap, not the public one.
func (t *streamTable) acquire(ip netip.Addr, carrier bool, lim streamLimits) (streamRefusal, bool) {
	k := streamKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.totalFreeLocked(carrier, lim) {
		return refuseGlobalCap, false
	}
	if t.perIP[k] >= lim.maxPerIP {
		return refuseIPCap, false
	}
	t.total++
	if carrier {
		t.carrier++
	}
	t.perIP[k]++
	return 0, true
}

func (t *streamTable) totalFreeLocked(carrier bool, lim streamLimits) bool {
	if carrier {
		return t.carrier < lim.maxCarrier
	}
	return t.total-t.carrier < lim.maxTotal
}

// acquireTotal takes a slot against the global cap only, for a connection
// whose source is not known until its upgrade request is read (a ws or wss
// connection from a same-host proxy, forwarded.go). bindIP then takes its
// per-source slot, and release gives both back.
func (t *streamTable) acquireTotal(carrier bool, lim streamLimits) (streamRefusal, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.totalFreeLocked(carrier, lim) {
		return refuseGlobalCap, false
	}
	t.total++
	if carrier {
		t.carrier++
	}
	return 0, true
}

// bindIP takes the per-source slot of a connection that holds an
// acquireTotal slot.
func (t *streamTable) bindIP(ip netip.Addr, lim streamLimits) (streamRefusal, bool) {
	k := streamKey(ip)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.perIP[k] >= lim.maxPerIP {
		return refuseIPCap, false
	}
	t.perIP[k]++
	return 0, true
}

// release gives back a connection's slot. ip is the address it was counted
// under; the zero Addr means no per-source slot was taken.
func (t *streamTable) release(ip netip.Addr, carrier bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total--
	if carrier {
		t.carrier--
	}
	if !ip.IsValid() {
		return
	}
	k := streamKey(ip)
	if t.perIP[k] <= 1 {
		delete(t.perIP, k)
	} else {
		t.perIP[k]--
	}
}

// streamBusy reports whether a connection is carrying something that must
// outlive a quiet minute: a live registration binding made over it, a dialog
// routed to it, or a carrier source (carriers keep their own sessions and
// are bounded by the per-source cap instead).
func (s *Server) streamBusy(transport string, ap netip.AddrPort) bool {
	if s.loc.HasSource(transport, ap) {
		return true
	}
	if s.carriers.snapshot().isSource(ap.Addr()) {
		return true
	}
	return s.dialogs.usesRemote(transport, ap.String())
}

// currentShield returns the running shield, nil before Run installs it.
func (s *Server) currentShield() *shield.Shield {
	s.shieldMu.RLock()
	defer s.shieldMu.RUnlock()
	return s.shield
}

// streamListener is the listener sipgo's stream transports are given. Each
// raw connection is prepared on its own goroutine; only one that is ready
// reaches Accept, so sipgo's serial accept loop never waits on a client.
type streamListener struct {
	net.Listener
	s         *Server
	transport string
	tlsConf   *tls.Config // tls and wss

	ready     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (s *Server) newStreamListener(ln net.Listener, transport string, conf *tls.Config) *streamListener {
	l := &streamListener{
		Listener: ln, s: s, transport: transport, tlsConf: conf,
		ready: make(chan net.Conn, 128), done: make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *streamListener) acceptLoop() {
	defer l.shut()
	var backoff time.Duration
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// A listener closed on shutdown ends quietly. Any other error
			// (out of file descriptors, a transient failure) must not end the
			// listener: it would stay dead while the process runs.
			select {
			case <-l.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			if !errors.Is(err, syscall.EMFILE) && !errors.Is(err, syscall.ENFILE) && !isTimeout(err) {
				l.s.log.Error("stream accept failed; retrying",
					"transport", l.transport, "err", err, "retry_in", backoff)
			}
			select {
			case <-time.After(backoff):
				continue
			case <-l.done:
				return
			}
		}
		backoff = 0
		go l.prepare(c)
	}
}

// Accept returns the next prepared connection, or net.ErrClosed once the
// listener is shut.
func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *streamListener) Close() error {
	err := l.Listener.Close()
	l.shut()
	return err
}

// shut ends the listener once and closes what was prepared but never taken.
func (l *streamListener) shut() {
	l.closeOnce.Do(func() {
		close(l.done)
		for {
			select {
			case c := <-l.ready:
				_ = c.Close()
			default:
				return
			}
		}
	})
}

// prepare admits one raw connection and brings it to the state sipgo can
// read from: TLS handshaken, and for ws/wss the upgrade request received.
func (l *streamListener) prepare(raw net.Conn) {
	s := l.s
	lim := s.streamLim
	ap, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil {
		_ = raw.Close()
		return
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	ip := ap.Addr()

	carrier := s.carriers.snapshot().isSource(ip)
	// A ws or wss connection from a local address is a same-host reverse
	// proxy: its client is named by its upgrade request, so the ban check,
	// the per-source cap and the connection token wait for it (bindClient).
	deferred := !carrier && (l.transport == "ws" || l.transport == "wss") && s.isLocal(ip)
	var slotIP netip.Addr
	if deferred {
		if why, ok := s.streams.acquireTotal(false, lim); !ok {
			s.metrics.StreamRefused(why)
			_ = raw.Close()
			return
		}
	} else {
		if sh := s.currentShield(); sh != nil && sh.BannedFrom(ap, l.transport) {
			s.metrics.StreamRefused(refuseBanned)
			_ = raw.Close()
			return
		}
		if why, ok := s.streams.acquire(ip, carrier, lim); !ok {
			s.metrics.StreamRefused(why)
			_ = raw.Close()
			return
		}
		slotIP = ip
	}
	c := &streamConn{Conn: raw, l: l, ap: ap, remote: raw.RemoteAddr().String(), lim: lim, carrier: carrier, slotIP: slotIP}
	s.metrics.StreamConnOpened(l.transport)
	if sh := s.currentShield(); !deferred && sh != nil && !sh.AllowRate(ap, l.transport) {
		// A connection costs the token a datagram does. Silent, like every
		// shield denial.
		s.metrics.StreamRefused(refuseRate)
		_ = c.Close()
		return
	}
	switch l.transport {
	case "tls", "wss":
		saw := &sawBytesConn{Conn: raw}
		tc := tls.Server(saw, l.tlsConf)
		c.Conn = tc
		_ = raw.SetDeadline(time.Now().Add(lim.handshake))
		if err := tc.Handshake(); err != nil {
			s.metrics.StreamClosed(closeHandshake)
			if saw.got {
				s.connectionStrike(c)
			}
			_ = c.Close()
			return
		}
		_ = raw.SetDeadline(time.Time{})
	}
	switch l.transport {
	case "tcp", "tls":
		c.fr = &sipFramer{max: lim.maxMessage}
	default:
		c.out = newWSOut()
		if !c.readUpgrade() {
			return
		}
		if deferred && !l.bindClient(c) {
			return
		}
		// After bindClient, so a same-host proxy's request strikes the
		// client it names. sipgo answers a refused upgrade and closes the
		// connection itself.
		if upgradeRefused(c.pending) {
			s.connectionStrike(c)
		}
	}
	select {
	case l.ready <- c:
	case <-l.done:
		_ = c.Close()
	}
}

// bindClient completes the admission of a ws/wss connection from a local
// source once its upgrade request is read: the client is the rightmost
// non-local X-Forwarded-For entry, else the socket's own address (a local
// script, or a proxy that sets no header). Every refusal closes c, which gives
// back what was taken so far.
func (l *streamListener) bindClient(c *streamConn) bool {
	s := l.s
	client := c.ap.Addr()
	fwd := false
	if a, ok := upgradeClientAddr(c.pending, s.isLocal); ok {
		client, fwd = a, true
	}
	sh := s.currentShield()
	if sh != nil && sh.BannedFrom(netip.AddrPortFrom(client, c.ap.Port()), l.transport) {
		s.metrics.StreamRefused(refuseBanned)
		_ = c.Close()
		return false
	}
	if why, ok := s.streams.bindIP(client, c.lim); !ok {
		s.metrics.StreamRefused(why)
		_ = c.Close()
		return false
	}
	c.slotIP = client
	if sh != nil && !sh.AllowRateFor(client, c.ap, l.transport) {
		s.metrics.StreamRefused(refuseRate)
		_ = c.Close()
		return false
	}
	if fwd {
		c.client = client
		s.fwd.set(l.transport, c.ap, client)
		c.forwarded = true
		s.log.Debug("forwarded client of a local proxy connection",
			"transport", l.transport, "public_remote", c.remote, "client", client)
	}
	return true
}

// streamConn is one stream connection. sipgo reads it from one
// goroutine; Close may come from any.
type streamConn struct {
	net.Conn
	l      *streamListener
	ap     netip.AddrPort
	remote string
	lim    streamLimits
	fr     framer
	// carrier is whether the connection is to or from a carrier.
	carrier bool
	// slotIP is the address the connection is counted under in the per-source
	// cap (the zero Addr: none yet); client and forwarded are the client a
	// same-host proxy reported (forwarded.go), counted by every per-source
	// protection in place of the socket's address.
	slotIP    netip.Addr
	client    netip.Addr
	forwarded bool
	// unroute removes a dialed connection's local address from the HEP
	// routes (hepmirror.go); nil on an accepted connection, whose local
	// address is its listener's.
	unroute func()
	// out is the write side of a ws or wss connection (wsping.go); nil on
	// tcp, tls and dialed connections.
	out *wsOut
	// handing is whether the read loop holds out.reading. Only the reading
	// goroutine touches it.
	handing bool

	// pending holds the WebSocket upgrade request or a reassembled frame
	// that sipgo has yet to read.
	pending []byte

	// partial and since are the framer's view after the last read: a
	// message has started, and when its first byte arrived. Only the
	// reading goroutine touches them.
	partial bool
	since   time.Time
	// lastMsg is when the last SIP message started on the connection (its
	// first read stands in until one does). Keep-alives, all-NUL WebSocket
	// messages and WebSocket control frames never move it.
	lastMsg time.Time

	closeOnce sync.Once
}

// readUpgrade receives the WebSocket upgrade request into pending, within the
// handshake timeout, so sipgo's inline Upgrade finds all of it buffered. A
// request that ends early, stalls or outgrows streamUpgradeMax closes the
// connection and is a connection strike, unless nothing at all was sent.
func (c *streamConn) readUpgrade() bool {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.lim.handshake))
	var buf []byte
	tmp := make([]byte, 2048)
	for {
		if i := bytes.Index(buf, crlfcrlf); i >= 0 {
			// Keep following frames out of the upgrader's buffered reader.
			end := i + len(crlfcrlf)
			c.pending = buf[:end]
			f := &wsFramer{max: int64(c.lim.maxMessage), pongs: &c.out.pongs, wire: c.Conn}
			if end < len(buf) {
				f.wire = io.MultiReader(bytes.NewReader(buf[end:]), c.Conn)
			}
			c.fr = f
			return true
		}
		if len(buf) >= streamUpgradeMax {
			c.l.s.metrics.StreamClosed(closeMalformed)
			c.l.s.connectionStrike(c)
			_ = c.Close()
			return false
		}
		n, err := c.Conn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			c.l.s.metrics.StreamClosed(closeHandshake)
			if len(buf) > 0 {
				c.l.s.connectionStrike(c)
			}
			_ = c.Close()
			return false
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// arm sets the read deadline for the next read: the rest of the message
// timeout while a message is arriving, the idle timeout otherwise.
func (c *streamConn) arm() {
	if c.partial {
		_ = c.Conn.SetReadDeadline(c.since.Add(c.lim.message))
		return
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.lim.idle))
}

// Read is the read sipgo's loop makes. A policy close returns io.EOF, which
// sipgo logs at Debug as an ordinary close (a timeout error would be logged at
// Error).
func (c *streamConn) Read(p []byte) (int, error) {
	if c.handing {
		c.handing = false
		c.out.reading.Unlock()
	}
	f, _ := c.fr.(*wsFramer)
	for {
		if c.out != nil && c.out.closed() {
			// Closed, its bindings dropped: what is still buffered, such
			// as the rest of a TLS record, must not make new ones.
			return 0, net.ErrClosed
		}
		inPayload := f != nil && f.state == wsPayload
		var n int
		var err error
		if len(c.pending) > 0 {
			n = copy(p, c.pending)
			c.pending = c.pending[n:]
			if len(c.pending) == 0 {
				c.pending = nil
			}
		} else {
			c.arm()
			if f != nil && f.state != wsHTTP {
				n, err = c.readWS(f, p)
				if n == 0 && err == nil {
					continue // a ping or a pong, kept from sipgo
				}
			} else {
				n, err = c.Conn.Read(p)
			}
		}
		if n > 0 && !c.observe(p[:n]) {
			return 0, io.EOF
		}
		// The end of a payload. sipgo reads one only of a frame it accepts,
		// and always reads again after it, which a header does not promise.
		if inPayload && f.state == wsHead && c.out != nil {
			c.out.reading.Lock()
			if c.out.closed() {
				c.out.reading.Unlock()
				return 0, net.ErrClosed
			}
			c.handing = true
		}
		if err == nil || !isTimeout(err) || n > 0 {
			return n, err
		}
		if c.partial {
			c.closeFor(closeSlow)
			return 0, io.EOF
		}
		if c.l.s.streamBusy(c.l.transport, c.ap) {
			continue // quiet but in use: wait another interval
		}
		c.closeFor(closeIdle)
		return 0, io.EOF
	}
}

// readWS stops at each frame boundary. sipgo v1.6.0's WSConnection.Read
// discards binary frames. Pass them as text (RFC 7118 §4.2), changing only
// the opcode of a complete frame, even when its first byte arrives alone. A
// ping or a pong never reaches sipgo: readWS returns 0 and no error for one.
func (c *streamConn) readWS(f *wsFramer, p []byte) (int, error) {
	if f.state == wsPayload {
		return f.wire.Read(p[:min(int64(len(p)), f.left)])
	}
	n, err := f.wire.Read(p[:min(len(p), f.need-f.hn)])
	if n > 0 && f.hn == 0 {
		switch p[0] {
		case 0x82: // FIN + binary
			p[0] = 0x81
		case 0x01, 0x02: // first fragment of a text or binary message
			return c.readFragments(f, p, n)
		case 0x89, 0x8A: // ping, pong
			return 0, c.readControl(f, p[:n])
		}
	}
	return n, err
}

// readControl reads the rest of a ping or a pong whose first header bytes are
// in head, and answers a ping. sipgo v1.6.0 does neither: it skips the header
// only, so a payload puts its reader out of step. A frame that breaks RFC 6455
// ends the connection with the error sipgo's own reader gives for it.
func (c *streamConn) readControl(f *wsFramer, head []byte) error {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.lim.message))
	var frame bytes.Buffer
	r := io.TeeReader(io.MultiReader(bytes.NewReader(head), f.wire), &frame)
	h, err := ws.ReadHeader(r)
	if err == nil {
		err = ws.CheckHeader(h, ws.StateServerSide)
	}
	var payload []byte
	if err == nil {
		payload = make([]byte, h.Length) // at most 125 bytes, CheckHeader
		_, err = io.ReadFull(r, payload)
	}
	if err != nil {
		if isTimeout(err) {
			c.closeFor(closeSlow)
			return io.EOF
		}
		return err
	}
	// The idle, ban and rate checks come first: a refused ping gets no pong.
	if !c.observe(frame.Bytes()) {
		return io.EOF
	}
	if h.OpCode == ws.OpPing {
		ws.Cipher(payload, h.Mask, 0)
		return c.answerPing(payload)
	}
	return nil
}

// sipgo drops continuation payloads and appends the next message to the
// first fragment. Read exactly one message, starting with the n header
// bytes already in p, under one deadline and one aggregate size bound.
func (c *streamConn) readFragments(f *wsFramer, p []byte, n int) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.lim.message))
	r := wsutil.NewServerSideReader(io.MultiReader(bytes.NewReader(p[:n]), f.wire))
	r.MaxMessageSize = f.max
	charge := func(h ws.Header, payload io.Reader) error {
		if !c.charge(1) {
			return net.ErrClosed
		}
		switch h.OpCode {
		case ws.OpClose:
			return net.ErrClosed
		case ws.OpPong:
			if f.pongs != nil {
				f.pongs.Add(1)
			}
		case ws.OpPing:
			data := make([]byte, h.Length)
			if _, err := io.ReadFull(payload, data); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF // io.ReadAll takes io.EOF for the end of the message
				}
				return err
			}
			return c.answerPing(data)
		}
		return nil
	}
	r.OnContinuation, r.OnIntermediate = charge, charge
	_, err := r.NextFrame()
	var payload []byte
	if err == nil {
		payload, err = io.ReadAll(r)
	}
	if err != nil {
		switch {
		case errors.Is(err, wsutil.ErrMessageTooLarge):
			c.closeFor(closeOversize)
		case isTimeout(err):
			c.closeFor(closeSlow)
		default:
			return 0, err
		}
		return 0, io.EOF
	}
	// Feed one masked client frame through the ordinary idle, ban and rate
	// checks. Only continuations and interleaved controls were charged above.
	frame, err := ws.CompileFrame(ws.MaskFrameInPlace(ws.NewTextFrame(payload)))
	if err != nil {
		return 0, err
	}
	n = copy(p, frame)
	c.pending = frame[n:]
	return n, nil
}

// charge covers the reads and frames the transport read filter misses.
func (c *streamConn) charge(charges int) bool {
	if charges == 0 {
		return true
	}
	if sh := c.l.s.currentShield(); sh != nil {
		client := c.clientAddr()
		if c.out != nil && sh.DropBanned(netip.AddrPortFrom(client, c.ap.Port()), c.l.transport) {
			_ = c.Close()
			return false
		}
		for range charges {
			if !sh.AllowRateFor(client, c.ap, c.l.transport) {
				c.closeFor(closeRate)
				return false
			}
		}
	}
	return true
}

// observe feeds data to the framer, charges the shield for each message
// started, and closes the connection on a violation, reporting whether it
// survives.
func (c *streamConn) observe(data []byte) bool {
	charges, bad := c.fr.feed(data)
	if bad != closeNone {
		c.closeFor(bad)
		return false
	}
	if !c.charge(charges) {
		return false
	}
	now := time.Now()
	began, msg := c.fr.started()
	if msg || c.lastMsg.IsZero() {
		c.lastMsg = now
	}
	if p := c.fr.partial(); p {
		// The slow-loris bound is per message: it restarts whenever a new
		// message begins in this read, even if an earlier one was still
		// partial before it.
		if !c.partial || began {
			c.since = now
		}
		c.partial = true
	} else {
		c.partial = false
		// Reads that carry only keep-alives never time out, so the idle
		// bound is checked here as well.
		if now.Sub(c.lastMsg) > c.lim.idle && !c.l.s.streamBusy(c.l.transport, c.ap) {
			c.closeFor(closeIdle)
			return false
		}
	}
	return true
}

// clientAddr is the address the connection's per-source charges count.
func (c *streamConn) clientAddr() netip.Addr {
	if c.forwarded {
		return c.client
	}
	return c.ap.Addr()
}

func (c *streamConn) closeFor(why streamClose) {
	c.l.s.metrics.StreamClosed(why)
	_ = c.Close()
}

// Write is every write sipgo makes.
func (c *streamConn) Write(p []byte) (int, error) {
	if c.out != nil {
		return c.writeWS(p)
	}
	return c.writeRaw(p)
}

func (c *streamConn) writeRaw(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.lim.write))
	return c.Conn.Write(p)
}

// Close releases the connection's slot, drops the registration bindings made
// over it and, on ws and wss, ends the INVITEs sent over it that have drawn no
// response: they wait on out.done (pumpInvite). sipgo's pool may close a
// connection more than once, and the hook must not run again after the address
// has been reused. It can run with that pool locked, so it must not use it.
//
// A stream registration is only reachable through its own connection: there
// is no address to dial (RFC 5626 flow semantics). Keeping the binding would
// make FreeSBC accept inbound calls it cannot deliver.
func (c *streamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		s := c.l.s
		if c.out != nil {
			close(c.out.done)
		}
		// Before the socket closes: once it has, the proxy may reuse the
		// port for a new connection, whose entries this must not remove, and
		// which must not be taken for this one (wsFlow).
		if c.forwarded {
			s.fwd.del(c.l.transport, c.ap)
		}
		if n := s.loc.RemoveBySource(c.l.transport, c.ap); n > 0 {
			s.metrics.SetRegistrations(s.loc.Count())
			s.log.Debug("stream connection closed; dropped its registration bindings",
				"transport", c.l.transport, "public_remote", c.remote, "count", n)
		}
		err = c.Conn.Close()
		if c.unroute != nil {
			c.unroute()
		}
		s.metrics.StreamConnClosed(c.l.transport)
		s.streams.release(c.slotIP, c.carrier)
	})
	return err
}

// framer follows message boundaries in the bytes read from one connection.
type framer interface {
	// feed consumes data. charges is how many shield tokens the data costs
	// (a SIP message started, or a keep-alive read); bad is a violation the
	// connection is closed for.
	feed(data []byte) (charges int, bad streamClose)
	// partial reports whether a message has started and not completed.
	partial() bool
	// started describes the last feed: began is whether a new unit (a SIP
	// message, a WebSocket frame) started in it and has not completed;
	// msg is whether a SIP message (a WebSocket data frame with more than
	// NUL, CR and LF bytes) started in it, complete or not.
	started() (began, msg bool)
}

var crlfcrlf = []byte("\r\n\r\n")

// sipFramer frames SIP over a byte stream (RFC 3261 §18.3): a header block
// ending in an empty line, then Content-Length bytes of body. CRLFs between
// messages are RFC 5626 keep-alives and belong to no message.
type sipFramer struct {
	max   int
	state int // sipIdle, sipHead, sipBody
	head  []byte
	left  int
	began bool // a message started in the last feed
}

const (
	sipIdle = iota
	sipHead
	sipBody
)

func (f *sipFramer) partial() bool { return f.state != sipIdle }

func (f *sipFramer) started() (bool, bool) { return f.began && f.partial(), f.began }

func (f *sipFramer) feed(p []byte) (int, streamClose) {
	charges := 0
	f.began = false
	content := f.state != sipIdle
	for len(p) > 0 {
		switch f.state {
		case sipIdle:
			i := 0
			for i < len(p) && (p[i] == '\r' || p[i] == '\n') {
				i++
			}
			p = p[i:]
			if len(p) == 0 {
				break
			}
			content = true
			f.began = true
			charges++
			f.state = sipHead
			f.head = f.head[:0]
		case sipHead:
			old := len(f.head)
			take := min(len(p), f.max-old)
			f.head = append(f.head, p[:take]...)
			from := max(old-3, 0)
			idx := bytes.Index(f.head[from:], crlfcrlf)
			if idx < 0 {
				if take < len(p) || len(f.head) >= f.max {
					return charges, closeOversize
				}
				p = nil
				continue
			}
			end := from + idx + 4
			n, ok := contentLength(f.head[:end])
			if !ok {
				return charges, closeMalformed
			}
			if end+n > f.max {
				return charges, closeOversize
			}
			p = p[end-old:]
			f.left = n
			f.state = sipBody
			if n == 0 {
				f.state = sipIdle
			}
			f.head = f.head[:0]
		case sipBody:
			take := min(f.left, len(p))
			f.left -= take
			p = p[take:]
			if f.left == 0 {
				f.state = sipIdle
			}
		}
	}
	if !content {
		charges++ // a CRLF keep-alive costs a token like any read
	}
	return charges, closeNone
}

// contentLength reads the Content-Length (or "l") of a header block. A
// missing header is length 0; two that disagree, or a value that is not a
// plain non-negative number, are malformed.
func contentLength(head []byte) (int, bool) {
	n, seen := 0, false
	for line := range bytes.SplitSeq(head, []byte("\r\n")) {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := string(bytes.ToLower(bytes.TrimSpace(line[:colon])))
		if name != "content-length" && name != "l" {
			continue
		}
		v, err := strconv.Atoi(string(bytes.TrimSpace(line[colon+1:])))
		if err != nil || v < 0 {
			return 0, false
		}
		if seen && v != n {
			return 0, false
		}
		n, seen = v, true
	}
	return n, true
}

// wsFramer frames a client's WebSocket stream (RFC 6455): the HTTP upgrade
// request, then frames.
type wsFramer struct {
	wire  io.Reader // after the HTTP upgrade, including any bytes read ahead
	max   int64
	state int // wsHTTP, wsHead, wsPayload
	match int // progress through the upgrade request's final CRLFCRLF
	read  int // upgrade request bytes so far
	hdr   [14]byte
	hn    int
	need  int
	left  int64
	mask  [4]byte // the frame's mask key
	pos   int     // the next payload byte's place in mask
	blank bool    // a data frame with only NUL, CR and LF so far
	nul   bool    // a data frame with only NUL bytes so far
	began bool    // a frame started in the last feed
	data  bool    // a data frame proved to be more than a keep-alive in the last feed
	// pongs, when set, counts the pong frames read: the keep-alive's proof
	// that the client is there (wsping.go).
	pongs *atomic.Uint64
}

const (
	wsHTTP = iota
	wsHead
	wsPayload
)

func (f *wsFramer) partial() bool {
	switch f.state {
	case wsHTTP:
		return f.read > 0
	case wsHead:
		return f.hn > 0
	}
	return true
}

func (f *wsFramer) started() (bool, bool) { return f.began && f.partial(), f.data }

// feed sees a reassembled message as one frame. It charges for control
// frames and for empty or all-NUL messages that TransportWS.readConnection
// skips before the read filter. The filter charges every other message.
func (f *wsFramer) feed(p []byte) (int, streamClose) {
	charges := 0
	f.began, f.data = false, false
	for len(p) > 0 {
		switch f.state {
		case wsHTTP:
			if f.read == 0 {
				f.began = true
			}
			b := p[0]
			p = p[1:]
			f.read++
			switch {
			case b == '\r' && (f.match == 0 || f.match == 2):
				f.match++
			case b == '\n' && (f.match == 1 || f.match == 3):
				f.match++
			case b == '\r':
				f.match = 1
			default:
				f.match = 0
			}
			if f.match == 4 {
				f.state, f.read, f.hn, f.need = wsHead, 0, 0, 2
			} else if f.read > streamUpgradeMax {
				return charges, closeMalformed
			}
		case wsHead:
			if f.hn == 0 {
				f.began = true
			}
			take := min(f.need-f.hn, len(p))
			copy(f.hdr[f.hn:], p[:take])
			f.hn += take
			p = p[take:]
			if f.hn < f.need {
				continue
			}
			if f.need == 2 {
				// Header size is known from the second byte: extended
				// length, then the client's mask key.
				l7 := f.hdr[1] & 0x7f
				switch l7 {
				case 126:
					f.need += 2
				case 127:
					f.need += 8
				}
				if f.hdr[1]&0x80 != 0 {
					f.need += 4
				}
				if f.hn < f.need {
					continue
				}
			}
			n := int64(f.hdr[1] & 0x7f)
			switch n {
			case 126:
				n = int64(f.hdr[2])<<8 | int64(f.hdr[3])
			case 127:
				n = 0
				for _, b := range f.hdr[2:10] {
					n = n<<8 | int64(b)
				}
			}
			if n < 0 || n > f.max {
				return charges, closeOversize
			}
			op := f.hdr[0] & 0x0f
			if op == 1 || op == 2 {
				f.blank, f.nul = true, true
				f.pos, f.mask = 0, [4]byte{}
				if f.hdr[1]&0x80 != 0 { // else sipgo refuses the frame
					copy(f.mask[:], f.hdr[f.need-4:f.need])
				}
			} else {
				f.blank, f.nul = false, false
				charges++ // continuation or control frame
				if op == 0xA && f.pongs != nil {
					f.pongs.Add(1)
				}
			}
			f.hn, f.need, f.left = 0, 2, n
			f.state = wsPayload
			fallthrough // finish an empty frame even if the read ends here
		case wsPayload:
			take := min(f.left, int64(len(p)))
			for i := int64(0); f.blank && i < take; i++ {
				if b := p[i] ^ f.mask[f.pos&3]; b != 0 {
					f.nul = false
					if b != '\r' && b != '\n' {
						f.blank, f.data = false, true
					}
				}
				f.pos++
			}
			f.left -= take
			p = p[take:]
			if f.left == 0 {
				if f.nul {
					charges++
				}
				f.state = wsHead
			}
		}
	}
	return charges, closeNone
}
