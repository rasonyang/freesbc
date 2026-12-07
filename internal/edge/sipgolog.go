package edge

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
)

// sipgoParseFailMsg is the message sipgo v1.6.0 logs, at Error and with the
// whole raw message as the "data" attribute, when its parser rejects a read
// (sip/transport_udp.go, transport_tcp.go, transport_ws.go). The handler
// below keys on it; TestSipgoParseFailureLogContract fails if a sipgo
// upgrade changes the string, the level or the attribute names.
const sipgoParseFailMsg = "failed to parse"

// sipgoUpgradeFailMsg is the message sipgo v1.6.0 logs at Error when an
// accepted ws/wss connection's first request is not a valid WebSocket
// upgrade (sip/transport_ws.go, TransportWS.Serve), right before it closes
// the connection. Any host can write it on ws, and any host that completes the TLS
// handshake on wss.
// TestSipgoUpgradeFailureLogContract fails if a sipgo upgrade changes the
// string, the level or the attribute names.
const sipgoUpgradeFailMsg = "Fail to upgrade"

// sipgoUpgradeCloseFailMsg is the Error sipgo logs when closing the connection
// after a failed upgrade fails (the same function, right after
// sipgoUpgradeFailMsg). On wss a peer that resets after its request makes
// tls.Conn.Close return the failed close_notify, so a remote peer can drive it.
const sipgoUpgradeCloseFailMsg = "Closing connection failed"

// sipgoWSHeaderMsg is the Debug record sipgo logs per request header of a
// ws/wss upgrade when sip.SIPDebug is on (the HEP mirror sets it), with the
// header name as the attribute key and its value as the attribute value.
// The headers are attacker-controlled, so the record is dropped.
const sipgoWSHeaderMsg = "non-websocket header:"

// Remote-peer Error records logged by sipgo v1.6.0 that an unauthenticated
// peer can trigger through FreeSBC's public listeners (issue #317).
// TestSipgoPeerErrorLogContract* fail if a sipgo upgrade changes any message,
// level or attribute name.
const (
	// sipgoTCPReadErrMsg is logged by TransportTCP.readConnection
	// (sip/transport_tcp.go; TLS embeds TransportTCP) on a non-EOF read error
	// such as a peer RST.
	sipgoTCPReadErrMsg = "Read error"
	// sipgoWSReadErrMsg is logged by TransportWS.readConnection
	// (sip/transport_ws.go; WSS embeds TransportWS) on a post-upgrade peer
	// RST or mid-frame FIN (io.ErrUnexpectedEOF).
	sipgoWSReadErrMsg = "Got TCP error"
	// sipgoKeepalivePongErrMsg is logged by TransportTCP.readConnection
	// (sip/transport_tcp.go) when writing the CRLF pong to a peer's double-CRLF
	// keep-alive fails (for example, a peer RST right after the ping).
	sipgoKeepalivePongErrMsg = "Failed to pong keep alive"
	// sipgoServerTxErrMsg is logged by TransactionLayer.handleRequestBackground
	// (sip/transaction_layer.go) when handleRequest returns an error (missing
	// Via or CSeq, or a failed connection lookup). Both its req attribute and
	// its error string (via Request.Short) can carry the Request-URI.
	sipgoServerTxErrMsg = "Server tx failed to handle request"
	// sipgoStateless400ErrMsg is logged by TransactionLayer.rejectMalformedRequest
	// (sip/transaction_layer.go) when writing the stateless 400 fails (MTU
	// limit on UDP or a closed stream connection). Both its req attribute and
	// its reason string (via Request.Short) carry the Request-URI.
	sipgoStateless400ErrMsg = "Failed to send stateless 400 for malformed request"
	// sipgoClientTxErrMsg is logged by TransactionLayer.handleResponseBackground
	// (sip/transaction_layer.go) when handleResponse fails (a response lacking
	// CSeq, Via or an RFC 3261 branch). Its error string (via Response.Short)
	// carries the status reason phrase.
	sipgoClientTxErrMsg = "Client tx failed to handle response"
)

// sipgoTransportPeerErrMsg and sipgoTxPeerErrMsg are the fixed Debug messages
// emitted when sipgoHandler rewrites one of the six peer-triggered Error
// records above.
const (
	sipgoTransportPeerErrMsg = "sip transport error from a remote peer"
	sipgoTxPeerErrMsg        = "sip transaction error from a remote peer"
)

// peerErrorKind is the bounded kind label of freesbc_sip_peer_errors_total.
type peerErrorKind uint8

const (
	peerErrStreamRead peerErrorKind = iota
	peerErrKeepalivePong
	peerErrRequestTx
	peerErrStateless400
	peerErrResponseTx
	numPeerErrorKinds
)

var peerErrorKindLabels = [numPeerErrorKinds]string{
	"stream_read",
	"keepalive_pong",
	"request_tx",
	"stateless_400",
	"response_tx",
}

func peerErrorKindIndex(kind string) int {
	for i, k := range peerErrorKindLabels {
		if k == kind {
			return i
		}
	}
	return -1
}

// sipgoCounts holds the counter callbacks sipgoHandler invokes for each
// rewritten record class. Any nil callback is a no-op.
type sipgoCounts struct {
	parseFailed   func(transport string)
	upgradeFailed func(transport string)
	peerError     func(kind string)
}

// parseFailWarnEvery is the minimum gap between two WARN lines about parse
// failures, and likewise about upgrade failures. Every failure is counted and
// logged at Debug; only the WARN is rate-limited.
const parseFailWarnEvery = time.Minute

// parseFailState is shared by every derived copy of one sipgoHandler: the
// WARN dedupe is global, because sipgo's record does not carry the source
// address.
type parseFailState struct {
	count func(transport string)
	now   func() time.Time

	mu         sync.Mutex
	lastWarn   time.Time
	suppressed int
}

// sipgoHandler wraps the slog.Handler handed to sipgo. A message the sipgo
// parser rejected is attacker-controlled bytes from a public socket (it can
// include an Authorization header), so the record is rewritten before it
// reaches the real handler: the "data" attribute is replaced by its length,
// the record drops from Error to Debug, the failure is counted
// (freesbc_sip_parse_failures_total) and at most one WARN per
// parseFailWarnEvery summarises what was suppressed. Every other record
// passes through untouched.
type sipgoHandler struct {
	inner     slog.Handler
	st        *parseFailState
	upgrade   *parseFailState // same shape, own WARN budget, for failed WS upgrades
	peerErr   *parseFailState // same shape, own WARN budget, for peer-triggered Errors
	transport string          // from the "caller" attr sipgo's per-transport logger adds
}

// newSipgoHandler wraps inner and counts rewritten parse failures, failed
// WebSocket upgrades, and peer-triggered transport/transaction errors via
// counts.
func newSipgoHandler(inner slog.Handler, counts sipgoCounts) *sipgoHandler {
	noop := func(string) {}
	if counts.parseFailed == nil {
		counts.parseFailed = noop
	}
	if counts.upgradeFailed == nil {
		counts.upgradeFailed = noop
	}
	if counts.peerError == nil {
		counts.peerError = noop
	}
	return &sipgoHandler{
		inner:   inner,
		st:      &parseFailState{count: counts.parseFailed, now: time.Now},
		upgrade: &parseFailState{count: counts.upgradeFailed, now: time.Now},
		peerErr: &parseFailState{count: counts.peerError, now: time.Now},
	}
}

func (h *sipgoHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *sipgoHandler) WithGroup(name string) slog.Handler {
	c := *h
	c.inner = h.inner.WithGroup(name)
	return &c
}

// WithAttrs learns the transport from sipgo's per-transport logger
// (log.With("caller", "Transport<UDP>")) and refuses to forward a "data"
// attribute: the one attribute sipgo uses for raw bytes must not be able to
// reach the real handler by way of a derived logger either.
func (h *sipgoHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	kept := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if a.Key == "data" {
			continue
		}
		if a.Key == "caller" {
			if t, ok := transportFromCaller(a.Value.String()); ok {
				c.transport = t
			}
		}
		kept = append(kept, a)
	}
	c.inner = h.inner.WithAttrs(kept)
	return &c
}

// transportFromCaller maps sipgo's "Transport<UDP>" logger name onto a
// bounded metric label.
func transportFromCaller(caller string) (string, bool) {
	name, ok := strings.CutPrefix(caller, "Transport<")
	if !ok {
		return "", false
	}
	name, ok = strings.CutSuffix(name, ">")
	if !ok {
		return "", false
	}
	if i := transportIndex(name); i < len(metricTransports) {
		return metricTransports[i], true
	}
	return metricOther, true
}

func (h *sipgoHandler) Handle(ctx context.Context, r slog.Record) error {
	switch r.Message {
	case sipgoParseFailMsg:
	case sipgoUpgradeFailMsg:
		return h.handleUpgradeFail(ctx, r)
	case sipgoUpgradeCloseFailMsg:
		return h.handleUpgradeCloseFail(ctx, r)
	case sipgoWSHeaderMsg:
		return nil
	case sipgoTCPReadErrMsg, sipgoWSReadErrMsg, sipgoKeepalivePongErrMsg,
		sipgoServerTxErrMsg, sipgoStateless400ErrMsg, sipgoClientTxErrMsg:
		return h.handlePeerError(ctx, r)
	default:
		return h.inner.Handle(ctx, r)
	}
	var size int
	var cause error
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "data":
			size = len(a.Value.String())
		case "error":
			if err, ok := a.Value.Any().(error); ok {
				cause = err
			}
		}
		return true
	})
	transport := h.transport
	if transport == "" {
		transport = metricOther
	}
	h.st.count(transport)
	reason := parseFailReason(cause)

	// The parser's error text is not logged either: sipgo builds it from the
	// message it rejected (the start line, a header value), so it can carry
	// the same secrets. Only the reason class and the length are.
	rec := slog.NewRecord(r.Time, slog.LevelDebug, "sip parse failed; message dropped", r.PC)
	rec.AddAttrs(slog.String("transport", transport), slog.Int("len", size), slog.String("reason", reason))
	var err error
	if h.inner.Enabled(ctx, slog.LevelDebug) {
		err = h.inner.Handle(ctx, rec)
	}

	if n, ok := h.st.takeWarn(); ok && h.inner.Enabled(ctx, slog.LevelWarn) {
		w := slog.NewRecord(r.Time, slog.LevelWarn,
			"sip parse failures: unparsable messages dropped on a public listener; payloads are never logged", r.PC)
		w.AddAttrs(slog.String("transport", transport), slog.Int("len", size),
			slog.String("reason", reason), slog.Int("suppressed", n),
			slog.Duration("interval", parseFailWarnEvery))
		if werr := h.inner.Handle(ctx, w); err == nil {
			err = werr
		}
	}
	return err
}

// handleUpgradeFail rewrites sipgo's failed-upgrade record: Debug, counted,
// and at most one WARN per parseFailWarnEvery. The error is gobwas/ws's
// fixed reason or an I/O error (readLine, the 400-response flush), never
// request bytes; the request itself is never part of sipgo's record.
func (h *sipgoHandler) handleUpgradeFail(ctx context.Context, r slog.Record) error {
	var cause any = "unknown"
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			cause = a.Value.Any()
		}
		return true
	})
	transport := h.transport
	if transport == "" {
		transport = metricOther
	}
	h.upgrade.count(transport)

	rec := slog.NewRecord(r.Time, slog.LevelDebug, "websocket upgrade failed; connection closed", r.PC)
	rec.AddAttrs(slog.String("transport", transport), slog.Any("error", cause))
	var err error
	if h.inner.Enabled(ctx, slog.LevelDebug) {
		err = h.inner.Handle(ctx, rec)
	}
	if n, ok := h.upgrade.takeWarn(); ok && h.inner.Enabled(ctx, slog.LevelWarn) {
		w := slog.NewRecord(r.Time, slog.LevelWarn,
			"websocket upgrade failures: non-upgrade requests closed on a public listener; requests are never logged", r.PC)
		w.AddAttrs(slog.String("transport", transport), slog.Any("error", cause),
			slog.Int("suppressed", n), slog.Duration("interval", parseFailWarnEvery))
		if werr := h.inner.Handle(ctx, w); err == nil {
			err = werr
		}
	}
	return err
}

// handleUpgradeCloseFail rewrites the close failure that follows a failed
// upgrade to Debug. It adds no count and no WARN: the failure before it
// already earned both.
func (h *sipgoHandler) handleUpgradeCloseFail(ctx context.Context, r slog.Record) error {
	if !h.inner.Enabled(ctx, slog.LevelDebug) {
		return nil
	}
	var cause any = "unknown"
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			cause = a.Value.Any()
		}
		return true
	})
	transport := h.transport
	if transport == "" {
		transport = metricOther
	}
	rec := slog.NewRecord(r.Time, slog.LevelDebug, "websocket upgrade failed; closing the connection also failed", r.PC)
	rec.AddAttrs(slog.String("transport", transport), slog.Any("error", cause))
	return h.inner.Handle(ctx, rec)
}

// handlePeerError rewrites the six sipgo Error records a remote peer can
// trigger: Debug, counted in freesbc_sip_peer_errors_total{kind}, and at most
// one WARN per parseFailWarnEvery. Stream kinds keep transport and the socket
// error (addresses only); transaction kinds keep only a fixed cause enum and
// drop error, req and reason because sipgo embeds Request.Short/Response.Short
// in them.
func (h *sipgoHandler) handlePeerError(ctx context.Context, r slog.Record) error {
	var kind string
	var txKind bool
	switch r.Message {
	case sipgoTCPReadErrMsg, sipgoWSReadErrMsg:
		kind = peerErrorKindLabels[peerErrStreamRead]
	case sipgoKeepalivePongErrMsg:
		kind = peerErrorKindLabels[peerErrKeepalivePong]
	case sipgoServerTxErrMsg:
		kind = peerErrorKindLabels[peerErrRequestTx]
		txKind = true
	case sipgoStateless400ErrMsg:
		kind = peerErrorKindLabels[peerErrStateless400]
		txKind = true
	case sipgoClientTxErrMsg:
		kind = peerErrorKindLabels[peerErrResponseTx]
		txKind = true
	}

	var errVal any = "unknown"
	var errText string
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			errVal = a.Value.Any()
			if err, ok := errVal.(error); ok && err != nil {
				errText = err.Error()
			} else {
				errText = a.Value.String()
			}
		}
		return true
	})

	h.peerErr.count(kind)

	var err error
	if txKind {
		cause := peerErrorCause(kind, errText)
		if h.inner.Enabled(ctx, slog.LevelDebug) {
			rec := slog.NewRecord(r.Time, slog.LevelDebug, sipgoTxPeerErrMsg, r.PC)
			rec.AddAttrs(slog.String("kind", kind), slog.String("cause", cause))
			err = h.inner.Handle(ctx, rec)
		}
		if n, ok := h.peerErr.takeWarn(); ok && h.inner.Enabled(ctx, slog.LevelWarn) {
			w := slog.NewRecord(r.Time, slog.LevelWarn,
				"sip peer errors: transport or transaction errors from a remote peer; request text is never logged", r.PC)
			w.AddAttrs(slog.String("kind", kind), slog.String("cause", cause),
				slog.Int("suppressed", n), slog.Duration("interval", parseFailWarnEvery))
			if werr := h.inner.Handle(ctx, w); err == nil {
				err = werr
			}
		}
		return err
	}

	transport := h.transport
	if transport == "" {
		transport = metricOther
	}
	if h.inner.Enabled(ctx, slog.LevelDebug) {
		rec := slog.NewRecord(r.Time, slog.LevelDebug, sipgoTransportPeerErrMsg, r.PC)
		rec.AddAttrs(slog.String("kind", kind), slog.String("transport", transport), slog.Any("error", errVal))
		err = h.inner.Handle(ctx, rec)
	}
	if n, ok := h.peerErr.takeWarn(); ok && h.inner.Enabled(ctx, slog.LevelWarn) {
		w := slog.NewRecord(r.Time, slog.LevelWarn,
			"sip peer errors: transport or transaction errors from a remote peer; request text is never logged", r.PC)
		w.AddAttrs(slog.String("kind", kind), slog.String("transport", transport), slog.Any("error", errVal),
			slog.Int("suppressed", n), slog.Duration("interval", parseFailWarnEvery))
		if werr := h.inner.Handle(ctx, w); err == nil {
			err = werr
		}
	}
	return err
}

// peerErrorCause classifies a transaction-layer error into a fixed enum without
// passing any part of sipgo's error text through.
func peerErrorCause(kind, errText string) string {
	switch kind {
	case peerErrorKindLabels[peerErrStateless400]:
		switch {
		case strings.Contains(errText, "larger than MTU"):
			return "mtu"
		case strings.Contains(errText, "connection does not exist"):
			return "no_connection"
		default:
			return "other"
		}
	default:
		switch {
		case strings.Contains(errText, "make key failed"):
			return "make_key"
		case strings.Contains(errText, "get connection failed"):
			return "get_connection"
		default:
			return "other"
		}
	}
}

// takeWarn reports whether this failure is the one that earns a WARN, and
// how many failures were folded into the interval since the last one.
func (st *parseFailState) takeWarn() (suppressed int, ok bool) {
	now := st.now()
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.lastWarn.IsZero() && now.Sub(st.lastWarn) < parseFailWarnEvery {
		st.suppressed++
		return 0, false
	}
	n := st.suppressed
	st.lastWarn, st.suppressed = now, 0
	return n, true
}

// parseFailReason names the parse error without echoing it.
func parseFailReason(err error) string {
	switch {
	case err == nil:
		return "unknown"
	case errors.Is(err, sip.ErrParseLineNoCRLF), errors.Is(err, sip.ErrParseEOF),
		errors.Is(err, sip.ErrParseSipPartial), errors.Is(err, sip.ErrParseReadBodyIncomplete):
		return "incomplete"
	case errors.Is(err, sip.ErrMessageTooLarge):
		return "too_large"
	}
	return "malformed"
}
