package shield

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// Verdict is Shield.Check's decision.
type Verdict int

const (
	Allow Verdict = iota
	Drop
)

// Shield is FreeSBC's front-door security plane. It is consulted on every
// inbound request on the public edge listeners; every denial is a silent
// Drop. Params (rate limits, ban) hot-reload from the config store per
// call. Bans live in process memory only.
type Shield struct {
	store      *config.Store
	log        *slog.Logger
	isCarrier  func(netip.Addr) bool             // carrier-source predicate; never nil
	vouched    func(string, netip.AddrPort) bool // socket-floor predicate; never nil (see AllowRate)
	limiter    *rateLimiter                      // per-source limit (rate_limit / carrier_rate_limit)
	bans       *banList[netip.Addr]              // bucketKey sources (connection-oriented verdicts)
	socketBans *banList[netip.AddrPort]          // UDP source sockets (see CheckFrom)
	udpBans    *banList[netip.Addr]              // bucketKey sources banned on UDP only (see StrikeOn)
	offenders  *offenderTable                    // per-source strike counters (Strike)
	aors       *aorTable                         // per-AoR REGISTER strikes (StrikeAOR)

	// Cumulative drop counters by reason, for the admin API's metrics
	// snapshot (Stats). Incremented where the drop happens (CheckFrom,
	// AllowRate, CheckScanner, DropBanned); read via Stats' atomic Load.
	dropsBanned  atomic.Int64
	dropsScanner atomic.Int64
	dropsRate    atomic.Int64

	// cached parses of the rate limit strings (re-parsed only when they change).
	rlMu    sync.Mutex
	rlStr   string
	rlOpts  config.RateLimit
	carStr  string
	carOpts config.RateLimit
	// strike thresholds by reason (strikeLimit), under rlMu.
	strikeStr  map[string]string
	strikeOpts map[string]config.StrikeLimit

	stop context.CancelFunc
	done chan struct{}
}

// New builds the Shield over store and starts a background prune loop.
// isCarrier reports whether an address is a carrier source: such sources
// are limited by shield.carrier_rate_limit instead of shield.rate_limit
// and are exempt from the scanner ban. nil means no carriers. (The edge's
// trusted private plane bypasses the shield before calling it.)
// vouched reports whether a source socket is proven (a live registration
// binding or an exact carrier address on that transport); AllowRate gives
// it a per-socket floor once its IP bucket is empty. nil means no socket is
// vouched. It is called with no shield lock held and only on a denial.
func New(store *config.Store, log *slog.Logger, isCarrier func(netip.Addr) bool, vouched func(transport string, src netip.AddrPort) bool) *Shield {
	if isCarrier == nil {
		isCarrier = func(netip.Addr) bool { return false }
	}
	if vouched == nil {
		vouched = func(string, netip.AddrPort) bool { return false }
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Shield{
		store:      store,
		log:        log,
		isCarrier:  isCarrier,
		vouched:    vouched,
		limiter:    newRateLimiter(),
		bans:       newBanList(),
		socketBans: newBanTable[netip.AddrPort](),
		udpBans:    newBanList(),
		offenders:  newOffenderTable(),
		aors:       newAORTable(),
		stop:       cancel,
		done:       make(chan struct{}),
	}
	go s.pruneLoop(ctx)
	return s
}

// Check is the per-request gate: a banned source and a
// rate-limit violation Drop; otherwise a scanner UA is dropped, and instantly
// banned when it arrived over a connection-oriented transport (see
// bannableTransport) — but only AFTER the rate limiter has had its say (the
// UA is a client-controlled "ban me" signal, so it must first burn through
// the source's rate budget like any other traffic, never skip the limiter).
// transport is the request transport ("udp"/"tcp"/"tls"/"ws"/"wss"/"";
// case-insensitive).
//
// Check knows only the source IP, so a scanner datagram is dropped without
// any ban; CheckFrom, which also knows the source port, bans the socket.
func (s *Shield) Check(src netip.Addr, userAgent string, transport string) Verdict {
	return s.CheckFrom(netip.AddrPortFrom(src, 0), userAgent, transport)
}

// socketBanMax caps how long a UDP scanner verdict bans its source socket.
// The verdict rests on one forgeable datagram, so the ban is kept short: a
// real scanner that keeps sending from the socket re-arms it, while a
// forged datagram naming a victim's socket silences that socket briefly
// and never the rest of its IP.
const socketBanMax = time.Minute

// CheckFrom is Check with the source port. A scanner verdict on UDP bans
// only the exact source socket (IP and port), for at most socketBanMax, in
// a table separate from the IP bans; a port of 0 means unknown and bans
// nothing.
func (s *Shield) CheckFrom(srcAP netip.AddrPort, userAgent string, transport string) Verdict {
	srcAP = netip.AddrPortFrom(srcAP.Addr().Unmap(), srcAP.Port())
	if s.BannedFrom(srcAP, transport) {
		s.dropsBanned.Add(1)
		return Drop
	}
	if !s.AllowRate(srcAP, transport) {
		return Drop
	}
	return s.CheckScanner(srcAP, userAgent, transport)
}

// AllowRate charges one token of src's rate-limit bucket (shield.rate_limit,
// or shield.carrier_rate_limit for a carrier source) and reports whether it
// was available. A refusal is counted as a "rate" drop. It needs no parsed
// message, so the edge read filter calls it once per datagram or frame,
// before the parser; a parsable request is then charged exactly once, there,
// and its guard calls CheckScanner instead of CheckFrom.
//
// With a per-IP limit the bucket is per source IP and per transport class
// (datagram: udp and anything unknown; stream: tcp, tls, ws, wss), so a
// forged datagram flood cannot drain the bucket a completed stream
// connection is charged to. When the IP bucket is empty and the vouched
// predicate proves the exact socket (a live binding, an exact carrier
// address), a second bucket for that socket and class, at the same rate,
// still admits it: a proven socket keeps its rate during a flood that names
// its IP, and an abuser is bounded by the IP bucket plus its floor. A global
// (per_ip: false) limit is one bucket with no class split or floor.
func (s *Shield) AllowRate(src netip.AddrPort, transport string) bool {
	return s.AllowRateFor(src.Addr(), src, transport)
}

// AllowRateFor is AllowRate for a source whose per-IP identity is not its
// socket's address: client is the address the IP bucket is keyed on (the
// client a same-host reverse proxy reported), while the carrier class and
// the per-socket floor (the vouched predicate) stay on the real socket src.
// With client equal to src.Addr() it is AllowRate.
func (s *Shield) AllowRateFor(client netip.Addr, src netip.AddrPort, transport string) bool {
	src = netip.AddrPortFrom(src.Addr().Unmap().WithZone(""), src.Port())
	client = client.Unmap().WithZone("")
	rl := s.rateLimit(s.store.Current(), s.isCarrier(src.Addr()))
	stream := bannableTransport(transport)
	ipKey := rateKey{src: netip.AddrPortFrom(bucketKey(client), 0), stream: stream}
	if s.limiter.take(ipKey, rl.Rate, rl.Interval, rl.PerIP) {
		return true
	}
	if rl.PerIP && s.vouched(transport, src) &&
		s.limiter.take(rateKey{src: src, stream: stream, socket: true}, rl.Rate, rl.Interval, true) {
		return true
	}
	if client != src.Addr() {
		s.log.Debug("shield rate-limited", "source", src, "client", client)
	} else {
		s.log.Debug("shield rate-limited", "source", src)
	}
	s.dropsRate.Add(1)
	return false
}

// CheckScanner is CheckFrom without the rate token: the ban re-check and the
// scanner (User-Agent) verdict, which need a parsed message. The caller must
// already have charged the source through AllowRate (the UA is a
// client-controlled "ban me" signal, so it must first burn through the
// source's rate budget like any other traffic, never skip the limiter).
func (s *Shield) CheckScanner(srcAP netip.AddrPort, userAgent string, transport string) Verdict {
	srcAP = netip.AddrPortFrom(srcAP.Addr().Unmap(), srcAP.Port())
	src := srcAP.Addr()
	cfg := s.store.Current()
	if s.BannedFrom(srcAP, transport) {
		s.dropsBanned.Add(1)
		return Drop
	}
	carrier := s.isCarrier(src)
	if !carrier && isScanner(userAgent) {
		s.dropsScanner.Add(1)
		if !bannableTransport(transport) {
			// A datagram's source address is forgeable: an IP ban would let
			// one spoofed packet lock a third party out, and a spoofed flood
			// fill the IP table. Ban the socket instead, briefly.
			if isUDP(transport) && srcAP.Port() != 0 {
				s.socketBans.ban(srcAP, min(cfg.Shield.Ban.Std(), socketBanMax), BanReasonScanner)
			}
			s.log.Debug("shield dropped scanner datagram", "source", srcAP, "ua", userAgent)
			return Drop
		}
		key := bucketKey(src)
		if !s.bans.ban(key, cfg.Shield.Ban.Std(), BanReasonScanner) {
			s.log.Debug("shield ban table at hard cap; scanner ban refused", "source", banKeyString(key), "address", src, "ua", userAgent)
		} else {
			s.log.Warn("shield banned scanner", "source", banKeyString(key), "address", src, "ua", userAgent)
		}
		return Drop
	}
	return Allow
}

// bannableTransport reports whether a scanner verdict on this transport may
// ban its source. Only connection-oriented transports qualify: their source
// address survived a handshake, so it is not forged. UDP, and an unknown or
// empty transport, get a drop without a ban.
func bannableTransport(transport string) bool {
	switch strings.ToLower(transport) {
	case "tcp", "tls", "ws", "wss":
		return true
	}
	return false
}

func isUDP(transport string) bool { return strings.EqualFold(transport, "udp") }

// BannedFrom reports whether the source is banned: its bucketKey (an IPv4
// address, an IPv6 /64), or on UDP its exact socket. Like Banned it counts
// nothing, so a read filter can call it. A hit on an IP table is discarded
// for a carrier source (never banned, even inside a banned /64); the miss
// path makes no carrier call.
func (s *Shield) BannedFrom(src netip.AddrPort, transport string) bool {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	key := bucketKey(src.Addr())
	if s.bans.banned(key) || (isUDP(transport) && s.udpBans.banned(key)) {
		return !s.isCarrier(src.Addr())
	}
	return isUDP(transport) && src.Port() != 0 && s.socketBans.banned(src)
}

// DropBanned is BannedFrom plus the "banned" drop count. The read filter
// rejects a banned read before parsing, so CheckFrom and CheckScanner never
// see it; without this, freesbc_shield_drops_total{reason="banned"} would
// count only requests parsed before the ban took effect. Call it once per
// read that is dropped for the ban, and BannedFrom everywhere else.
func (s *Shield) DropBanned(src netip.AddrPort, transport string) bool {
	if !s.BannedFrom(src, transport) {
		return false
	}
	s.dropsBanned.Add(1)
	return true
}

// Stats is a snapshot of shield activity for metrics.
type Stats struct {
	BannedCurrent int
	// BanAddsRejected counts ban additions refused at the ban table's hard
	// cap — an indicator that a source flood is exhausting the table.
	BanAddsRejected int64
	DropsByReason   map[string]int64
	// BansByKind is the live (unexpired) entry count of each ban table and
	// BanAddsRejectedByKind the cumulative additions each refused at its own
	// banCap, keyed by BanKindIP, BanKindUDPIP and BanKindUDPSocket. Each
	// table has its own cap, so a fill level only makes sense per table.
	BansByKind            map[string]int
	BanAddsRejectedByKind map[string]int64
}

// Stats returns a snapshot of current bans and cumulative drops by reason.
// BansByKind walks each ban table once (at most banCap entries each).
func (s *Shield) Stats() Stats {
	return Stats{
		BannedCurrent:   s.bans.size() + s.socketBans.size() + s.udpBans.size(),
		BanAddsRejected: s.bans.overflowed() + s.socketBans.overflowed() + s.udpBans.overflowed(),
		BansByKind: map[string]int{
			BanKindIP:        s.bans.liveCount(),
			BanKindUDPIP:     s.udpBans.liveCount(),
			BanKindUDPSocket: s.socketBans.liveCount(),
		},
		BanAddsRejectedByKind: map[string]int64{
			BanKindIP:        s.bans.overflowed(),
			BanKindUDPIP:     s.udpBans.overflowed(),
			BanKindUDPSocket: s.socketBans.overflowed(),
		},
		DropsByReason: map[string]int64{
			"banned":  s.dropsBanned.Load(),
			"scanner": s.dropsScanner.Load(),
			"rate":    s.dropsRate.Load(),
		},
	}
}

// Close stops the prune loop.
func (s *Shield) Close() error {
	s.stop()
	<-s.done
	return nil
}

func (s *Shield) rateLimit(cfg *config.Config, carrier bool) config.RateLimit {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	str, cached, opts := cfg.Shield.RateLimit, &s.rlStr, &s.rlOpts
	if carrier {
		str, cached, opts = cfg.Shield.CarrierRateLimit, &s.carStr, &s.carOpts
	}
	if str != *cached {
		if rl, err := config.ParseRateLimit(str); err == nil {
			*opts = rl
			*cached = str
		}
	}
	return *opts
}

func (s *Shield) pruneLoop(ctx context.Context) {
	defer close(s.done)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.limiter.prune()
			s.bans.prune()
			s.socketBans.prune()
			s.udpBans.prune()
			s.offenders.prune()
			s.aors.prune()
		}
	}
}

// BanInfo is one live ban, copied out of a ban table.
type BanInfo struct {
	// Source is the banned IPv4 address, the banned IPv6 /64 prefix (an IP
	// ban covers the source's whole /64, as the rate limiter and strike
	// counts do), or IP:port for a UDP socket ban.
	Source string
	// Kind is BanKindIP (every transport), BanKindUDPIP (the IP, UDP only)
	// or BanKindUDPSocket.
	Kind string
	// Reason is why the ban was recorded (BanReasonScanner,
	// BanReasonRegister, BanReasonAdmission, BanReasonMalformed,
	// BanReasonConnection).
	Reason string
	// Since is when the ban was first recorded; Until when it lapses.
	Since, Until time.Time
}

// maxBanPage bounds one Bans page.
const maxBanPage = 1000

// Bans returns one page of the live (unexpired) bans of all three tables,
// newest first then by source, and the total number of live bans. limit is
// clamped to 1..maxBanPage and a negative offset is 0. The tables are copied
// under their own locks; sorting and slicing happen outside them. The page
// is a non-nil slice.
func (s *Shield) Bans(limit, offset int) (page []BanInfo, total int) {
	limit = min(max(limit, 1), maxBanPage)
	offset = max(offset, 0)
	ips, socks, udps := s.bans.live(), s.socketBans.live(), s.udpBans.live()
	all := make([]BanInfo, 0, len(ips)+len(socks)+len(udps))
	for _, e := range udps {
		all = append(all, BanInfo{Source: banKeyString(e.key), Kind: BanKindUDPIP, Reason: e.reason, Since: e.since, Until: e.until})
	}
	for _, e := range ips {
		all = append(all, BanInfo{Source: banKeyString(e.key), Kind: BanKindIP, Reason: e.reason, Since: e.since, Until: e.until})
	}
	for _, e := range socks {
		all = append(all, BanInfo{Source: e.key.String(), Kind: BanKindUDPSocket, Reason: e.reason, Since: e.since, Until: e.until})
	}
	sortBans(all)
	total = len(all)
	if offset >= total {
		return []BanInfo{}, total
	}
	end := min(offset+limit, total)
	return append([]BanInfo{}, all[offset:end]...), total
}
