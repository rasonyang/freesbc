package shield

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// banCap is the hard ceiling on distinct banned sources (an IPv6 /64 is one),
// so a unique-source flood within one shield.ban window does not grow the
// table without bound. At 64k entries a table is a few MiB.
const banCap = 65536

// sweepEvery bounds how often a full expired-entry sweep runs at the cap:
// without it, every refused unique source would pay an O(cap) scan, letting
// a sustained flood of fresh source IPs burn a core sweeping an
// already-fresh table. Refusals between sweeps are O(1); the background
// pruneLoop keeps clearing expired entries regardless.
const sweepEvery = time.Second

// Ban reasons recorded at insert. Rate limiting and REGISTER enumeration
// only drop.
const (
	BanReasonScanner  = "scanner"
	BanReasonRegister = "register"
	// BanReasonAdmission: see StrikeAdmission.
	BanReasonAdmission = "admission"
	// BanReasonMalformed: see StrikeMalformed.
	BanReasonMalformed = "malformed"
	// BanReasonConnection: see StrikeConnection.
	BanReasonConnection = "connection"
)

// Ban kinds: which of the three tables an entry lives in.
const (
	BanKindIP        = "ip"
	BanKindUDPSocket = "udp_socket"
	// BanKindUDPIP bans an IP on UDP only: its TCP, TLS, WS and WSS
	// connections and reads are unaffected (see Shield.StrikeOn).
	BanKindUDPIP = "udp_ip"
)

type banEntry struct {
	until  time.Time
	since  time.Time
	reason string
}

// banList is an in-memory ban table with lazy expiry on read. The Shield
// keeps three: sources (bucketKey) banned on every transport, UDP source
// sockets (see Shield.CheckScanner) and sources banned on UDP only (see
// Shield.StrikeOn). Separate tables mean a forged-datagram flood that fills
// the socket or UDP-only table can never keep a real scanner's IP out of the
// IP table.
type banList[K comparable] struct {
	mu    sync.Mutex
	until map[K]banEntry
	now   func() time.Time

	// lastSweep is the most recent full sweep at the cap; the zero value
	// makes the first refusal sweep.
	lastSweep time.Time

	// overflow counts ban additions refused at the cap (cumulative).
	overflow atomic.Int64
}

func newBanList() *banList[netip.Addr] { return newBanTable[netip.Addr]() }

func newBanTable[K comparable]() *banList[K] {
	return &banList[K]{until: make(map[K]banEntry), now: time.Now}
}

// ban blocks key for dur. An existing ban is extended, never shortened: the
// expiry becomes the later of the two. It reports whether the ban was
// recorded: a full table refuses a new key.
func (b *banList[K]) ban(key K, dur time.Duration, reason string) bool {
	b.mu.Lock()
	old, tracked := b.until[key]
	if !tracked && len(b.until) >= banCap {
		if b.now().Sub(b.lastSweep) >= sweepEvery {
			now := b.now()
			for k, e := range b.until {
				if !now.Before(e.until) {
					delete(b.until, k)
				}
			}
			b.lastSweep = now
		}
		if len(b.until) >= banCap {
			b.mu.Unlock()
			b.overflow.Add(1)
			return false
		}
	}
	now := b.now()
	if !tracked {
		b.until[key] = banEntry{until: now.Add(dur), since: now, reason: reason}
	} else if until := now.Add(dur); until.After(old.until) {
		// An extension keeps the original start time and reason.
		old.until = until
		b.until[key] = old
	}
	b.mu.Unlock()
	return true
}

func (b *banList[K]) overflowed() int64 { return b.overflow.Load() }

func (b *banList[K]) banned(key K) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.until[key]
	if !ok {
		return false
	}
	if !b.now().Before(e.until) { // now >= expiry
		delete(b.until, key)
		return false
	}
	return true
}

// liveCount returns the number of unexpired entries, without deleting any.
func (b *banList[K]) liveCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	n := 0
	for _, e := range b.until {
		if now.Before(e.until) {
			n++
		}
	}
	return n
}

func (b *banList[K]) prune() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for key, e := range b.until {
		if !now.Before(e.until) {
			delete(b.until, key)
		}
	}
}

type listed[K comparable] struct {
	key K
	banEntry
}

// live copies the unexpired entries out so the caller sorts and slices
// outside the lock.
func (b *banList[K]) live() []listed[K] {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	out := make([]listed[K], 0, len(b.until))
	for k, e := range b.until {
		if now.Before(e.until) {
			out = append(out, listed[K]{k, e})
		}
	}
	return out
}

// sortBans orders newest first, then by source string, so a page boundary
// is stable between calls.
func sortBans(in []BanInfo) {
	sort.Slice(in, func(i, j int) bool {
		if !in[i].Since.Equal(in[j].Since) {
			return in[i].Since.After(in[j].Since)
		}
		if in[i].Source != in[j].Source {
			return in[i].Source < in[j].Source
		}
		return in[i].Kind < in[j].Kind
	})
}

// banKeyString renders a bucketKey for display: an IPv4 address as is, an
// IPv6 key as its /64 prefix.
func banKeyString(key netip.Addr) string {
	if key.Is6() {
		return netip.PrefixFrom(key, 64).String()
	}
	return key.String()
}
