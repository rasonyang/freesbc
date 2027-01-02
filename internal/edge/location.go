package edge

import (
	fsip "github.com/freesbc/freesbc/internal/sip"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Binding is one registered contact: everything the proxy needs to deliver
// an inbound request to a client, and nothing more.
//
// It is deliberately NOT a registration record. FreeSWITCH is the
// authoritative registrar: it owns the AoR, the credentials and the expiry.
// This table exists only because an inbound request from FreeSWITCH arrives
// addressed to a contact FreeSBC invented, and something has to turn that
// back into a real client address and, for WebSocket clients, into the
// specific connection that client is on.
type Binding struct {
	// Token is the opaque identifier FreeSBC put in the Contact it
	// registered upstream. FreeSWITCH echoes it in the Request-URI of an
	// inbound request, which is how one of a user's several devices is
	// picked out.
	Token string
	// AOR is the address-of-record, "user@domain", lower-cased.
	AOR string
	// User is the AoR's user part.
	User string
	// Transport is the public transport the client registered over.
	Transport string
	// Source is the transport source address the REGISTER actually came
	// from. This, never the Contact host, is where requests are sent: it is
	// the far side of the client's NAT pinhole for UDP, and the pooled
	// connection key for a stream transport.
	Source netip.AddrPort
	// Client is the client address a same-host reverse proxy reported for
	// the connection (forwarded.go); the zero Addr when none. The per-source
	// protections count it in place of Source's address (ClientIP, HasIP).
	Client netip.Addr
	// ExpiresAt is when FreeSWITCH said the registration lapses, from the
	// 200 OK, never from the phone's request.
	ExpiresAt time.Time
	// CallID identifies the registration flow, so a refresh replaces the
	// right binding rather than creating a second one.
	CallID string
	// DigestUser is the digest username of the REGISTER credential that
	// proved this binding (Server.credentialMatches), as sent. Under
	// edge.allow_register_auth_mismatch it can differ from User. A refresh
	// that carries no matching credential leaves it as it was (Put). The
	// call-path credential check compares against it (HasDigestUser).
	DigestUser string
}

// clientKey names one registered client over one transport: the pair Put takes
// for the same client, and the transport it is reached over. The Contact is
// not part of it, because two phones of one account can send the same one. The
// zero key names nobody.
type clientKey struct{ aor, callID, transport string }

func (b *Binding) client() clientKey { return clientKey{b.AOR, b.CallID, b.Transport} }

// ClientIP is the address the per-source protections count the binding's
// source by: Client when a proxy reported one, else Source's address.
func (b *Binding) ClientIP() netip.Addr {
	if b.Client.IsValid() {
		return b.Client.Unmap()
	}
	return b.Source.Addr().Unmap()
}

// Expired reports whether the binding has lapsed as of now.
func (b *Binding) Expired(now time.Time) bool { return !now.Before(b.ExpiresAt) }

// Location is the runtime table of registration bindings.
//
// Bounded on purpose: an unauthenticated flood of REGISTERs
// that FreeSWITCH happens to accept must not be able to grow this map
// without limit. Entries are keyed by token and indexed by AoR and by
// transport source. The three maps always hold the same set of bindings:
// every insertion goes through Put and every removal through
// deleteLocked.
type Location struct {
	mu      sync.RWMutex
	byToken map[string]*Binding
	byAOR   map[string][]*Binding
	// bySource indexes bindings by Binding.Source. One source may hold
	// several bindings (a phone registering several lines over one socket), in
	// the order they were last stored.
	bySource map[netip.AddrPort][]*Binding
	// byIP counts the bindings per source IP (HasIP).
	byIP     map[netip.Addr]int
	maxTotal int
	// maxPerAOR caps how many devices one user may have registered at
	// once, so a single compromised account cannot consume the table.
	maxPerAOR int

	// onRemove, when set, is told the tokens of bindings that left the
	// table (SetOnRemove). removed collects them under mu; the mutating
	// methods hand them over only after mu is released, so the hook may
	// take its own locks without an ordering constraint.
	onRemove func(tokens []string)
	removed  []string
}

// Default table bounds. A single node targets a few thousand registrations,
// and ten devices per user is far above real usage.
const (
	defaultMaxBindings = 20000
	defaultMaxPerAOR   = 10
)

type ErrTooManyBindings struct{ Scope string }

func (e *ErrTooManyBindings) Error() string {
	return "proxy: registration table full (" + e.Scope + ")"
}

func NewLocation() *Location {
	return &Location{
		byToken:   map[string]*Binding{},
		byAOR:     map[string][]*Binding{},
		bySource:  map[netip.AddrPort][]*Binding{},
		byIP:      map[netip.Addr]int{},
		maxTotal:  defaultMaxBindings,
		maxPerAOR: defaultMaxPerAOR,
	}
}

// Put installs or refreshes a binding. A refresh is recognised by the
// (AoR, Call-ID) pair — the same client re-registering — and reuses the
// existing token, so the contact FreeSWITCH has stored stays valid across
// refreshes.
func (l *Location) Put(b Binding) (*Binding, error) {
	defer l.flushRemoved()
	l.mu.Lock()
	defer l.mu.Unlock()
	// Only THIS AoR is swept, not the whole table: a REGISTER is the hottest
	// path here, and the sweep is only needed so a lapsed binding does not
	// count against the per-AoR cap. Prune reclaims the rest.
	l.pruneAORLocked(b.AOR, time.Now())

	existing := l.byAOR[b.AOR]
	for _, e := range existing {
		if e.CallID == b.CallID {
			b.Token = e.Token
			// A refresh with no proving credential keeps the username a
			// credential already proved.
			if b.DigestUser == "" {
				b.DigestUser = e.DigestUser
			}
			// The refresh may come from a new source (the phone's NAT
			// mapping changed), so re-index under the new address.
			l.unindexSourceLocked(e)
			*e = b
			l.indexSourceLocked(e)
			return e, nil
		}
	}
	if len(existing) >= l.maxPerAOR {
		return nil, &ErrTooManyBindings{Scope: "per address-of-record"}
	}
	if len(l.byToken) >= l.maxTotal {
		return nil, &ErrTooManyBindings{Scope: "total"}
	}
	if b.Token == "" {
		b.Token = fsip.NewToken()
	}
	nb := &b
	l.byToken[nb.Token] = nb
	l.byAOR[nb.AOR] = append(l.byAOR[nb.AOR], nb)
	l.indexSourceLocked(nb)
	return nb, nil
}

// Remove drops the binding for an (AoR, Call-ID) pair — an explicit
// un-REGISTER (Expires: 0). It returns the removed binding, if any.
func (l *Location) Remove(aor, callID string) *Binding {
	defer l.flushRemoved()
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.byAOR[aor]
	for i, e := range list {
		if e.CallID == callID {
			l.deleteLocked(aor, i)
			return e
		}
	}
	return nil
}

// RemoveBySource drops every binding registered from src over transport,
// compared case-insensitively: a stream connection closing must not take a
// UDP binding that has the same IP:port. Called when a stream connection
// closes (streamConn.Close).
func (l *Location) RemoveBySource(transport string, src netip.AddrPort) int {
	defer l.flushRemoved()
	l.mu.Lock()
	defer l.mu.Unlock()
	// Copy: deleteLocked edits the index slice being walked.
	var victims []*Binding
	for _, b := range l.bySource[src] {
		if strings.EqualFold(b.Transport, transport) {
			victims = append(victims, b)
		}
	}
	for _, b := range victims {
		for i, e := range l.byAOR[b.AOR] {
			if e == b {
				l.deleteLocked(b.AOR, i)
				break
			}
		}
	}
	return len(victims)
}

// HasSource reports whether a live (unexpired) binding was registered over
// transport from exactly src. It is the edge INVITE admission check: a
// public client may place a call from the transport address its
// registration came from. transport is compared case-insensitively.
func (l *Location) HasSource(transport string, src netip.AddrPort) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	for _, b := range l.bySource[src] {
		if strings.EqualFold(b.Transport, transport) && !b.Expired(now) {
			return true
		}
	}
	return false
}

// HasDigestUser reports whether a live (unexpired) binding registered over
// transport from exactly src was proved by the digest username user. The
// comparison is credentialMatches's: case-insensitive, and an empty user
// never matches. Unlike SourceBinding it has no fallback to another binding
// of the source.
func (l *Location) HasDigestUser(transport string, src netip.AddrPort, user string) bool {
	if user == "" {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	for _, b := range l.bySource[src] {
		if strings.EqualFold(b.Transport, transport) && !b.Expired(now) &&
			b.DigestUser != "" && strings.EqualFold(b.DigestUser, user) {
			return true
		}
	}
	return false
}

// HasIP reports whether any binding (live, or expired and not yet pruned)
// was registered from ip on any port or transport.
func (l *Location) HasIP(ip netip.Addr) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.byIP[ip.Unmap()] > 0
}

// SourceBinding returns a live binding registered over transport from
// exactly src. When the source holds several, it is one whose User equals user
// (case-insensitively) if there is any, and of those the one stored last: a
// client that has left a udp address keeps its binding there until it expires,
// and the last REGISTER says who is at the address now. ok is false when the
// source holds none.
func (l *Location) SourceBinding(transport string, src netip.AddrPort, user string) (Binding, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	var latest *Binding
	// Put appends on every refresh, so the last entry was stored last.
	for _, b := range slices.Backward(l.bySource[src]) {
		if !strings.EqualFold(b.Transport, transport) || b.Expired(now) {
			continue
		}
		if user != "" && strings.EqualFold(b.User, user) {
			return *b, true
		}
		if latest == nil {
			latest = b
		}
	}
	if latest == nil {
		return Binding{}, false
	}
	return *latest, true
}

// indexSourceLocked adds b to the source index. Caller holds the lock.
func (l *Location) indexSourceLocked(b *Binding) {
	l.bySource[b.Source] = append(l.bySource[b.Source], b)
	l.byIP[b.ClientIP()]++
}

// unindexSourceLocked removes b from the source index. Caller holds the
// lock.
func (l *Location) unindexSourceLocked(b *Binding) {
	ip := b.ClientIP()
	if l.byIP[ip] <= 1 {
		delete(l.byIP, ip)
	} else {
		l.byIP[ip]--
	}
	list := l.bySource[b.Source]
	for i, e := range list {
		if e == b {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(l.bySource, b.Source)
		return
	}
	l.bySource[b.Source] = list
}

// deleteLocked removes index i of an AoR's list from every index. Caller
// holds the lock.
func (l *Location) deleteLocked(aor string, i int) {
	list := l.byAOR[aor]
	delete(l.byToken, list[i].Token)
	if l.onRemove != nil {
		l.removed = append(l.removed, list[i].Token)
	}
	l.unindexSourceLocked(list[i])
	list = append(list[:i], list[i+1:]...)
	if len(list) == 0 {
		delete(l.byAOR, aor)
		return
	}
	l.byAOR[aor] = list
}

// SetOnRemove registers f to be told the tokens of bindings that are removed.
// f runs after the table's lock is released, on the goroutine that made the
// change, so it may take locks of its own. A binding that is refreshed in
// place keeps its token and is not reported. Call it before the table is
// shared.
func (l *Location) SetOnRemove(f func(tokens []string)) {
	l.mu.Lock()
	l.onRemove = f
	l.mu.Unlock()
}

// flushRemoved hands the tokens collected by deleteLocked to the hook. It
// must run with mu NOT held (the mutating methods defer it before taking
// the lock, so it runs after their unlock).
func (l *Location) flushRemoved() {
	l.mu.Lock()
	f, tokens := l.onRemove, l.removed
	l.removed = nil
	l.mu.Unlock()
	if f != nil && len(tokens) > 0 {
		f(tokens)
	}
}

// ByToken looks up the live binding FreeSWITCH addressed.
func (l *Location) ByToken(token string) (Binding, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b, ok := l.byToken[token]
	if !ok || b.Expired(time.Now()) {
		return Binding{}, false
	}
	return *b, true
}

// SourceOf is the source of the live binding of client k. ok is false when it
// holds none, or none over k's transport.
func (l *Location) SourceOf(k clientKey) (src netip.AddrPort, ok bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	for _, b := range l.byAOR[k.aor] {
		if b.client() == k && !b.Expired(now) {
			return b.Source, true
		}
	}
	return netip.AddrPort{}, false
}

// ByAOR returns every live binding for an address-of-record.
func (l *Location) ByAOR(aor string) []Binding {
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := time.Now()
	var out []Binding
	for _, b := range l.byAOR[strings.ToLower(aor)] {
		if !b.Expired(now) {
			out = append(out, *b)
		}
	}
	return out
}

// Count is the number of bindings held, including expired ones not yet pruned.
func (l *Location) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.byToken)
}

// Prune drops expired bindings, so a client that vanishes without
// un-registering does not hold an entry past its registrar-granted lifetime.
func (l *Location) Prune() int {
	defer l.flushRemoved()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneLocked(time.Now())
}

func (l *Location) pruneLocked(now time.Time) int {
	n := 0
	for aor := range l.byAOR {
		n += l.pruneAORLocked(aor, now)
	}
	return n
}

// pruneAORLocked drops one address-of-record's expired bindings. Caller holds
// the lock.
func (l *Location) pruneAORLocked(aor string, now time.Time) int {
	n := 0
	list := l.byAOR[aor]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].Expired(now) {
			l.deleteLocked(aor, i)
			list = l.byAOR[aor]
			n++
		}
	}
	return n
}

// RegistrationInfo is the operator view of one live binding. It leaves out
// the fsbc token and the Call-ID.
type RegistrationInfo struct {
	AOR       string
	User      string
	Transport string
	Source    string // transport source "IP:port"
	Client    string // client address a same-host proxy reported, or ""
	ExpiresAt time.Time
	flow      string // the binding's Call-ID, only to order equal entries
}

// maxRegistrationPage bounds one Registrations page.
const maxRegistrationPage = 1000

// Registrations returns one page of the live bindings and the total number
// matching. A non-empty user keeps the bindings whose user part contains it,
// case-insensitively. The order is AoR, then source, then transport, then the
// registration's Call-ID, so pages are stable. limit is clamped to
// 1..maxRegistrationPage and a negative offset is 0. Matches are copied under
// the read lock; sorting and slicing happen after it. The page is never nil.
func (l *Location) Registrations(user string, limit, offset int) (page []RegistrationInfo, total int) {
	limit = min(max(limit, 1), maxRegistrationPage)
	offset = max(offset, 0)
	user = strings.ToLower(strings.TrimSpace(user))
	now := time.Now()
	l.mu.RLock()
	all := make([]RegistrationInfo, 0, len(l.byToken))
	for _, b := range l.byToken {
		if b.Expired(now) || (user != "" && !strings.Contains(strings.ToLower(b.User), user)) {
			continue
		}
		all = append(all, RegistrationInfo{AOR: b.AOR, User: b.User, Transport: b.Transport,
			Source: b.Source.String(), Client: clientString(b), ExpiresAt: b.ExpiresAt, flow: b.CallID})
	}
	l.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].AOR != all[j].AOR {
			return all[i].AOR < all[j].AOR
		}
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		if all[i].Transport != all[j].Transport {
			return all[i].Transport < all[j].Transport
		}
		return all[i].flow < all[j].flow
	})
	total = len(all)
	if offset >= total {
		return []RegistrationInfo{}, total
	}
	return append([]RegistrationInfo{}, all[offset:min(offset+limit, total)]...), total
}

func clientString(b *Binding) string {
	if b.Client.IsValid() {
		return b.Client.String()
	}
	return ""
}
