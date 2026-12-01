package edge

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

// A ws or wss connection whose source address is local (loopback, or an
// address assigned to an interface of this host) comes from a reverse proxy
// on the same host: no outside host can complete a TCP handshake from a local
// address. Every client behind it would otherwise share the proxy's address
// for every per-source protection, so a ban, a strike or a rate limit meant
// for one browser would hit all of them. For such a connection the client
// address is the rightmost X-Forwarded-For entry of its upgrade request that
// is not itself local (issue #364), and the per-source protections count that
// address.
//
// The connection's identity does not change: the sipgo pool, the Location
// bindings, the dialog routes, requireFlow and the per-binding subscription
// cap stay keyed on the real socket IP:port, which is one per browser.
// RemoteAddr is never substituted: X-Forwarded-For carries no port, and two
// connections sharing a pool key would cross-deliver requests.

// forwardKey names one forwarded connection: its transport and real socket.
type forwardKey struct {
	transport string
	ap        netip.AddrPort
}

// forwardTable maps a forwarded connection to its client address. It is a
// leaf: nothing is called with its lock held. n lets the hot read path skip
// the lock when nothing is forwarded.
type forwardTable struct {
	n  atomic.Int64
	mu sync.RWMutex
	m  map[forwardKey]netip.Addr
}

func newForwardTable() *forwardTable { return &forwardTable{m: map[forwardKey]netip.Addr{}} }

func (t *forwardTable) set(transport string, ap netip.AddrPort, client netip.Addr) {
	t.mu.Lock()
	t.m[forwardKey{transport, ap}] = client
	t.n.Store(int64(len(t.m)))
	t.mu.Unlock()
}

func (t *forwardTable) del(transport string, ap netip.AddrPort) {
	t.mu.Lock()
	delete(t.m, forwardKey{transport, ap})
	t.n.Store(int64(len(t.m)))
	t.mu.Unlock()
}

func (t *forwardTable) get(transport string, ap netip.AddrPort) (netip.Addr, bool) {
	if t.n.Load() == 0 {
		return netip.Addr{}, false
	}
	switch transport {
	case "ws", "wss":
	default:
		if transport = strings.ToLower(transport); transport != "ws" && transport != "wss" {
			return netip.Addr{}, false
		}
	}
	t.mu.RLock()
	c, ok := t.m[forwardKey{transport, ap}]
	t.mu.RUnlock()
	return c, ok
}

// clientIP is the address the per-source protections count src by: the
// client a same-host proxy reported for the ws/wss connection src, else src's
// own address. Carrier logic never uses it (classification stays on the real
// source).
func (s *Server) clientIP(transport string, src netip.AddrPort) netip.Addr {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if c, ok := s.fwd.get(transport, src); ok {
		return c
	}
	return src.Addr()
}

// clientAP is src with its address replaced by clientIP; the port stays the
// socket's (the shield uses it only for UDP socket bans).
func (s *Server) clientAP(transport string, src netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(s.clientIP(transport, src), src.Port())
}

// localAddrSet is the host's own addresses, snapshotted when the server is
// built, plus the loopback ranges.
type localAddrSet map[netip.Addr]struct{}

func snapshotLocalAddrs() localAddrSet {
	set := localAddrSet{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return set
	}
	for _, a := range addrs {
		p, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(p.IP); ok {
			set[ip.Unmap().WithZone("")] = struct{}{}
		}
	}
	return set
}

func (l localAddrSet) isLocal(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() {
		return true
	}
	_, ok := l[ip]
	return ok
}

// maxForwardedLines bounds how many X-Forwarded-For lines of one upgrade
// request are considered; the upgrade is capped at streamUpgradeMax anyway.
const maxForwardedLines = 32

// upgradeClientAddr returns the client address an upgrade request names in
// its X-Forwarded-For header lines (see forwardedClient). req is the raw
// request as read; only the header block is looked at.
func upgradeClientAddr(req []byte, isLocal func(netip.Addr) bool) (netip.Addr, bool) {
	var lines [maxForwardedLines][]byte
	n := 0
	rest := req
	// Skip the request line.
	if i := bytes.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[i+1:]
	} else {
		return netip.Addr{}, false
	}
	for len(rest) > 0 {
		var line []byte
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			line, rest = rest, nil
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break // end of the header block
		}
		c := bytes.IndexByte(line, ':')
		if c < 0 || !asciiEqualFold(string(bytes.TrimRight(line[:c], " \t")), "x-forwarded-for") {
			continue
		}
		if n == len(lines) {
			// More lines than considered: the rightmost entries decide, so
			// keep the last ones.
			copy(lines[:], lines[1:])
			n--
		}
		lines[n] = line[c+1:]
		n++
	}
	return forwardedClient(lines[:n], isLocal)
}

// forwardedClient walks the entries of the X-Forwarded-For header lines, in
// order joined, from the right, and returns the first that is not local. An
// entry that is not an address (unknown, _hidden, garbage) ends the walk
// with no result: the walk never skips past one to an entry further left,
// which a client could have written. The result is a valid, specified,
// non-multicast address.
func forwardedClient(lines [][]byte, isLocal func(netip.Addr) bool) (netip.Addr, bool) {
	for i := len(lines) - 1; i >= 0; i-- {
		rest := lines[i]
		for {
			var entry []byte
			last := bytes.LastIndexByte(rest, ',')
			entry = rest[last+1:]
			ip, ok := parseForwardedEntry(entry)
			if !ok {
				return netip.Addr{}, false
			}
			if !isLocal(ip) {
				if ip.IsUnspecified() || ip.IsMulticast() {
					return netip.Addr{}, false
				}
				return ip, true
			}
			if last < 0 {
				break
			}
			rest = rest[:last]
		}
	}
	return netip.Addr{}, false
}

// parseForwardedEntry parses one entry: ip, ip:port, [v6] or [v6]:port, with
// optional whitespace around it.
func parseForwardedEntry(e []byte) (netip.Addr, bool) {
	e = bytes.Trim(e, " \t")
	if len(e) == 0 || len(e) > 64 {
		return netip.Addr{}, false
	}
	host := string(e)
	switch {
	case e[0] == '[':
		end := bytes.IndexByte(e, ']')
		if end < 0 {
			return netip.Addr{}, false
		}
		tail := e[end+1:]
		if len(tail) > 0 && !validPortSuffix(tail) {
			return netip.Addr{}, false
		}
		host = string(e[1:end])
	case bytes.Count(e, []byte(":")) == 1:
		i := bytes.IndexByte(e, ':')
		if !validPortSuffix(e[i:]) {
			return netip.Addr{}, false
		}
		host = string(e[:i])
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// validPortSuffix reports whether b is ":" and 1 to 5 digits.
func validPortSuffix(b []byte) bool {
	if len(b) < 2 || len(b) > 6 || b[0] != ':' {
		return false
	}
	for _, c := range b[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// reportedClient is the client a same-host proxy reported for the ws/wss
// connection src, or the zero Addr when there is none.
func (s *Server) reportedClient(transport string, src netip.AddrPort) netip.Addr {
	c, _ := s.fwd.get(transport, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
	return c
}
