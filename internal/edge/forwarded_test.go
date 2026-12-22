package edge

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/shield"
)

// Issue #364: a ws/wss connection from a local address is a same-host reverse
// proxy, and every per-source protection counts the client it reports in
// X-Forwarded-For, while the connection's identity stays the real socket.

// xffProxy is a same-host reverse proxy: it forwards each connection to
// backend and, when xff is not empty, adds an X-Forwarded-For header to the
// WebSocket upgrade request. It returns its listen address.
func xffProxy(t *testing.T, backend, xff string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go proxyConn(c, backend, xff)
		}
	}()
	return ln.Addr().String()
}

func proxyConn(c net.Conn, backend, xff string) {
	defer c.Close()
	b, err := net.Dial("tcp", backend)
	if err != nil {
		return
	}
	defer b.Close()
	var buf []byte
	tmp := make([]byte, 2048)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			return
		}
	}
	end := bytes.Index(buf, []byte("\r\n\r\n")) + 2
	out := append([]byte{}, buf[:end]...)
	if xff != "" {
		out = append(out, "X-Forwarded-For: "+xff+"\r\n"...)
	}
	out = append(out, buf[end:]...)
	if _, err := b.Write(out); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, b); done <- struct{}{} }()
	<-done
}

// startForwardHarness is a strict ws harness (no carrier_sources, so a call
// needs a registration), with opts and a hook on the stream limits.
func startForwardHarness(t *testing.T, tune func(*streamLimits), opts ...Option) *harness {
	t.Helper()
	pubUDP := freePort(t)
	pubWS := freeTCPPort(t)
	priv := freePort(t)
	up := freePort(t)
	mediaBase := nextMediaBase(t)
	h := newHarness(t, harnessYAML(t, []string{fmt.Sprintf("127.0.0.1:%d", up)}, pubUDP, pubWS, 0, mediaBase, ""), priv, opts...)
	h.upstream = fmt.Sprintf("127.0.0.1:%d", up)
	h.fs = startFakeSwitch(t, h.upstream)
	if tune != nil {
		tune(&h.srv.streamLim)
	}
	h.run()
	return h
}

func bannedIP(h *harness, ip string) bool {
	return h.srv.currentShield().BannedFrom(netip.AddrPortFrom(netip.MustParseAddr(ip), 0), "")
}

// failedAttempts drives challenge-and-guess cycles for user from c until the
// source is banned or n cycles ran; it reports whether the ban took.
func failedAttempts(t *testing.T, h *harness, c *client, dest, user string, n int, banned func() bool) bool {
	t.Helper()
	for i := 0; i < n && !banned(); i++ {
		if res := c.do(t, c.buildRegister(user, "example.com", 600, ""), dest); res.StatusCode != 401 {
			t.Fatalf("challenge %d: got %d, want 401", i, res.StatusCode)
		}
		c.do(t, c.buildRegister(user, "example.com", 600, digest(user, "abc123nonce", fmt.Sprintf("guess%d", i))), dest)
	}
	return banned()
}

const goodAuth = `Digest username="%s", realm="example.com", nonce="abc123nonce", uri="sip:example.com", response="deadbeefdeadbeefdeadbeefdeadbeef", algorithm=MD5`

func register(t *testing.T, c *client, dest, user string) *sip.Response {
	t.Helper()
	return c.do(t, c.buildRegister(user, "example.com", 600, fmt.Sprintf(goodAuth, user)), dest)
}

// Two browsers behind one local proxy: the one that keeps failing is banned
// by its reported address, the proxy's own address and the other browser are
// untouched, and the other browser registers, refreshes and calls
// throughout.
func TestForwardedClientBanNamesClientOnly(t *testing.T) {
	h := startForwardHarness(t, nil)
	setRegisterBan(h, "3/10m")
	const addrA, addrB = "198.51.100.10", "198.51.100.20"
	proxyA := xffProxy(t, h.publicWS, addrA)
	proxyB := xffProxy(t, h.publicWS, addrB)

	b := newWSClient(t)
	if res := register(t, b, proxyB, "1002"); res.StatusCode != 200 {
		t.Fatalf("B register: %d", res.StatusCode)
	}
	bind, ok := h.binding("1002@example.com")
	if !ok {
		t.Fatal("B has no binding")
	}
	if bind.Client != netip.MustParseAddr(addrB) || bind.Source.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("binding identity: source %v client %v", bind.Source, bind.Client)
	}
	regs, _ := h.srv.Registrations("", 10, 0)
	if len(regs) != 1 || regs[0].Client != addrB {
		t.Fatalf("registration view: %+v", regs)
	}

	h.fs.mu.Lock()
	h.fs.authStatus = 401
	h.fs.authUsers = map[string]bool{"1001": true}
	h.fs.mu.Unlock()

	a := newWSClient(t)
	if !failedAttempts(t, h, a, proxyA, "1001", 10, func() bool { return bannedIP(h, addrA) }) {
		t.Fatal("A was not banned by its reported address")
	}
	if bannedIP(h, "127.0.0.1") || bannedIP(h, addrB) {
		t.Fatal("the proxy's address or B was banned for A's failures")
	}
	page, _, _ := h.srv.Bans(10, 0)
	if len(page) != 1 || page[0].Source != addrA || page[0].Reason != shield.BanReasonRegister {
		t.Fatalf("bans = %+v", page)
	}

	// B refreshes on its connection and registers on a new one, and calls.
	if res := register(t, b, proxyB, "1002"); res.StatusCode != 200 {
		t.Fatalf("B refresh after A's ban: %d", res.StatusCode)
	}
	b2 := newWSClient(t)
	if res := register(t, b2, proxyB, "1003"); res.StatusCode != 200 {
		t.Fatalf("B new connection after A's ban: %d", res.StatusCode)
	}
	res := b.do(t, b.buildInvite("1002", "2002", "example.com", browserOfferSDP(51234)), proxyB)
	if res.StatusCode != 200 {
		t.Fatalf("B call: got %d", res.StatusCode)
	}

	// A's new connection is refused at accept, and leaves nothing counted.
	c := dialRaw(t, "ws", proxyA)
	if _, err := io.WriteString(c, wsUpgradeRequest); err != nil {
		t.Fatal(err)
	}
	c.expectClosed(t, 3*time.Second, "banned forwarded client")
	// Only A's first connection, which stays until it next reads or closes,
	// is still counted; the refused one released its slot.
	aKey := netip.MustParseAddr(addrA)
	waitFor(t, 3*time.Second, "the refused connection's slot released", func() bool {
		return h.srv.streams.perSource(aKey) == 1
	})
	_ = a.ua.Close()
	waitFor(t, 3*time.Second, "A's connection slots released", func() bool {
		return h.srv.streams.perSource(aKey) == 0
	})
}

const wsUpgradeRequest = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
	"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n"

// A source that is not local gains nothing from the header: it is counted by
// its socket address.
func TestForwardedHeaderIgnoredFromNonLocalSource(t *testing.T) {
	h := startForwardHarness(t, nil, withLocalAddrs(func(netip.Addr) bool { return false }))
	setRegisterBan(h, "3/10m")
	setAuthStatus(h, 401)
	proxy := xffProxy(t, h.publicWS, "198.51.100.10")
	a := newWSClient(t)
	if !failedAttempts(t, h, a, proxy, "1001", 10, func() bool { return bannedIP(h, "127.0.0.1") }) {
		t.Fatal("the socket address was not banned")
	}
	if bannedIP(h, "198.51.100.10") {
		t.Fatal("a non-local source named a client address")
	}
	if n := h.srv.streams.perSource(netip.MustParseAddr("198.51.100.10")); n != 0 {
		t.Fatalf("connection counted under the header's address: %d", n)
	}
}

// A local source with no header, or with nothing but local entries, is
// counted by its socket address, as before.
func TestForwardedLocalSourceWithoutUsableHeader(t *testing.T) {
	for _, tc := range []struct{ name, xff string }{
		{"no header", ""},
		{"only local entries", "127.0.0.7, ::1"},
		{"garbage", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startForwardHarness(t, nil)
			setRegisterBan(h, "3/10m")
			setAuthStatus(h, 401)
			dest := h.publicWS
			if tc.xff != "" {
				dest = xffProxy(t, h.publicWS, tc.xff)
			}
			a := newWSClient(t)
			if !failedAttempts(t, h, a, dest, "1001", 10, func() bool { return bannedIP(h, "127.0.0.1") }) {
				t.Fatal("the socket address was not banned")
			}
		})
	}
}

// Forwarded connections are counted under the client address and released on
// close, including every refusal after the upgrade was read.
func TestForwardedConnectionAccounting(t *testing.T) {
	h := startForwardHarness(t, func(l *streamLimits) { l.maxPerIP = 2 })
	proxyC := xffProxy(t, h.publicWS, "198.51.100.40")
	proxyD := xffProxy(t, h.publicWS, "198.51.100.41")
	cAddr := netip.MustParseAddr("198.51.100.40")
	dAddr := netip.MustParseAddr("198.51.100.41")
	upgraded := func(c *rawConn) bool {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := c.br.ReadString('\n')
		return err == nil && strings.Contains(line, "101")
	}
	var conns []*rawConn
	for i := 0; i < 2; i++ {
		c := dialRaw(t, "ws", proxyC)
		_, _ = io.WriteString(c, wsUpgradeRequest)
		if !upgraded(c) {
			t.Fatalf("connection %d of C refused", i)
		}
		conns = append(conns, c)
	}
	// The third connection of the same client is over the cap, whatever
	// socket it comes from; another client behind the same proxy is not.
	c3 := dialRaw(t, "ws", proxyC)
	_, _ = io.WriteString(c3, wsUpgradeRequest)
	c3.expectClosed(t, 3*time.Second, "third connection of one client")
	d := dialRaw(t, "ws", proxyD)
	_, _ = io.WriteString(d, wsUpgradeRequest)
	if !upgraded(d) {
		t.Fatal("another client behind the same proxy was refused")
	}
	waitFor(t, 3*time.Second, "slot counts", func() bool {
		return h.srv.streams.perSource(cAddr) == 2 && h.srv.streams.perSource(dAddr) == 1 &&
			h.srv.streams.perSource(netip.MustParseAddr("127.0.0.1")) == 0 && h.srv.streams.open() == 3
	})
	if n := h.srv.fwd.n.Load(); n != 3 {
		t.Fatalf("forward table has %d entries, want 3", n)
	}

	for _, c := range append(conns, d) {
		_ = c.Close()
	}
	waitFor(t, 3*time.Second, "everything released", func() bool {
		return h.srv.streams.open() == 0 && h.srv.streams.perSource(cAddr) == 0 &&
			h.srv.streams.perSource(dAddr) == 0 && h.srv.fwd.n.Load() == 0
	})
	h.srv.streams.mu.Lock()
	left := len(h.srv.streams.perIP)
	h.srv.streams.mu.Unlock()
	if left != 0 {
		t.Fatalf("perIP leaked %d keys", left)
	}
}

func TestParseForwardedClient(t *testing.T) {
	local := func(ip netip.Addr) bool { return ip.IsLoopback() || ip == netip.MustParseAddr("192.0.2.5") }
	cases := []struct {
		name  string
		lines []string
		want  string // "" = no usable header
	}{
		{"single", []string{"198.51.100.7"}, "198.51.100.7"},
		{"ows", []string{"  198.51.100.7 \t"}, "198.51.100.7"},
		{"rightmost wins", []string{"203.0.113.1, 198.51.100.7"}, "198.51.100.7"},
		{"local entries skipped", []string{"203.0.113.1, 198.51.100.7, 192.0.2.5, 127.0.0.1"}, "198.51.100.7"},
		{"port", []string{"198.51.100.7:4711"}, "198.51.100.7"},
		{"bracketed v6", []string{"[2001:db8::7]"}, "2001:db8::7"},
		{"bracketed v6 port", []string{"[2001:db8::7]:443"}, "2001:db8::7"},
		{"bare v6", []string{"2001:db8::7"}, "2001:db8::7"},
		{"mapped v4", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},
		{"two lines joined in order", []string{"203.0.113.1", "198.51.100.7"}, "198.51.100.7"},
		{"last line all local falls back to earlier line", []string{"198.51.100.7", "127.0.0.1"}, "198.51.100.7"},
		{"garbage on the right ends the walk", []string{"198.51.100.7, unknown"}, ""},
		{"garbage between does not get skipped", []string{"203.0.113.1, _hidden, 127.0.0.1"}, ""},
		{"all local", []string{"127.0.0.1, ::1"}, ""},
		{"empty", []string{""}, ""},
		{"empty entry", []string{"198.51.100.7, "}, ""},
		{"unspecified", []string{"0.0.0.0"}, ""},
		{"multicast", []string{"224.0.0.1"}, ""},
		{"bad port", []string{"198.51.100.7:99999999"}, ""},
		{"zone", []string{"fe80::1%eth0"}, ""},
		{"unclosed bracket", []string{"[2001:db8::7"}, ""},
		{"no lines", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lines [][]byte
			for _, l := range tc.lines {
				lines = append(lines, []byte(l))
			}
			got, ok := forwardedClient(lines, local)
			if tc.want == "" {
				if ok {
					t.Fatalf("got %v, want none", got)
				}
				return
			}
			if !ok || got != netip.MustParseAddr(tc.want) {
				t.Fatalf("got %v %v, want %s", got, ok, tc.want)
			}
		})
	}
}

func TestUpgradeClientAddr(t *testing.T) {
	local := func(ip netip.Addr) bool { return ip.IsLoopback() }
	req := func(headers ...string) []byte {
		return []byte("GET / HTTP/1.1\r\nHost: x\r\n" + strings.Join(headers, "\r\n") + "\r\n\r\n")
	}
	cases := []struct {
		name string
		req  []byte
		want string
	}{
		{"plain", req("X-Forwarded-For: 198.51.100.7"), "198.51.100.7"},
		{"case-insensitive name", req("x-FORWARDED-for: 198.51.100.7"), "198.51.100.7"},
		{"space before colon", req("X-Forwarded-For : 198.51.100.7"), "198.51.100.7"},
		{"repeated lines", req("X-Forwarded-For: 203.0.113.1", "Upgrade: websocket", "X-Forwarded-For: 198.51.100.7"), "198.51.100.7"},
		{"bare LF", []byte("GET / HTTP/1.1\nX-Forwarded-For: 198.51.100.7\n\n"), "198.51.100.7"},
		{"other header named alike", req("X-Forwarded-For-Extra: 198.51.100.7"), ""},
		{"after the header block", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n"), ""},
		{"none", req("Upgrade: websocket"), ""},
		{"no request line end", []byte("GET"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := upgradeClientAddr(tc.req, local)
			if tc.want == "" {
				if ok {
					t.Fatalf("got %v, want none", got)
				}
				return
			}
			if !ok || got != netip.MustParseAddr(tc.want) {
				t.Fatalf("got %v %v, want %s", got, ok, tc.want)
			}
		})
	}
	// More lines than the parser keeps: the last ones decide.
	var hs []string
	for i := 0; i < maxForwardedLines+5; i++ {
		hs = append(hs, fmt.Sprintf("X-Forwarded-For: 203.0.113.%d", i+1))
	}
	got, ok := upgradeClientAddr(req(hs...), local)
	if !ok || got != netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", maxForwardedLines+5)) {
		t.Fatalf("many lines: %v %v", got, ok)
	}
}

func FuzzForwardedClient(f *testing.F) {
	for _, s := range []string{
		"X-Forwarded-For: 198.51.100.7\r\n\r\n",
		"Host: x\r\nX-Forwarded-For: [2001:db8::1]:80, 127.0.0.1\r\n\r\n",
		"X-Forwarded-For: ,,,\r\nx-forwarded-for: ::ffff:1.2.3.4%z\r\n\r\n",
		"X-Forwarded-For:",
		"",
	} {
		f.Add([]byte("GET / HTTP/1.1\r\n" + s))
	}
	local := func(ip netip.Addr) bool { return ip.IsLoopback() || ip.IsPrivate() }
	f.Fuzz(func(t *testing.T, req []byte) {
		got, ok := upgradeClientAddr(req, local)
		if !ok {
			return
		}
		if !got.IsValid() || got.IsUnspecified() || got.IsMulticast() || local(got) || got.Zone() != "" || got.Is4In6() {
			t.Fatalf("unusable result %v from %q", got, req)
		}
	})
}

func TestLocalAddrSet(t *testing.T) {
	set := localAddrSet{netip.MustParseAddr("192.0.2.5"): {}}
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "127.9.9.9": true, "::1": true, "::ffff:127.0.0.1": true,
		"192.0.2.5": true, "192.0.2.6": false, "198.51.100.7": false,
	} {
		if got := set.isLocal(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isLocal(%s) = %v, want %v", ip, got, want)
		}
	}
}
