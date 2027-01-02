package media

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Seed policy tests (issue #290). Ports 20400-20499 belong to this file.

// TestPinnedSeedPrivateSDPNeedsNoAlias is the pin without the 127.0.0.2
// alias: the client sits on 127.0.0.1 and its SDP names private addresses.
func TestPinnedSeedPrivateSDPNeedsNoAlias(t *testing.T) {
	client := auditUDP(t, "127.0.0.1")
	fs := auditUDP(t, "127.0.0.1")
	port := client.LocalAddr().(*net.UDPAddr).Port
	pool := newAuditPool("seed", 20480, 20489, "127.0.0.1")
	pool.loopback.Store(true)
	s, err := AllocateAcross(pool.PlanePool, pool.PlanePool, SessionConfig{Latch: [2]LatchMode{LatchLoose, LatchStrict}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetSignallingSource(SideA, netip.MustParseAddr("127.0.0.1"))
	s.PinSeedToSignallingSource(SideA, true)
	s.SetRemote(SideA, netip.AddrPortFrom(netip.MustParseAddr("10.77.0.10"), uint16(port)))
	s.SetRTCPRemote(SideA, netip.AddrPortFrom(netip.MustParseAddr("10.77.0.10"), uint16(port+1)))
	s.SetRemote(SideB, auditAddrPort(fs))
	s.Start()
	if got, want := s.rtp[SideA].dest(), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)); got != want {
		t.Fatalf("rtp dest = %v, want %v", got, want)
	}
	if got, want := s.rtcp[SideA].dest(), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port+1)); got != want {
		t.Fatalf("rtcp dest = %v, want %v", got, want)
	}
	if _, err := fs.WriteToUDP(rtpWith("early-media"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.RTPPort(SideB)}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := client.ReadFromUDP(buf); err != nil || rtpPayload(buf[:n]) != "early-media" {
		t.Fatalf("client heard %q, %v", buf[:n], err)
	}
}

// TestPinnedSeedSendsOnlyToSignallingSource: a client side pinned to its
// signalling source sends early media to that IP at the SDP port, never to
// the address its SDP names (the private LAN, or another host). The client
// stands on 127.0.0.2; the decoy shares its port on 127.0.0.1.
func TestPinnedSeedSendsOnlyToSignallingSource(t *testing.T) {
	client := auditUDP(t, "127.0.0.2") // skips when the alias is missing
	port := client.LocalAddr().(*net.UDPAddr).Port
	decoy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:%d: %v", port, err)
	}
	defer decoy.Close()
	fs := auditUDP(t, "127.0.0.1")

	for i, sdpIP := range []string{"10.77.0.10", "192.168.1.5", "172.16.4.4", "127.0.0.1"} {
		t.Run(sdpIP, func(t *testing.T) {
			pool := newAuditPool("seed", 20400+i*10, 20409+i*10, "127.0.0.1")
			pool.loopback.Store(true)
			s, err := AllocateAcross(pool.PlanePool, pool.PlanePool, SessionConfig{Latch: [2]LatchMode{LatchLoose, LatchStrict}, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.SetSignallingSource(SideA, netip.MustParseAddr("127.0.0.2"))
			s.PinSeedToSignallingSource(SideA, true)
			s.SetRemote(SideA, netip.AddrPortFrom(netip.MustParseAddr(sdpIP), uint16(port)))
			s.SetRemote(SideB, auditAddrPort(fs))
			s.Start()

			priv := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.RTPPort(SideB)}
			if _, err := fs.WriteToUDP(rtpWith("early-media"), priv); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1500)
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			n, _, err := client.ReadFromUDP(buf)
			if err != nil || rtpPayload(buf[:n]) != "early-media" {
				t.Fatalf("signalling source heard %q, %v; want the early media", buf[:n], err)
			}
			_ = decoy.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, _, err := decoy.ReadFromUDP(buf); err == nil {
				t.Fatalf("SDP address heard %q; the pin must never send there", buf[:n])
			}
		})
	}
}

func TestPinnedSeedWithoutSignallingSourceSendsNothing(t *testing.T) {
	l := &latch{pinSeed: true, allowLoopback: true}
	l.seed(netip.MustParseAddrPort("203.0.113.9:4000"))
	if l.dst.IsValid() {
		t.Fatalf("dst = %v, want none before the signalling source is known", l.dst)
	}
	if l.expected != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("expected = %v, the source check must still be armed", l.expected)
	}
	// Learning the source later starts the seeded-but-unsent side sending
	// to it at the SDP port; a fresh seed then uses it too, and an SDP IP
	// equal to it changes nothing.
	l.setSignallingSource(netip.MustParseAddr("198.51.100.7"))
	if want := netip.MustParseAddrPort("198.51.100.7:4000"); l.dst != want {
		t.Fatalf("dst = %v after the source arrived, want %v", l.dst, want)
	}
	l.seed(netip.MustParseAddrPort("10.0.0.1:4000"))
	if want := netip.MustParseAddrPort("198.51.100.7:4000"); l.dst != want {
		t.Fatalf("dst = %v, want %v", l.dst, want)
	}
	l.seed(netip.MustParseAddrPort("198.51.100.7:4002"))
	if want := netip.MustParseAddrPort("198.51.100.7:4002"); l.dst != want {
		t.Fatalf("dst = %v, want %v", l.dst, want)
	}
	// A later fork's source moves an unlatched pinned destination.
	l.setSignallingSource(netip.MustParseAddr("198.51.100.8"))
	if want := netip.MustParseAddrPort("198.51.100.8:4002"); l.dst != want {
		t.Fatalf("dst = %v after a new source, want %v", l.dst, want)
	}
}

// movedLatches is a pinned client's RTP and RTCP latch, seeded with sdp and
// signalled from oldIP, on a clock the test moves.
func movedLatches(sdp netip.AddrPort, now *time.Time) map[string]*latch {
	rtp, rtcp := newLatchPair(LatchLoose, false, DestPolicy{})
	ls := map[string]*latch{"rtp": rtp, "rtcp": rtcp}
	for _, l := range ls {
		l.now = func() time.Time { return *now }
		l.setPinSeed(true)
		l.setSignallingSource(oldIP)
		l.seed(sdp)
	}
	return ls
}

var oldIP, newIP = netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.44")

// Issue #590: the signalling of a client with a latched stream moves to
// another IP. The stream keeps its latch and destination until it has been
// silent for LatchFallback; then RTP from the new IP takes both, whichever
// address the SDP named. No other IP can.
func TestSignallingSourceMovesLatchedStream(t *testing.T) {
	stranger, oldNAT, fresh := fbAddr("203.0.113.66:9999"), fbAddr("198.51.100.7:31000"), fbAddr("192.0.2.44:52000")
	for _, tc := range []struct {
		name      string
		sdp, from netip.AddrPort // the SDP address, and the source latched before the move
		oldNamed  bool           // the SDP still vouches for the old IP
	}{
		{"private SDP", fbAddr("192.168.1.20:4000"), oldNAT, false},
		{"old public IP in the SDP", fbAddr("198.51.100.7:4000"), fbAddr("198.51.100.7:4000"), true},
		{"old public IP in the SDP, port rewritten", fbAddr("198.51.100.7:4000"), oldNAT, true},
	} {
		start := time.Unix(1000, 0)
		now := start
		for kind, l := range movedLatches(tc.sdp, &now) {
			t.Run(tc.name+" "+kind, func(t *testing.T) {
				now = start
				if !l.acceptFrom(tc.from) {
					t.Fatal("the client never latched")
				}
				before := l.dest()
				l.setSignallingSource(newIP)
				if got := l.dest(); got != before {
					t.Fatalf("the move alone sends to %v, want %v as before", got, before)
				}
				for range 100 { // 2 s, the old stream still arriving
					now = now.Add(20 * time.Millisecond)
					if !l.acceptFrom(tc.from) || l.permitsFrom(fresh) || l.acceptFrom(fresh) {
						t.Fatal("a stream still arriving from the old IP must keep the latch")
					}
				}
				now = now.Add(LatchFallback)
				if l.permitsFrom(stranger) || l.earnFrom(stranger) {
					t.Fatal("a third IP took the silent latch")
				}
				if !l.permitsFrom(fresh) || !l.acceptFrom(fresh) {
					t.Fatal("the new IP must take the silent latch with its first packet")
				}
				if got := l.dest(); got != fresh {
					t.Fatalf("media goes to %v, want %v, where the client's comes from", got, fresh)
				}
				if l.permitsFrom(stranger) || l.earnFrom(stranger) {
					t.Fatal("a third IP took the live latch")
				}
				now = now.Add(LatchFallback)
				if got := l.permitsFrom(oldNAT); got != tc.oldNamed {
					t.Fatalf("old IP accepted after the move = %v, want %v", got, tc.oldNamed)
				}
			})
		}
	}
}

// With nothing latched the destination moves at once, and the old IP has to
// earn the latch like any other.
func TestSignallingSourceMovesUnlatchedStream(t *testing.T) {
	for _, sdp := range []string{"192.168.1.20:4000", "198.51.100.7:4000"} {
		now := time.Unix(1000, 0)
		for kind, l := range movedLatches(fbAddr(sdp), &now) {
			port := l.signalled.Port()
			l.setSignallingSource(newIP)
			if got, want := l.dest(), netip.AddrPortFrom(newIP, port); got != want {
				t.Errorf("%s %s: media goes to %v, want %v", sdp, kind, got, want)
			}
		}
	}
	now := time.Unix(1000, 0)
	l := movedLatches(fbAddr("192.168.1.20:4000"), &now)["rtp"]
	l.setSignallingSource(newIP)
	if l.acceptFrom(netip.AddrPortFrom(oldIP, 31000)) {
		t.Error("the old IP skipped probation after the move")
	}
}

// The latch state around a move: a client that comes back to its first IP, a
// destination held at the SDP address, and media that moved before the SIP.
func TestSignallingSourceMoveLatchState(t *testing.T) {
	sdp, nat := fbAddr("198.51.100.7:4000"), fbAddr("198.51.100.7:31000")
	fresh := fbAddr("192.0.2.44:52000")
	now := time.Unix(1000, 0)

	l := movedLatches(sdp, &now)["rtp"]
	l.acceptFrom(sdp)
	l.setSignallingSource(newIP)
	now = now.Add(LatchFallback)
	l.acceptFrom(fresh)
	l.setSignallingSource(oldIP)
	if got := l.dest(); got != fresh {
		t.Fatalf("back at the first IP: the registration alone sends to %v, want %v", got, fresh)
	}
	now = now.Add(LatchFallback)
	if !l.acceptFrom(nat) {
		t.Fatal("back at the first IP: not accepted")
	}
	now = now.Add(LearnDelay)
	if got := l.dest(); got != nat {
		t.Fatalf("back at the first IP behind another port: media goes to %v, want %v", got, nat)
	}

	l = movedLatches(sdp, &now)["rtp"]
	l.acceptFrom(sdp)
	now = now.Add(LatchFallback)
	l.acceptFrom(nat) // falls back: media stays at the SDP address
	l.setSignallingSource(newIP)
	now = now.Add(LearnDelay)
	if got := l.dest(); got != sdp {
		t.Fatalf("the registration alone moved the destination to %v, want %v", got, sdp)
	}

	l = movedLatches(fbAddr("192.168.1.20:4000"), &now)["rtp"]
	if !l.earnFrom(fresh) {
		t.Fatal("the new IP must earn an empty latch")
	}
	l.setSignallingSource(newIP)
	if l.acceptFrom(fbAddr("192.0.2.44:52002")) {
		t.Fatal("another port of the new IP took the live stream")
	}

	// The same with the old public IP in the SDP: nothing goes there any more,
	// neither after the registration nor after a port change at the new IP.
	l = movedLatches(sdp, &now)["rtp"]
	if !l.earnFrom(fresh) {
		t.Fatal("the new IP must earn an empty latch")
	}
	l.setSignallingSource(newIP)
	if got := l.dest(); got != fresh {
		t.Fatalf("media before the SIP: after the registration media goes to %v, want %v", got, fresh)
	}
	now = now.Add(LatchFallback)
	remapped := fbAddr("192.0.2.44:52002")
	if !l.acceptFrom(remapped) {
		t.Fatal("media before the SIP: the new port was not accepted")
	}
	if got := l.dest(); got != remapped {
		t.Fatalf("media before the SIP: after a port change media goes to %v, want %v", got, remapped)
	}
}

func TestCarrierDestPolicy(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("172.31.0.9"), netip.MustParseAddr("10.77.0.2")}
	prod := DestPolicy{Restrict: true, Own: own}
	lab := DestPolicy{Restrict: true, AllowPrivate: true, Own: own}
	cases := []struct {
		ip           string
		prod, lab    bool // true = seeded
		allowLoopbck bool
	}{
		{"198.51.100.20", true, true, false}, // public media IP, unlike the signalling IP
		{"2001:db8::5", true, true, false},
		{"10.77.0.10", false, true, false},
		{"192.168.1.5", false, true, false},
		{"172.16.4.4", false, true, false},
		{"172.31.255.1", false, true, false},
		{"fd00::1", false, true, false}, // ULA
		{"100.64.0.1", false, true, false},
		{"100.127.255.254", false, true, false},
		{"100.128.0.1", true, true, false}, // just outside CGNAT
		{"::ffff:10.1.1.1", false, true, false},
		{"127.0.0.1", false, false, false}, // loopback: the pool rule
		{"127.0.0.1", true, true, true},
		{"169.254.1.1", false, false, false},
		{"0.0.0.0", false, false, false},
		{"224.0.0.1", false, false, false},
		{"255.255.255.255", false, false, false},
		{"203.0.113.7", false, false, false}, // public.ip: refused in production; a public own address is no lab class
	}
	for _, c := range cases {
		for _, pol := range []struct {
			name string
			p    DestPolicy
			want bool
		}{{"prod", prod, c.prod}, {"lab", lab, c.lab}} {
			name := fmt.Sprintf("%s/%s/loop=%v", pol.name, c.ip, c.allowLoopbck)
			t.Run(name, func(t *testing.T) {
				l := &latch{policy: pol.p, allowLoopback: c.allowLoopbck}
				l.seed(netip.AddrPortFrom(netip.MustParseAddr(c.ip), 4000))
				got := l.dst.IsValid()
				if got != pol.want {
					t.Fatalf("seeded = %v, want %v (dst %v)", got, pol.want, l.dst)
				}
				// The source check is armed even when the send is refused.
				if ip := netip.MustParseAddr(c.ip).Unmap(); unicastMediaAddr(ip) && l.expected != ip {
					t.Fatalf("expected = %v, want %v", l.expected, ip)
				}
			})
		}
	}
	// A lab whose own addresses are all private class: they pass.
	labOwn := DestPolicy{Restrict: true, AllowPrivate: true, Own: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	if labOwn.refuses(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("a private own address must pass in a lab")
	}
	// The zero policy (the private plane) refuses nothing.
	if (DestPolicy{}).refuses(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("the zero policy must refuse nothing")
	}
}
