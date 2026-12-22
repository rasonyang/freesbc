package media

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPool builds a pool over [minPort, maxPort] bound to every interface.
func testPool(minPort, maxPort int) *PlanePool {
	return NewPlanePool("test", func() PlaneParams {
		// The suites run every peer on loopback: a lab, so allow it.
		return PlaneParams{MinPort: uint16(minPort), MaxPort: uint16(maxPort), Timeout: 5 * time.Minute, AllowLoopback: true}
	})
}

func TestPoolAllocateReleaseCycle(t *testing.T) {
	p := testPool(22000, 22007) // room for 4 pairs
	var pairs []*portPair
	for i := 0; i < 4; i++ {
		pair, err := p.allocatePair()
		if err != nil {
			t.Fatalf("pair %d: %v", i, err)
		}
		if pair.RTPPort()%2 != 0 {
			t.Errorf("RTP port %d not even", pair.RTPPort())
		}
		pairs = append(pairs, pair)
	}
	if _, err := p.allocatePair(); !errors.Is(err, ErrPortsExhausted) {
		t.Fatalf("want ErrPortsExhausted, got %v", err)
	}
	pairs[0].Close()
	p.release(pairs[0].RTPPort())
	pair, err := p.allocatePair()
	if err != nil {
		t.Fatalf("re-allocate after release: %v", err)
	}
	pair.Close()
	for _, pp := range pairs[1:] {
		pp.Close()
	}
}

func TestPoolSkipsForeignBoundPort(t *testing.T) {
	// Occupy the first RTP port outside the pool; allocation must skip it.
	held, err := net.ListenUDP("udp", &net.UDPAddr{Port: 22100})
	if err != nil {
		t.Skipf("cannot bind fixture port: %v", err)
	}
	defer held.Close()
	p := testPool(22100, 22103)
	pair, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	defer pair.Close()
	if got := pair.RTPPort(); got != 22102 {
		t.Errorf("got port %d, want 22102 (22100 is occupied)", got)
	}
}

func TestPoolStats(t *testing.T) {
	p := testPool(23000, 23007) // 8 ports → 4 pairs
	inUse, total := p.Stats()
	if inUse != 0 || total != 4 {
		t.Fatalf("empty pool: inUse=%d total=%d, want 0/4", inUse, total)
	}
	pair, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	defer pair.Close()
	inUse, total = p.Stats()
	if inUse != 1 || total != 4 {
		t.Fatalf("after 1 alloc: inUse=%d total=%d, want 1/4", inUse, total)
	}
}

func TestPoolConcurrentAllocate(t *testing.T) {
	p := testPool(22200, 22263) // 32 pairs
	var wg sync.WaitGroup
	got := make(chan *portPair, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pair, err := p.allocatePair(); err == nil {
				got <- pair
			}
		}()
	}
	wg.Wait()
	close(got)
	seen := map[int]bool{}
	n := 0
	for pair := range got {
		n++
		if seen[pair.RTPPort()] {
			t.Errorf("port %d allocated twice", pair.RTPPort())
		}
		seen[pair.RTPPort()] = true
		pair.Close()
	}
	if n != 32 {
		t.Errorf("allocated %d pairs, want 32", n)
	}
}

// TestPoolBindsRTPBindIP proves the media sockets bind to rtp.bind_ip, not
// the wildcard: a NAT/VPN deployment binds media privately (e.g. the VPN
// address) while the SDP advertises the public rtp.advertised_ip — the
// signaling side handles that split (Server.mediaIP); the pool only owns
// the bind plane.
func TestPoolBindsRTPBindIP(t *testing.T) {
	bind := netip.MustParseAddr("127.0.0.1")
	p := NewPlanePool("test", func() PlaneParams {
		return PlaneParams{MinPort: 22300, MaxPort: 22303, BindIP: bind, Timeout: 5 * time.Minute}
	})
	pair, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	defer pair.Close()
	for name, c := range map[string]*net.UDPConn{"RTP": pair.RTP, "RTCP": pair.RTCP} {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		if ip == nil || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Errorf("%s socket bound to %v, want 127.0.0.1 (rtp.bind_ip)", name, ip)
		}
	}

	// A hot-reloaded empty bind address applies to the NEXT allocation:
	// bind all interfaces again (wildcard), without disturbing the
	// established pair.
	bind = netip.Addr{}
	next, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate after reload: %v", err)
	}
	defer next.Close()
	if ip := next.RTP.LocalAddr().(*net.UDPAddr).IP; ip != nil && !ip.IsUnspecified() {
		t.Errorf("after reload, RTP socket bound to %v, want wildcard (unspecified)", ip)
	}
}

// TestPoolRangeBounds proves the configured range drives the pool: every
// allocated pair lands inside it (RTP even, RTCP = RTP+1, never past
// MaxPort), the pool exhausts exactly at the range's pair capacity with an
// error naming the range, and a released port is reused by the next
// allocation when it is the only free one.
func TestPoolRangeBounds(t *testing.T) {
	p := testPool(20000, 20100)

	// 101 ports → 50 usable even-RTP pairs (20000..20098; 20100 has no
	// room for its RTCP at 20101).
	const wantPairs = 50
	seen := map[int]bool{}
	var pairs []*portPair
	for i := 0; i < wantPairs; i++ {
		pair, err := p.allocatePair()
		if err != nil {
			t.Fatalf("pair %d: %v", i, err)
		}
		port := pair.RTPPort()
		if port < 20000 || port > 20100 || port%2 != 0 {
			t.Errorf("RTP port %d outside/odd for range 20000-20100", port)
		}
		if rtcp := pair.RTCP.LocalAddr().(*net.UDPAddr).Port; rtcp != port+1 || rtcp > 20100 {
			t.Errorf("RTCP port %d, want RTP+1=%d and <= 20100", rtcp, port+1)
		}
		if seen[port] {
			t.Errorf("port %d allocated twice", port)
		}
		seen[port] = true
		pairs = append(pairs, pair)
	}

	// Exhaustion: the error must be errors.Is-compatible (sig maps it to
	// 503) and name the configured range.
	_, err := p.allocatePair()
	if !errors.Is(err, ErrPortsExhausted) {
		t.Fatalf("want ErrPortsExhausted, got %v", err)
	}
	if !strings.Contains(err.Error(), "20000-20100") {
		t.Errorf("exhaustion error %q does not name the configured range", err)
	}

	// Release one pair → its port is the one reused by the next allocation:
	// it is in PortQuarantine, but it is the only free pair, and the
	// quarantine never refuses an allocation.
	released := pairs[0].RTPPort()
	pairs[0].Close()
	p.release(released)
	again, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate after release: %v", err)
	}
	defer again.Close()
	if got := again.RTPPort(); got != released {
		t.Errorf("reused port %d, want released port %d", got, released)
	}
	for _, pp := range pairs[1:] {
		pp.Close()
	}
}

// TestPoolStatsOddCapacity proves Stats totals the pairs a range can hold.
func TestPoolStatsOddCapacity(t *testing.T) {
	p := testPool(21000, 21003) // 4 ports → 2 pairs
	if inUse, total := p.Stats(); inUse != 0 || total != 2 {
		t.Fatalf("empty pool: inUse=%d total=%d, want 0/2", inUse, total)
	}
	pair, err := p.allocatePair()
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	defer pair.Close()
	if inUse, total := p.Stats(); inUse != 1 || total != 2 {
		t.Errorf("after 1 alloc: inUse=%d total=%d, want 1/2", inUse, total)
	}
}

// The pair holding a SIP socket is left out of the pool for good: never
// reserved, bound or retried, and not counted in Stats.
func TestPoolExcludesSIPPortPair(t *testing.T) {
	for _, tc := range []struct {
		name string
		sip  int
	}{{"even", 23004}, {"odd", 23005}} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPlanePool("test", func() PlaneParams {
				return PlaneParams{MinPort: 23000, MaxPort: 23009, Timeout: time.Minute, AllowLoopback: true}
			}, tc.sip)
			if _, total := p.Stats(); total != 4 {
				t.Fatalf("total = %d, want 4 (5 pairs less the SIP pair)", total)
			}
			var binds []int
			orig := listenUDP
			listenUDP = func(network string, a *net.UDPAddr) (*net.UDPConn, error) {
				binds = append(binds, a.Port)
				return orig(network, a)
			}
			defer func() { listenUDP = orig }()

			var conns []*net.UDPConn
			defer func() {
				for _, c := range conns {
					_ = c.Close()
				}
			}()
			seen := map[int]bool{}
			var pairs []*portPair
			for i := 0; i < 2; i++ {
				pair, err := p.allocatePair()
				if err != nil {
					t.Fatal(err)
				}
				pairs = append(pairs, pair)
				seen[pair.RTPPort()] = true
			}
			for i := 0; i < 2; i++ {
				c, err := p.allocateSingle()
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, c)
				seen[c.LocalAddr().(*net.UDPAddr).Port] = true
			}
			if len(seen) != 4 || seen[23004] {
				t.Errorf("allocated %v, want the 4 pairs other than 23004", seen)
			}
			if _, err := p.allocatePair(); !errors.Is(err, ErrPortsExhausted) {
				t.Errorf("fifth allocation: %v, want ErrPortsExhausted", err)
			}
			for _, port := range binds {
				if port == 23004 || port == 23005 {
					t.Errorf("a bind was attempted on the SIP pair port %d", port)
				}
			}
			if in, total := p.Stats(); in != 4 || total != 4 {
				t.Errorf("Stats = %d/%d, want 4/4", in, total)
			}
			for _, pr := range pairs {
				pr.Close()
			}
			if got := p.ExcludedPairs(23000, 23009); len(got) != 1 || got[0] != 23004 {
				t.Errorf("ExcludedPairs = %v", got)
			}
			if got := p.ExcludedPairs(23006, 23009); len(got) != 0 {
				t.Errorf("ExcludedPairs outside the range = %v", got)
			}
		})
	}
}

// bindNothing is a sweep bind that opens no socket: it hands back the port,
// so a test can walk a large range without touching the network.
func bindNothing(port int) (int, error) { return port, nil }

// #402: each allocation starts at a random pair, so consecutive allocations
// are not the last plus 2, and the pool still hands out every pair it holds
// (the excluded SIP pair never) before it is exhausted.
func TestPoolRandomStartHandsOutEveryPair(t *testing.T) {
	const lo, hi, pairs = 20000, 21999, 1000
	const sip = 20500
	p := NewPlanePool("test", func() PlaneParams { return PlaneParams{MinPort: lo, MaxPort: hi} }, sip)
	par := p.params()
	seen := map[int]bool{}
	prev, sequential := -1, 0
	for i := 0; ; i++ {
		port, err := sweep(p, par, bindNothing)
		if errors.Is(err, errSweepExhausted) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if seen[port] || port%2 != 0 || port < lo || port+1 > hi || port == sip {
			t.Fatalf("allocation %d: port %d (dup %v)", i, port, seen[port])
		}
		seen[port] = true
		// A cursor made every allocation the last plus 2. With a random
		// start, on a nearly empty pool, each is that with chance 1/1000.
		if i < 50 && port == prev+2 {
			sequential++
		}
		prev = port
	}
	if len(seen) != pairs-1 {
		t.Fatalf("handed out %d pairs, want %d (all but the SIP pair)", len(seen), pairs-1)
	}
	if sequential > 3 {
		t.Errorf("%d of the first 50 allocations were the last plus 2", sequential)
	}

	// The sweep starts where pick says and wraps over the whole range.
	q := NewPlanePool("test", func() PlaneParams { return PlaneParams{MinPort: 20001, MaxPort: 20010} }) // pairs 20002..20008
	slot := 0
	q.pick = func(n int) int {
		if n != 4 {
			t.Fatalf("pick(%d), want the 4 pairs of the range", n)
		}
		return slot
	}
	for _, tc := range []struct{ slot, want int }{{3, 20008}, {1, 20004}, {3, 20002}, {3, 20006}} {
		slot = tc.slot
		if got, err := sweep(q, q.params(), bindNothing); err != nil || got != tc.want {
			t.Fatalf("start slot %d: got %d, %v; want %d", tc.slot, got, err, tc.want)
		}
	}
}

// #402: a pair released by a session is passed over for PortQuarantine,
// softly: when no other pair is free it is handed out rather than fail. A
// reservation dropped because its bind failed is not quarantined.
func TestPoolQuarantine(t *testing.T) {
	now := time.Unix(1000, 0)
	p := NewPlanePool("test", func() PlaneParams { return PlaneParams{MinPort: 20000, MaxPort: 20009} }) // 5 pairs
	p.now = func() time.Time { return now }
	p.pick = func(int) int { return 0 } // every sweep starts at 20000
	par := p.params()
	alloc := func() int {
		t.Helper()
		port, err := sweep(p, par, bindNothing)
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	if got := alloc(); got != 20000 {
		t.Fatalf("first allocation %d", got)
	}
	p.release(20000)
	for _, want := range []int{20002, 20004, 20006, 20008} {
		if got := alloc(); got != want {
			t.Fatalf("got %d, want %d: the quarantined 20000 must be passed over while others are free", got, want)
		}
	}
	// Every other pair is in use: the quarantined pair is used, not refused.
	if got := alloc(); got != 20000 {
		t.Fatalf("full pool: got %d, want the quarantined 20000", got)
	}
	if _, err := sweep(p, par, bindNothing); !errors.Is(err, errSweepExhausted) {
		t.Fatalf("exhausted pool: %v", err)
	}
	if in, total := p.Stats(); in != 5 || total != 5 {
		t.Fatalf("Stats = %d/%d", in, total)
	}

	// Every free pair still in quarantine (1 ms before it ends): the sweep
	// takes the first it passed over rather than fail.
	p.release(20000)
	p.release(20004)
	p.release(20006)
	now = now.Add(PortQuarantine - time.Millisecond)
	if got := alloc(); got != 20000 {
		t.Fatalf("all free pairs quarantined: got %d, want 20000", got)
	}
	// Once its quarantine is over, a released pair is an ordinary free one:
	// 20004 is the first free pair from the start, ahead of 20000, which was
	// released again just now.
	p.release(20000)
	now = now.Add(time.Millisecond)
	if got := alloc(); got != 20004 {
		t.Fatalf("after PortQuarantine: got %d, want 20004", got)
	}
	now = now.Add(PortQuarantine)
	if got := alloc(); got != 20000 {
		t.Fatalf("after its own PortQuarantine: got %d, want 20000", got)
	}

	// A failed bind drops its reservation without quarantine.
	p.release(20000)
	now = now.Add(PortQuarantine)
	failOnce := true
	got, err := sweep(p, par, func(port int) (int, error) {
		if failOnce {
			failOnce = false
			return 0, errors.New("in use by another process")
		}
		return port, nil
	})
	if err != nil || got == 20000 {
		t.Fatalf("failed-bind sweep: got %d, %v", got, err)
	}
	p.release(got)
	now = now.Add(PortQuarantine)
	if got := alloc(); got != 20000 {
		t.Fatalf("a port whose bind failed was quarantined: got %d", got)
	}
}

func (p *PlanePool) allocatePair() (*portPair, error) { return p.allocatePairWith(p.params()) }
