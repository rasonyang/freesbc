package edge

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestServerTxDoesNotParkGoroutines is issue #170, now a contract on sipgo
// (fixed upstream in v1.6.0, emiago/sipgo#349; v1.4.3 and v1.5.0 fail it):
// once the edge has sent a final response on a UDP server transaction, the
// goroutine that ran the handler ends, instead of waiting in sipgo's
// TerminateGracefully for Timer J; and the transaction still absorbs a
// retransmission, which sipgo answers with the same final without running
// the handler again.
func TestServerTxDoesNotParkGoroutines(t *testing.T) {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	parked := func() (sipgoServer int) {
		buf := make([]byte, 16<<20)
		n := runtime.Stack(buf, true)
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if !strings.Contains(g, "TerminateGracefully") {
				continue
			}
			if strings.Contains(g, "sipgo.(*Server).handleRequest") {
				sipgoServer++
			}
		}
		return sipgoServer
	}
	before := parked()
	const n = 50
	for i := 0; i < n; i++ {
		if r := phone.do(t, buildOptions(phone, fmt.Sprintf("serve-tx-%d", i)), h.publicUDP); r.StatusCode != 200 {
			t.Fatalf("OPTIONS %d: %d", i, r.StatusCode)
		}
	}
	// Give the handler goroutines time to reach the end of sipgo's Server.handleRequest.
	time.Sleep(100 * time.Millisecond)
	// The fake switch and the test phones are plain sipgo servers whose
	// goroutines from earlier tests may still be waiting; none of them
	// took part here, so their count can only fall.
	if server := parked(); server-before >= n/2 {
		t.Fatalf("server transactions parked a goroutine in sipgo Server.handleRequest: %d -> %d", before, server)
	}

	// A retransmission (same branch) after the handler returned: the
	// transaction is still in sipgo's store until Timer J, so the final is
	// replayed and the handler does not run a second time.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := buildOptions(phone, "serve-tx-retransmit")
	via := req.Via()
	via.Port = conn.LocalAddr().(*net.UDPAddr).Port
	wire := []byte(req.String())
	dst, err := net.ResolveUDPAddr("udp", h.publicUDP)
	if err != nil {
		t.Fatal(err)
	}
	in := func() uint64 { return h.srv.metrics.Snapshot().RequestsIn["OPTIONS/UDP"] }
	start := in()
	buf := make([]byte, 4096)
	for i := 0; i < 2; i++ {
		if _, err := conn.WriteToUDP(wire, dst); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		k, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("send %d: no response: %v", i, err)
		}
		if !strings.HasPrefix(string(buf[:k]), "SIP/2.0 200") {
			t.Fatalf("send %d: %q", i, strings.SplitN(string(buf[:k]), "\r\n", 2)[0])
		}
	}
	if got := in() - start; got != 1 {
		t.Fatalf("handler ran %d times for one transaction and its retransmission, want 1", got)
	}
}
