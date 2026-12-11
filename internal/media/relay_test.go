package media

import (
	"net"
	"testing"
	"time"
)

func newLooseSession(t *testing.T, minPort, maxPort int, timeout time.Duration) *Session {
	t.Helper()
	p := testPool(minPort, maxPort)
	s, err := AllocateAcross(p, p, SessionConfig{
		Latch:   [2]LatchMode{LatchLoose, LatchLoose},
		Timeout: timeout,
	})
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func dialSide(t *testing.T, s *Session, side Side) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{
		IP: net.IPv4(127, 0, 0, 1), Port: s.RTPPort(side),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// pump sends an RTP packet carrying payload from src until dst receives
// it, tolerating earlier packets still in flight. dst's side must already
// be latched (sendProbation); src's latches on the way if it is not.
func pump(t *testing.T, src, dst *net.UDPConn, payload string) {
	t.Helper()
	buf := make([]byte, 1500)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := src.Write(rtpWith(payload)); err != nil {
			t.Fatal(err)
		}
		_ = dst.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := dst.Read(buf)
		if err == nil && rtpPayload(buf[:n]) == payload {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("packet %q never forwarded", payload)
		}
	}
}

func TestRelayForwardsBothDirections(t *testing.T) {
	s := newLooseSession(t, 23000, 23015, time.Minute)
	s.Start()
	ea := dialSide(t, s, SideA)
	eb := dialSide(t, s, SideB)
	// Neither side is seeded, so each endpoint is unvouched: its probation
	// run latches its side.
	sendProbation(t, ea, "latch-a")
	sendProbation(t, eb, "latch-b")
	pump(t, ea, eb, "ping-from-a")
	pump(t, eb, ea, "pong-from-b")
}

func TestRelayDropsHijackPackets(t *testing.T) {
	s := newLooseSession(t, 23100, 23115, time.Minute)
	s.Start()
	ea := dialSide(t, s, SideA)
	eb := dialSide(t, s, SideB)
	sendProbation(t, ea, "latch-a")
	sendProbation(t, eb, "latch-b")
	pump(t, ea, eb, "establish")

	// Same IP, different source port: must be dropped, latch must not move,
	// however long the run (probation only fills an empty latch).
	hijacker := dialSide(t, s, SideA)
	for i := 0; i < 2*LatchProbation; i++ {
		if _, err := hijacker.Write(rtpWith("evil")); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 1500)
	_ = eb.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		n, err := eb.Read(buf)
		if err != nil {
			break // drained: nothing (more) arrived
		}
		if rtpPayload(buf[:n]) == "evil" {
			t.Fatal("hijack packet was forwarded")
		}
	}
	// The legitimate stream still works.
	pump(t, ea, eb, "still-alive")
}

func TestRelaySilenceTimeoutReleasesPorts(t *testing.T) {
	p := testPool(23200, 23203) // exactly one session's worth
	s, err := AllocateAcross(p, p, SessionConfig{
		Latch:   [2]LatchMode{LatchLoose, LatchLoose},
		Timeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	select {
	case <-s.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("session did not tear down on RTP silence")
	}
	s2, err := AllocateAcross(p, p, SessionConfig{Timeout: time.Minute})
	if err != nil {
		t.Fatalf("ports not released after silence teardown: %v", err)
	}
	s2.Close()
}

func TestRelayActivityDefersTimeout(t *testing.T) {
	s := newLooseSession(t, 23250, 23257, 500*time.Millisecond)
	s.Start()
	ea := dialSide(t, s, SideA)
	eb := dialSide(t, s, SideB)
	// Keep the session alive for ~3 timeout periods with steady traffic
	// from both sides (the watchdog watches each direction, P2-MED-004).
	stop := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(stop) {
		if _, err := ea.Write(rtpWith("keepalive")); err != nil {
			t.Fatal(err)
		}
		if _, err := eb.Write(rtpWith("keepalive")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-s.Done():
			t.Fatal("session timed out despite steady traffic")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func TestRelayPanicRecoveryKillsSession(t *testing.T) {
	p := testPool(23260, 23267)
	s, err := AllocateAcross(p, p, SessionConfig{Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer recoverRelayPanic(nil, s.Close)
		panic("injected relay bug")
	}()
	<-finished
	select {
	case <-s.Done():
	default:
		t.Fatal("session must be closed after a relay panic")
	}
}
