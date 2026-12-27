package media

import (
	"net"
	"testing"
	"time"
)

// A datagram longer than maxPacketSize from the browser's address is
// dropped; the call's media goes on. pion reports such a datagram as a
// read error (io.ErrShortBuffer).
func TestWebRTCOversizeDatagramKeepsCallUp(t *testing.T) {
	c := auditEstablishBrowserCall(t, 24960, 24977, 24978, 24995)
	if err := c.leg.VerifyFingerprint("sha-256", fingerprintOf(c.browserCert)); err != nil {
		t.Fatal(err)
	}
	// The switch speaks first, so the private side is latched.
	priv := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.sess.PrivateRTPPort()}
	if _, err := c.fsConn.WriteToUDP(rtpPacket(0, 100, 160), priv); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	seq := uint16(100)
	relayed := func() bool {
		buf := make([]byte, 2000)
		for range 5 {
			seq++
			prot, ok := c.browserOut.protectRTP(rtpPacket(0, seq, 160))
			if !ok {
				t.Fatal("protect")
			}
			if _, err := c.browserConn.Write(prot); err != nil {
				t.Fatal(err)
			}
			_ = c.fsConn.SetReadDeadline(time.Now().Add(time.Second))
			if _, _, err := c.fsConn.ReadFromUDP(buf); err != nil {
				return false
			}
		}
		return true
	}
	if !relayed() {
		t.Fatal("no media before the oversize datagram")
	}
	for _, first := range []byte{0x80, 22, 0xff} { // SRTP, DTLS, neither
		big := make([]byte, maxPacketSize+92)
		big[0] = first
		if _, err := c.browserConn.Write(big); err != nil {
			t.Fatal(err)
		}
		if !relayed() {
			t.Fatalf("media stopped after a %d-byte datagram starting with %#x", len(big), first)
		}
	}
	select {
	case <-c.sess.Done():
		t.Fatal("session ended")
	default:
	}
}

// A real read error still ends the read loop.
func TestDemuxReadErrorCloses(t *testing.T) {
	conn := newAuditPktConn()
	d := newDemux(conn)
	conn.in <- make([]byte, maxPacketSize+1)
	select {
	case <-d.done:
		t.Fatal("an oversize datagram closed the demultiplexer")
	case <-time.After(50 * time.Millisecond):
	}
	_ = conn.Close()
	select {
	case <-d.done:
	case <-time.After(2 * time.Second):
		t.Fatalf("the demultiplexer stayed open after %v", net.ErrClosed)
	}
}
