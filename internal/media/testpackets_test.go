package media

import (
	"encoding/binary"
	"net"
	"testing"
)

// The relay drops a datagram that is not RTP (or RTCP on an RTCP socket)
// before the latch sees it (gate.go), and an unvouched source on a loose
// latch needs LatchProbation packets with one SSRC to take it. Tests that
// drive a Session over real sockets therefore send these packets, never
// bare strings.

// testStreamSSRC is the SSRC of every rtpWith packet: one stream, so a run
// of them from one socket passes probation.
const testStreamSSRC = 0x5eed0001

// rtpWith is a well-formed RTP packet (version 2, PT 0, SSRC
// testStreamSSRC) whose payload is payload, so a receiver can match it with
// rtpPayload.
func rtpWith(payload string) []byte {
	p := make([]byte, rtpHeaderLen+len(payload))
	p[0] = 0x80
	binary.BigEndian.PutUint16(p[2:4], 1)
	binary.BigEndian.PutUint32(p[4:8], 160)
	binary.BigEndian.PutUint32(p[8:12], testStreamSSRC)
	copy(p[rtpHeaderLen:], payload)
	return p
}

// rtcpWith is a well-formed RTCP receiver report (version 2, PT 201) with
// payload appended after its SSRC, as an opaque report body.
func rtcpWith(payload string) []byte {
	p := make([]byte, rtcpHeaderLen+len(payload))
	p[0] = 0x80
	p[1] = 201
	binary.BigEndian.PutUint16(p[2:4], uint16((len(p)+3)/4-1))
	binary.BigEndian.PutUint32(p[4:8], testStreamSSRC)
	copy(p[rtcpHeaderLen:], payload)
	return p
}

// rtpPayload is what follows the fixed header of an rtpWith packet ("" for
// anything shorter).
func rtpPayload(raw []byte) string {
	if len(raw) < rtpHeaderLen {
		return ""
	}
	return string(raw[rtpHeaderLen:])
}

// rtcpPayload is what follows the header of an rtcpWith packet.
func rtcpPayload(raw []byte) string {
	if len(raw) < rtcpHeaderLen {
		return ""
	}
	return string(raw[rtcpHeaderLen:])
}

// sendProbation writes LatchProbation rtpWith(payload) packets on conn: the
// run an unvouched source needs to take a loose latch (a vouched one takes
// it with the first).
func sendProbation(t testing.TB, conn *net.UDPConn, payload string) {
	t.Helper()
	for i := 0; i < LatchProbation; i++ {
		if _, err := conn.Write(rtpWith(payload)); err != nil {
			t.Fatal(err)
		}
	}
}

// sendProbationTo is sendProbation from an unconnected socket.
func sendProbationTo(t testing.TB, conn *net.UDPConn, payload string, to *net.UDPAddr) {
	t.Helper()
	for i := 0; i < LatchProbation; i++ {
		if _, err := conn.WriteToUDP(rtpWith(payload), to); err != nil {
			t.Fatal(err)
		}
	}
}
