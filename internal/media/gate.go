package media

import "encoding/binary"

// The sanity gate: a datagram on a plain RTP or RTCP socket that cannot be
// an RTP or RTCP packet never reaches the latch decision (latch.decide,
// latch.permit). It is dropped and counted as a refusal (RTPRejected,
// RTCPRejected). The checks read the first two bytes and the length only,
// so they allocate nothing and cost almost nothing on the per-packet path.
// They hold for SRTP and SRTCP too, whose headers are in the clear.

const (
	// rtpHeaderLen is the RTP fixed header (RFC 3550 §5.1), through the SSRC.
	rtpHeaderLen = 12
	// rtcpHeaderLen is the shortest RTCP packet, a receiver report with no
	// report blocks (RFC 3550 §6.4.2): the common header and the SSRC.
	rtcpHeaderLen = 8
	// rtpVersion is the only RTP and RTCP version (RFC 3550 §5.1).
	rtpVersion = 2
)

// validRTP reports whether b can be an RTP (or SRTP) packet: at least the
// fixed header, version 2.
func validRTP(b []byte) bool {
	return len(b) >= rtpHeaderLen && b[0]>>6 == rtpVersion
}

// validRTCP reports whether b can be an RTCP (or SRTCP) packet: at least an
// empty receiver report, version 2, and a packet type in 192-223, the range
// RFC 5761 §4 reserves for RTCP (SR 200, RR 201, SDES, BYE, APP, the
// feedback types and XR all lie in it).
func validRTCP(b []byte) bool {
	return len(b) >= rtcpHeaderLen && b[0]>>6 == rtpVersion && b[1] >= 192 && b[1] <= 223
}

// rtpSSRC is the SSRC of a packet validRTP accepted.
func rtpSSRC(b []byte) uint32 { return binary.BigEndian.Uint32(b[8:12]) }
