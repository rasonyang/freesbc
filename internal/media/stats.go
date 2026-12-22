package media

import (
	"fmt"
	"sync/atomic"
)

// Stats is one media session's packet counters, per side of the relay. "rx"
// is what the SBC received from that side, "tx" what it sent to it.
//
// On the edge, A is the client-facing (public) leg and B the
// FreeSWITCH-facing (private) one.
type Stats struct {
	A, B LegStats
}

// LegStats is one side's RTP counters. RTCP is relayed but not counted,
// except in the two SDES drop counters and RTCPRejected.
type LegStats struct {
	RTPPacketsRx uint64
	RTPPacketsTx uint64
	RTPBytesRx   uint64
	RTPBytesTx   uint64
	// SRTPRxDrops counts packets received from an SDES side that were
	// dropped: failed authentication, replayed, or arrived before the
	// side's remote key was set.
	SRTPRxDrops uint64
	// SRTPTxDrops counts packets that could not be sent to an SDES side
	// because they could not be encrypted (no local key yet, or failure).
	SRTPTxDrops uint64
	// RTPRejected and RTCPRejected count packets that arrived from this
	// side's far end and that the latch refused (a datagram that is not RTP
	// or RTCP, a source signalling does not vouch for, or one no better than
	// the source already latched), by kind. Oversize packets, SRTP
	// authentication failures (SRTPRxDrops) and the packets an unvouched
	// source sends before LatchProbation are not counted here.
	RTPRejected  uint64
	RTCPRejected uint64
}

// String names every field, for the "call ended" log line, whose stats
// attribute would otherwise print eight bare numbers per side.
func (l LegStats) String() string {
	type plain LegStats // no String method: avoids recursion
	return fmt.Sprintf("%+v", plain(l))
}

// String is "A:{...} B:{...}" with named fields.
func (s Stats) String() string { return fmt.Sprintf("A:%s B:%s", s.A, s.B) }

// Total sums both sides, for process-wide counters.
func (s Stats) Total() LegStats {
	return LegStats{
		RTPPacketsRx: s.A.RTPPacketsRx + s.B.RTPPacketsRx,
		RTPPacketsTx: s.A.RTPPacketsTx + s.B.RTPPacketsTx,
		RTPBytesRx:   s.A.RTPBytesRx + s.B.RTPBytesRx,
		RTPBytesTx:   s.A.RTPBytesTx + s.B.RTPBytesTx,
		SRTPRxDrops:  s.A.SRTPRxDrops + s.B.SRTPRxDrops,
		SRTPTxDrops:  s.A.SRTPTxDrops + s.B.SRTPTxDrops,
		RTPRejected:  s.A.RTPRejected + s.B.RTPRejected,
		RTCPRejected: s.A.RTCPRejected + s.B.RTCPRejected,
	}
}

type counters struct {
	rtpPacketsRx [2]atomic.Uint64
	rtpPacketsTx [2]atomic.Uint64
	rtpBytesRx   [2]atomic.Uint64
	rtpBytesTx   [2]atomic.Uint64
	srtpRxDrops  [2]atomic.Uint64
	srtpTxDrops  [2]atomic.Uint64
	rtpRejected  [2]atomic.Uint64
	rtcpRejected [2]atomic.Uint64
}

func (c *counters) recordRejected(side Side, rtp bool) {
	if rtp {
		c.rtpRejected[side].Add(1)
		return
	}
	c.rtcpRejected[side].Add(1)
}

func (c *counters) recordRx(side Side, rtp bool, n int) {
	if !rtp {
		return
	}
	c.rtpPacketsRx[side].Add(1)
	c.rtpBytesRx[side].Add(uint64(n))
}

func (c *counters) recordTx(side Side, rtp bool, n int) {
	if !rtp {
		return
	}
	c.rtpPacketsTx[side].Add(1)
	c.rtpBytesTx[side].Add(uint64(n))
}

func (c *counters) snapshot() Stats {
	leg := func(side Side) LegStats {
		return LegStats{
			RTPPacketsRx: c.rtpPacketsRx[side].Load(),
			RTPPacketsTx: c.rtpPacketsTx[side].Load(),
			RTPBytesRx:   c.rtpBytesRx[side].Load(),
			RTPBytesTx:   c.rtpBytesTx[side].Load(),
			SRTPRxDrops:  c.srtpRxDrops[side].Load(),
			SRTPTxDrops:  c.srtpTxDrops[side].Load(),
			RTPRejected:  c.rtpRejected[side].Load(),
			RTCPRejected: c.rtcpRejected[side].Load(),
		}
	}
	return Stats{A: leg(SideA), B: leg(SideB)}
}

// isRTCP reports whether a packet on an RTP/RTCP-multiplexed flow is RTCP,
// per RFC 5761 §4: the RTP payload-type field (the low 7 bits of the
// second byte) overlaps the RTCP packet-type field, and the range 64-95 is
// reserved so the two can be told apart unambiguously.
func isRTCP(pkt []byte) bool {
	if len(pkt) < 2 {
		return false
	}
	pt := pkt[1] & 0x7f
	return pt >= 64 && pt <= 95
}
