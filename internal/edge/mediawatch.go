package edge

import (
	"time"

	"github.com/freesbc/freesbc/internal/sip/sdp"
)

// The media watch: one Warn and one count for a call whose public leg should
// be sending RTP and has had none accepted, seconds into the call instead of
// at the silence watchdog's five minutes. It only reports; ending the call
// stays with the watchdog and the switch.
//
// The clock runs only while the leg is expected to send
// (updateMediaWatchLocked) and starts from zero each time that becomes true.
// It is a timer, not a goroutine, and whether RTP came is read once, when it
// runs out, so the packet path does nothing for it.

// mediaWatchWait is how long the public leg may stay silent.
const mediaWatchWait = 10 * time.Second

// talkState says, by plane, whether a side's SDP is an unheld sendrecv
// stream (talks). The public leg is expected to send only while both sides'
// are: many phones hold with sendonly and then send nothing.
type talkState [2]bool

// talks reports whether body offers or answers an unheld sendrecv stream.
// 0.0.0.0 is a hold (RFC 3264 §8.4) except from a browser, which writes it
// when it has no candidate to show yet (RFC 8840 §4.1.1).
func talks(body *sdp.Session) bool {
	a := body.Audio
	return a.Direction == sdp.SendRecv && (!a.Hold || a.WebRTC())
}

// mediaWatch is one run of the clock. Its address identifies the run to a
// timer that fires while it is being stopped.
type mediaWatch struct{ timer *time.Timer }

// updateMediaWatchLocked starts or stops the clock after anything it depends
// on changed: the call's state, an owed answer, the browser leg, the SDP. The
// caller holds the table's mutex.
func (d *dialog) updateMediaWatchLocked() {
	run := d.state == dialogConfirmed && !d.watched && d.owed == nil &&
		d.talk[planePublic] && d.talk[planePrivate] &&
		(d.legUp || !d.media.IsWebRTC())
	if run == (d.watch != nil) {
		return
	}
	if !run {
		d.watch.timer.Stop()
		d.watch = nil
		return
	}
	// The timer captures the hook, not d (see armAckTimer).
	h, w := d.hook, &mediaWatch{}
	d.watch = w
	w.timer = time.AfterFunc(d.tab.mediaWait, func() {
		if d := h.dialog(); d != nil {
			d.mediaWatchExpired(w)
		}
	})
}

// noteTalk records what a completed offer/answer exchange lets each side
// send. A nil body changes nothing for its side.
func (d *dialog) noteTalk(offerer plane, offer *sdp.Session, answerer plane, answer *sdp.Session) {
	d.tab.mu.Lock()
	defer d.tab.mu.Unlock()
	if offer != nil {
		d.talk[offerer] = talks(offer)
	}
	if answer != nil {
		d.talk[answerer] = talks(answer)
	}
	d.updateMediaWatchLocked()
}

// legEstablished records that the browser leg finished ICE and DTLS.
func (d *dialog) legEstablished() {
	d.tab.mu.Lock()
	defer d.tab.mu.Unlock()
	d.legUp = true
	d.updateMediaWatchLocked()
}

// mediaWatchExpired ends the watch for this call and reports the leg when no
// RTP packet from it was ever accepted, early media included.
func (d *dialog) mediaWatchExpired(w *mediaWatch) {
	t := d.tab
	t.mu.Lock()
	if d.watch != w {
		t.mu.Unlock()
		return // stopped, or started anew, while the timer fired
	}
	d.watch, d.watched = nil, true
	sess, carrier, wait := d.media, d.carrier != "", t.mediaWait
	t.mu.Unlock()

	st := sess.Stats().A
	if st.RTPPacketsRx > 0 {
		return
	}
	t.metrics.MediaNeverLatched()
	public, _ := sess.addrs()
	t.log.Warn("no RTP accepted from the public side of a call that should have two-way media",
		"sip_call_id", d.callID, "after", wait, "webrtc", sess.IsWebRTC(), "carrier", carrier,
		"rtp_public_seed", public.seed, "rtp_public_target", public.target, "rtp_public_port", public.port,
		"rtp_rejected", st.RTPRejected, "srtp_rx_drops", st.SRTPRxDrops)
}
