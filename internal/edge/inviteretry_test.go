package edge

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// Once the caller has the final response to its INVITE, nothing FreeSBC
// still holds for it may refuse the next one (issue #507). A caller on the
// network sees the final only after FreeSBC sent it, so racing a retry
// against the end of the handler proves little. These tests run the INVITE
// handlers on a transaction that hands each response to the test
// (auditObservingTx) and place the retry from inside that call: the first
// handler is then stopped at the very moment its final goes out.

// cancellableTx is an auditObservingTx whose OnCancel hook the test can
// fire, as sipgo does before it sends the 487.
type cancellableTx struct {
	*auditObservingTx
	hook chan sip.FnTxCancel
}

func (c *cancellableTx) OnCancel(f sip.FnTxCancel) bool { c.hook <- f; return true }

// retryRig is one direction: a caller's INVITE, the handler it goes to, and
// the far end.
type retryRig struct {
	h      *harness
	req    *sip.Request
	invite func(req *sip.Request, tx sip.ServerTransaction)
	// onFar installs the far end's behaviour; farSeen is what it received.
	onFar   func(hook func(req *sip.Request, tx sip.ServerTransaction))
	farSeen func(cseq uint32) bool
}

func retryClientToSwitch(t *testing.T) *retryRig {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	req := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(30311))
	req.SetTransport("UDP")
	req.SetSource(phone.local)
	src, _ := fsip.SourceAddrPort(req)
	return &retryRig{h: h, req: req,
		invite: func(req *sip.Request, tx sip.ServerTransaction) {
			h.srv.inviteToUpstream(req, tx, src, h.srv.carriers.snapshot(), "")
		},
		onFar:   switchFar(h.fs),
		farSeen: switchSeen(h.fs),
	}
}

func retrySwitchToClient(t *testing.T) *retryRig {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	ruri := auditRegisterPhone(t, h, phone, "1001")
	req := h.fs.callRequest(ruri, h.privateSIP, phoneOfferSDP(h.fs.rtpPort))
	req.SetSource(h.upstream)
	seen := make(chan uint32, 8)
	return &retryRig{h: h, req: req, invite: h.srv.inviteToClient,
		onFar: func(hook func(*sip.Request, sip.ServerTransaction)) {
			phone.setAnswer(func(req *sip.Request, tx sip.ServerTransaction) {
				if req.Method == sip.INVITE {
					seen <- fsip.CSeqNumber(req)
				}
				hook(req, tx)
			})
		},
		farSeen: func(cseq uint32) bool {
			for {
				select {
				case n := <-seen:
					if n == cseq {
						return true
					}
				default:
					return false
				}
			}
		},
	}
}

func retrySwitchToCarrier(t *testing.T) *retryRig {
	o := startOutboundRig(t)
	req := o.fs.callRequest(o.ruri("15551234567"), o.privateSIP, phoneOfferSDP(o.fs.rtpPort))
	req.SetSource(o.upstream)
	return &retryRig{h: o.harness, req: req,
		invite: func(req *sip.Request, tx sip.ServerTransaction) {
			o.srv.inviteToCarrier(req, tx, o.srv.carriers.snapshot(), "alpha")
		},
		onFar:   switchFar(o.carrier),
		farSeen: switchSeen(o.carrier),
	}
}

func switchFar(f *fakeSwitch) func(func(*sip.Request, sip.ServerTransaction)) {
	return func(hook func(*sip.Request, sip.ServerTransaction)) {
		f.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool { hook(req, tx); return true })
	}
}

func switchSeen(f *fakeSwitch) func(uint32) bool {
	return func(cseq uint32) bool {
		for _, r := range f.received(sip.INVITE) {
			if fsip.CSeqNumber(r) == cseq {
				return true
			}
		}
		return false
	}
}

// respondFinal answers with code, as a UAS that tags its response.
func respondFinal(req *sip.Request, tx sip.ServerTransaction, code int) {
	res := sip.NewResponseFromRequest(req, code, "Final", nil)
	res.To().Params.Add("tag", sip.GenerateTagN(12))
	_ = tx.Respond(res)
}

// nextInvite is the caller's next INVITE in the same call: a new branch and
// the next CSeq.
func nextInvite(req *sip.Request) *sip.Request {
	next := req.Clone()
	next.SetSource(req.Source())
	next.Via().Params.Add("branch", sip.GenerateBranchN(16))
	next.CSeq().SeqNo++
	return next
}

// earlyPlaces is how many places under maxEarlyPerSource are taken.
func earlyPlaces(h *harness) int {
	h.srv.earlyMu.Lock()
	defer h.srv.earlyMu.Unlock()
	n := 0
	for _, v := range h.srv.early {
		n += v
	}
	return n
}

type held struct{ sessions, ports, early int }

func heldNow(h *harness) held {
	return held{h.srv.dialogs.sessionCount(), portsInUse(h), earlyPlaces(h)}
}

// invites runs one INVITE to its end and returns the finals its caller got.
// onFinal, when set, runs while the final is being sent.
func (r *retryRig) invites(t *testing.T, req *sip.Request, onFinal func()) []int {
	t.Helper()
	finals := make(chan int, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.invite(req, newAuditObservingTx(func(res *sip.Response) {
			if res.StatusCode < 200 {
				return
			}
			finals <- res.StatusCode
			if onFinal != nil {
				onFinal()
			}
		}))
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Error("the INVITE handler never returned")
		return nil
	}
	close(finals)
	var codes []int
	for c := range finals {
		codes = append(codes, c)
	}
	return codes
}

// expectRetry places first, whose final must be want, and the caller's next
// INVITE while that final is being sent. The first takes the only session
// slot (shield.max_sessions: 1) and the last place its source has, and the
// retry must still reach the far end, which refuses it 486. Everything held
// is back at its start value both times.
func (r *retryRig) expectRetry(t *testing.T, first *sip.Request, want int) {
	t.Helper()
	setShield(r.h, 1, "")
	r.h.srv.earlyMu.Lock()
	r.h.srv.early[netip.MustParseAddr("127.0.0.1")] = maxEarlyPerSource - 1
	r.h.srv.earlyMu.Unlock()
	start := heldNow(r.h)
	next := nextInvite(r.req)
	codes := r.invites(t, first, func() {
		if now := heldNow(r.h); now != start {
			t.Errorf("held while the final goes out: %+v, want %+v", now, start)
		}
		if codes := r.invites(t, next, nil); len(codes) != 1 || codes[0] != 486 {
			t.Errorf("finals of the retry = %v, want the far end's 486", codes)
		}
	})
	if len(codes) != 1 || codes[0] != want {
		t.Errorf("finals of the first INVITE = %v, want one %d", codes, want)
	}
	if !r.farSeen(2) {
		t.Error("the retry never reached the far end")
	}
	if now := heldNow(r.h); now != start {
		t.Errorf("held after both calls: %+v, want %+v", now, start)
	}
}

var retryDirections = []struct {
	name  string
	start func(*testing.T) *retryRig
}{
	{"client-to-switch", retryClientToSwitch},
	{"switch-to-client", retrySwitchToClient},
	{"switch-to-carrier", retrySwitchToCarrier},
}

func TestInviteRetryAfterRelayed401(t *testing.T) {
	for _, dir := range retryDirections {
		t.Run(dir.name, func(t *testing.T) {
			r := dir.start(t)
			r.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
				if fsip.CSeqNumber(req) == 1 {
					respondFinal(req, tx, 401)
					return
				}
				respondFinal(req, tx, 486)
			})
			r.expectRetry(t, r.req, 401)
		})
	}
}

// unusableSDP is an offer or answer without a codec FreeSBC relays.
const unusableSDP = "v=0\r\no=x 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" +
	"m=audio 40000 RTP/AVP 98\r\na=rtpmap:98 made-up/8000\r\n"

func TestInviteRetryAfterGeneratedFinal(t *testing.T) {
	for _, dir := range retryDirections {
		for _, tc := range []struct {
			name  string
			spoil func(req *sip.Request)
			want  int
		}{
			{"offer refused", func(req *sip.Request) { req.SetBody([]byte(unusableSDP)) }, 488}, // rejectInviteMedia
			{"no hops left", func(req *sip.Request) { withMaxForwards(req, 0) }, 483},           // rejectInvite
		} {
			t.Run(dir.name+"/"+tc.name, func(t *testing.T) {
				r := dir.start(t)
				r.onFar(func(req *sip.Request, tx sip.ServerTransaction) { respondFinal(req, tx, 486) })
				first := r.req.Clone()
				first.SetSource(r.req.Source())
				tc.spoil(first)
				r.expectRetry(t, first, tc.want)
			})
		}
	}

	// The 488 inside pumpInvite: the far end rings on, so it is still
	// CANCELled although the record ended before the 488.
	t.Run("answer refused", func(t *testing.T) {
		r := retryClientToSwitch(t)
		silent := r.h.fs.silentHook()
		r.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
			if fsip.CSeqNumber(req) != 1 {
				respondFinal(req, tx, 486)
				return
			}
			res := sip.NewResponseFromRequest(req, 183, "Session Progress", []byte(unusableSDP))
			res.To().Params.Add("tag", sip.GenerateTagN(12))
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			_ = tx.Respond(res)
			silent(req, tx)
		})
		r.expectRetry(t, r.req, 488)
		if got := waitReceived(t, r.h.fs, sip.CANCEL, 1); fsip.CSeqNumber(got[0]) != 1 {
			t.Errorf("CANCEL names CSeq %d, want 1", fsip.CSeqNumber(got[0]))
		}
	})

	// giveUp: the INVITE's own budget runs out.
	t.Run("backstop", func(t *testing.T) {
		r := retryClientToSwitch(t)
		r.h.srv.inviteBackstop.Store(int64(700 * time.Millisecond))
		silent := r.h.fs.silentHook()
		r.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
			if fsip.CSeqNumber(req) != 1 {
				respondFinal(req, tx, 486)
				return
			}
			silent(req, tx)
		})
		r.expectRetry(t, r.req, 408)
	})
}

// After the caller's CANCEL, sipgo sends the 487 as soon as the hook
// returns, while the far end's final is still awaited.
func TestInviteRetryAfterCancel(t *testing.T) {
	for _, dir := range retryDirections {
		t.Run(dir.name, func(t *testing.T) {
			r := dir.start(t)
			start := heldNow(r.h)
			ringing := make(chan struct{}, 1)
			// The far end keeps its 487 back until the retry is over, so the
			// cancelled call is still being torn down when the retry comes.
			retried := make(chan struct{})
			r.onFar(func(req *sip.Request, tx sip.ServerTransaction) {
				if req.Method == sip.INVITE && fsip.CSeqNumber(req) == 1 {
					cancelled := make(chan struct{})
					tx.OnCancel(func(*sip.Request) { <-retried; close(cancelled) })
					ringing <- struct{}{}
					<-cancelled
					return
				}
				respondFinal(req, tx, 486)
			})
			tx := &cancellableTx{hook: make(chan sip.FnTxCancel, 1), auditObservingTx: newAuditObservingTx(func(res *sip.Response) {
				if res.StatusCode >= 200 {
					t.Errorf("%d sent after the caller's CANCEL", res.StatusCode)
				}
			})}
			done := make(chan struct{})
			go func() { defer close(done); r.invite(r.req, tx) }()
			select {
			case <-ringing:
			case <-time.After(5 * time.Second):
				t.Fatal("the far end never saw the INVITE")
			}
			(<-tx.hook)(nil)
			if codes := r.invites(t, nextInvite(r.req), nil); len(codes) != 1 || codes[0] != 486 {
				t.Errorf("finals of the retry = %v, want the far end's 486", codes)
			}
			close(retried)
			<-done
			if now := heldNow(r.h); now != start {
				t.Errorf("held after both calls: %+v, want %+v", now, start)
			}
		})
	}
}

// The record of a cancelled INVITE is still early while the far end's final
// is awaited. The next CSeq opens a record beside it; a copy of the same
// INVITE still merges.
func TestDialogTableNextCSeqBesideCancelled(t *testing.T) {
	tab := newDialogTable(NewMetrics(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	first, second := unitInvite("a"), nextInviteCSeq(unitInvite("a"), 2)
	a, _ := tab.begin(first, planePublic, 0)
	a.cancelSeries(cancelByCaller)
	if _, res := tab.begin(first, planePublic, 0); res != beginMerged {
		t.Errorf("a copy of the cancelled INVITE: %v, want beginMerged", res)
	}
	b, res := tab.begin(second, planePublic, 0)
	if res != beginOK {
		t.Fatalf("the next INVITE: %v, want beginOK", res)
	}
	for cseq, want := range map[uint32]*dialog{1: a, 2: b, 3: nil} {
		if got, _ := tab.early("a", "t-a", cseq); got != want {
			t.Errorf("early(CSeq %d) found the wrong record", cseq)
		}
	}
	a.end(endShutdown)
	b.end(endShutdown)
}

func nextInviteCSeq(req *sip.Request, n uint32) *sip.Request {
	req.CSeq().SeqNo = n
	return req
}

// Two attempts of one call in flight: a CANCEL that sipgo matched to no
// transaction ends the one whose CSeq it carries.
func TestOrphanCancelEndsTheAttemptItNames(t *testing.T) {
	r := retryClientToSwitch(t)
	silent := r.h.fs.silentHook()
	r.onFar(func(req *sip.Request, tx sip.ServerTransaction) { silent(req, tx) })

	second := nextInvite(r.req)
	var finals [2]chan []int
	for i, req := range []*sip.Request{r.req, second} {
		finals[i] = make(chan []int, 1)
		go func() { finals[i] <- r.invites(t, req, nil) }()
		waitReceived(t, r.h.fs, sip.INVITE, i+1)
	}
	// The record's attempt is marked sent only after the switch may have it.
	waitFor(t, 3*time.Second, "both attempts in flight", func() bool {
		r.h.srv.dialogs.mu.Lock()
		defer r.h.srv.dialogs.mu.Unlock()
		n := 0
		for _, d := range r.h.srv.dialogs.byCallID[fsip.CallID(r.req)] {
			if d.inFlight != nil && d.inFlight.sent {
				n++
			}
		}
		return n == 2
	})
	cancel := func(cseq uint32) (code int) {
		c := buildCancelFor(r.req)
		c.CSeq().SeqNo = cseq
		c.SetSource(r.req.Source())
		r.h.srv.onCancel(c, newAuditObservingTx(func(res *sip.Response) { code = res.StatusCode }), inbound{})
		return code
	}
	if code := cancel(3); code != 481 {
		t.Errorf("CANCEL for an INVITE that does not exist: %d, want 481", code)
	}
	if code := cancel(2); code != 200 {
		t.Fatalf("CANCEL for the second INVITE: %d, want 200", code)
	}
	if got := <-finals[1]; len(got) != 1 || got[0] != 487 {
		t.Errorf("finals of the second INVITE = %v, want one 487", got)
	}
	if got := waitReceived(t, r.h.fs, sip.CANCEL, 1); fsip.CSeqNumber(got[0]) != 2 {
		t.Errorf("the switch got a CANCEL for CSeq %d, want 2", fsip.CSeqNumber(got[0]))
	}
	d, ok := r.h.srv.dialogs.early(fsip.CallID(r.req), fsip.FromTag(r.req), 1)
	if !ok || d.wasCancelled() {
		t.Error("the CANCEL for the second INVITE ended the first")
	}
	if code := cancel(1); code != 200 {
		t.Errorf("CANCEL for the first INVITE: %d, want 200", code)
	}
	if got := <-finals[0]; len(got) != 1 || got[0] != 487 {
		t.Errorf("finals of the first INVITE = %v, want one 487", got)
	}
	if now := heldNow(r.h); now != (held{}) {
		t.Errorf("held after both calls: %+v, want nothing", now)
	}
}

// A final that cannot be routed back is dropped, and the pump goes on
// waiting: the call must still have its record.
func TestDroppedFinalKeepsTheRecord(t *testing.T) {
	r := retryClientToSwitch(t)
	fc := newInviteFlow(r.req, legSwitch, true, "")
	d, ok := r.h.srv.beginDialog(fc, r.req, newAuditObservingTx(nil), planePublic, false)
	if !ok {
		t.Fatal("beginDialog refused")
	}
	defer fc.release()
	res := sip.NewResponseFromRequest(r.req, 486, "Busy Here", nil) // no Via of FreeSBC's own
	l := &inviteLeg{req: r.req, out: r.req.Clone(), d: d, fc: fc, resp: respToClient,
		tx: newAuditObservingTx(func(*sip.Response) { t.Error("the response was relayed") })}
	l.out.Via().Params.Add("branch", sip.GenerateBranchN(16))
	if err := r.h.srv.relayInviteResponse(l, res); !errors.Is(err, errResponseDropped) {
		t.Fatalf("relay = %v, want errResponseDropped", err)
	}
	if !d.open() {
		t.Error("the dropped final ended the record")
	}
}
