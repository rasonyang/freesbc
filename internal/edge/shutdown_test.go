package edge

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	fsip "github.com/freesbc/freesbc/internal/sip"
)

// audit: P2-EDG-027
// An INVITE handler still in flight when shutdown begins must not allocate
// media afterwards, and must not leak a session it allocated just before:
// once the dialog table is closed, begin refuses, allocation is skipped,
// and attach closes a session it can no longer hand to a dialog.
func TestInFlightInviteCannotAllocateAfterShutdown(t *testing.T) {
	h := startHarness(t, false)
	phone := newUDPClient(t)
	body := phoneOfferSDP(40000)
	src := netip.MustParseAddr("127.0.0.1")
	inUse := func() int {
		a, _ := h.srv.pubPool.Stats()
		b, _ := h.srv.privPool.Stats()
		return a + b
	}

	// A handler that opened its dialog before shutdown, and allocates
	// after it began.
	early, res := h.srv.dialogs.begin(phone.buildInvite("1001", "2002", "example.com", body), planePublic, 0)
	if res != beginOK {
		t.Fatal("begin before shutdown refused")
	}
	// A handler that allocated before shutdown, and attaches after it.
	late, res := h.srv.dialogs.begin(phone.buildInvite("1003", "2002", "example.com", body), planePublic, 0)
	if res != beginOK {
		t.Fatal("begin before shutdown refused")
	}
	offer, err := h.srv.parseSDP([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := h.srv.allocateRTP(offer, src, srtpOff, true, h.srv.log)
	if err != nil {
		t.Fatal(err)
	}

	h.srv.dialogs.close() // what Run does first on shutdown

	if _, err := h.srv.buildUpstreamOffer(context.Background(), early, []byte(body), src); !errors.Is(err, errShuttingDown) {
		t.Errorf("buildUpstreamOffer after shutdown began: err = %v, want errShuttingDown", err)
	}
	if err := late.attach(sess); !errors.Is(err, errShuttingDown) {
		t.Errorf("attach after shutdown began: err = %v, want errShuttingDown", err)
	}
	if n := inUse(); n != 0 {
		t.Errorf("media pairs in use after shutdown began = %d, want 0 (nothing allocated, nothing leaked)", n)
	}
	if _, res := h.srv.dialogs.begin(phone.buildInvite("1005", "2002", "example.com", body), planePublic, 0); res == beginOK {
		t.Error("begin after shutdown began opened a dialog")
	}
	h.srv.dialogs.closeAll()
}

// Issue #409: a graceful stop ends every confirmed call with a BYE to both
// of its ends while the sockets are still open. Here a registered client's
// call to the switch and the switch's call to a carrier, four ends in all.
// Every end answers, so Run returns before shutdownByeWait, and each BYE has
// arrived by the time Run returns, that is before the sockets closed.
//
// Timing-based over real UDP loopback: re-run once before treating a flake
// as failure.
func TestShutdownSendsByeToBothEndsOfEveryCall(t *testing.T) {
	o, rec := startOutboundRigRec(t)
	h := o.harness
	h.srv.byeWait.Store(int64(shutdownByeWait)) // the harness shortens it

	// The client call: a registered phone calls the switch.
	h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, nil, nil))
	phone := newUDPClient(t)
	auditRegisterPhone(t, h, phone, "1001")
	clientInvite, clientRes, _ := auditPhoneCall(t, h, phone)
	clientCallID := fsip.CallID(clientInvite)
	if d := waitForDialog(t, h, clientCallID); d.carrierName() != "" {
		t.Fatalf("the phone's call is a carrier call (%q), want a client call", d.carrierName())
	}

	// The carrier call: the switch calls the carrier.
	tags := answerWithTag(o.carrier)
	carrierRes := o.fs.call(t, o.ruri("+442071234567"), o.privateSIP, phoneOfferSDP(o.fs.rtpPort))
	if carrierRes.StatusCode != 200 {
		t.Fatalf("carrier INVITE: %d", carrierRes.StatusCode)
	}
	o.fs.sendAckTo2xx(t, carrierRes)
	carrierTag := <-tags
	carrierCallID := carrierRes.CallID().Value()
	if d := waitForDialog(t, h, carrierCallID); d.carrierName() != "alpha" {
		t.Fatalf("the switch's call has carrier %q, want alpha", d.carrierName())
	}

	start := time.Now()
	h.cancel() // the first SIGTERM
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	if took := time.Since(start); took >= shutdownByeWait {
		t.Errorf("Run took %v with every BYE answered, want less than shutdownByeWait (%v)", took, shutdownByeWait)
	}

	// Read at once, without waiting: each BYE must already be here.
	byeFor := func(reqs []*sip.Request, callID string) *sip.Request {
		for _, r := range reqs {
			if fsip.CallID(r) == callID {
				return r
			}
		}
		return nil
	}
	var phoneByes []*sip.Request
	for len(phone.inbound) > 0 {
		if r := <-phone.inbound; r.Method == sip.BYE {
			phoneByes = append(phoneByes, r)
		}
	}
	switchByes := h.fs.received(sip.BYE)
	ends := []struct {
		name           string
		bye            *sip.Request
		fromTag, toTag string
	}{
		{"phone (client caller)", byeFor(phoneByes, clientCallID), fsip.ToTag(clientRes), fsip.FromTag(clientInvite)},
		{"switch (client callee)", byeFor(switchByes, clientCallID), fsip.FromTag(clientInvite), fsip.ToTag(clientRes)},
		{"switch (carrier caller)", byeFor(switchByes, carrierCallID), carrierTag, fsip.FromTag(carrierRes)},
		{"carrier (carrier callee)", byeFor(o.carrier.received(sip.BYE), carrierCallID), fsip.FromTag(carrierRes), carrierTag},
	}
	for _, e := range ends {
		if e.bye == nil {
			t.Errorf("%s: no BYE before Run returned", e.name)
			continue
		}
		if got := fsip.FromTag(e.bye); got != e.fromTag {
			t.Errorf("%s: BYE From tag %q, want %q", e.name, got, e.fromTag)
		}
		if got := fsip.ToTag(e.bye); got != e.toTag {
			t.Errorf("%s: BYE To tag %q, want %q", e.name, got, e.toTag)
		}
	}
	if bye := ends[3].bye; bye != nil {
		assertHidden(t, o, "shutdown BYE to the carrier", bye, false)
	}

	for _, id := range []string{clientCallID, carrierCallID} {
		line := callEndedLine(t, rec, id)
		if line.attrs["reason"] != "shutdown" || line.attrs["terminated_by"] != "proxy" {
			t.Errorf("call ended %s: reason %q terminated_by %q, want shutdown, proxy",
				id, line.attrs["reason"], line.attrs["terminated_by"])
		}
	}
	if n := callsEnded(h)["shutdown"]; n != 2 {
		t.Errorf("calls_ended{reason=shutdown} = %d, want 2", n)
	}
}

// A far end that never answers the shutdown BYE holds the stop for
// shutdownByeWait, not for the BYE transaction's own 5 s. The BYEs still go
// out.
//
// Timing-based over real UDP loopback: re-run once before treating a flake
// as failure.
func TestShutdownByeWaitIsBounded(t *testing.T) {
	h := startHarness(t, false)
	h.srv.byeWait.Store(int64(shutdownByeWait)) // the harness shortens it
	h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, nil, nil))
	h.fs.setByeHook(func(*sip.Request, sip.ServerTransaction) bool { return true }) // never answers
	phone := newUDPClient(t)
	phone.setAnswer(func(*sip.Request, sip.ServerTransaction) {}) // never answers
	invite, _, _ := auditPhoneCall(t, h, phone)
	waitForDialog(t, h, fsip.CallID(invite))

	start := time.Now()
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	took := time.Since(start)
	if took < shutdownByeWait || took > shutdownByeWait+2*time.Second {
		t.Errorf("Run took %v with no BYE answered, want about shutdownByeWait (%v)", took, shutdownByeWait)
	}
	// Unanswered, the BYE is retransmitted (Timer E), and each copy reaches
	// the hook.
	if n := len(h.fs.received(sip.BYE)); n == 0 {
		t.Error("the switch got no BYE")
	}
	got := false
	for len(phone.inbound) > 0 {
		if r := <-phone.inbound; r.Method == sip.BYE {
			got = true
		}
	}
	if !got {
		t.Error("the phone got no BYE")
	}
}

// A second SIGINT during the shutdown BYE wait ends the process at once: the
// first one released signal capture (withSignals, cmd/freesbc, which this
// package cannot import, so the child below does the same), and nothing in
// the wait catches signals. The child is a copy of this test binary
// (FREESBC_TEST_BYE_WAIT_CHILD) holding one confirmed call whose ends never
// answer the BYE, with the wait stretched to a minute.
func TestShutdownSecondSignalEndsByeWait(t *testing.T) {
	if os.Getenv("FREESBC_TEST_BYE_WAIT_CHILD") == "1" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			stop()
		}()
		pubUDP, priv, up := freePort(t), freePort(t), freePort(t)
		h := newHarness(t, harnessYAML(t, []string{fmt.Sprintf("127.0.0.1:%d", up)},
			pubUDP, 0, 0, nextMediaBase(t), harnessCarrierSources), priv)
		h.upstream = fmt.Sprintf("127.0.0.1:%d", up)
		h.fs = startFakeSwitch(t, h.upstream)
		h.srv.byeWait.Store(int64(time.Minute))
		h.runWith(ctx)
		h.fs.setInviteHook(auditTaggedAnswerHook(h.fs, nil, nil))
		h.fs.setByeHook(func(*sip.Request, sip.ServerTransaction) bool {
			fmt.Println("bye") // the wait has begun
			return true        // never answers
		})
		phone := newUDPClient(t)
		phone.setAnswer(func(*sip.Request, sip.ServerTransaction) {})
		invite, _, _ := auditPhoneCall(t, h, phone)
		waitForDialog(t, h, fsip.CallID(invite))
		fmt.Println("ready")
		<-h.done
		fmt.Println("run returned")
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestShutdownSecondSignalEndsByeWait$", "-test.count=1")
	cmd.Env = append(os.Environ(), "FREESBC_TEST_BYE_WAIT_CHILD=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	waitLine := func(want string, d time.Duration) {
		t.Helper()
		deadline := time.After(d)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("child ended before printing %q", want)
				}
				if l == want {
					return
				}
			case <-deadline:
				t.Fatalf("child never printed %q", want)
			}
		}
	}
	waitLine("ready", 20*time.Second)
	_ = cmd.Process.Signal(syscall.SIGINT) // starts the graceful stop
	waitLine("bye", 10*time.Second)

	// Keep signalling: the child releases signal capture on its own
	// goroutine, so the first of these may still be captured.
	sent := time.Now()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(5 * time.Second)
	for ended := false; !ended; {
		select {
		case l, ok := <-lines:
			if !ok {
				ended = true
			} else if l == "run returned" {
				t.Fatal("the child finished its stop instead of dying on the second signal")
			}
		case <-tick.C:
			_ = cmd.Process.Signal(syscall.SIGINT)
		case <-deadline:
			t.Fatal("a second SIGINT did not end the shutdown BYE wait")
		}
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("child exited with %v, want death by SIGINT", err)
	}
	t.Logf("child ended %v after the second signal (%v)", time.Since(sent).Round(time.Millisecond), err)
}
