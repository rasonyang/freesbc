package edge

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/freesbc/freesbc/internal/shield"
)

// A public request with an unhandled method (PUBLISH or any unknown method,
// onNoRoute) is answered 405 + Allow only for an admitted source (issue #406):
// a live registration, a carrier source, or a To tag naming a live dialog.
// Any other public source gets silence, nothing reaches the switch, the drop
// counts as method_not_admitted, enters dropSummary, and strikes the source
// under shield.admission_ban. Requests on the private socket keep the 405.

func buildUnhandled(c *client, method sip.RequestMethod, callID string) *sip.Request {
	req := sip.NewRequest(method, sip.Uri{User: "1001", Host: "example.com"})
	from := &sip.FromHeader{Address: sip.Uri{User: "1001", Host: "example.com"}, Params: sip.NewParams()}
	from.Params.Add("tag", sip.GenerateTagN(12))
	req.AppendHeader(from)
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{User: "1001", Host: "example.com"}, Params: sip.NewParams()})
	cid := sip.CallIDHeader(callID)
	req.AppendHeader(&cid)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: method})
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	req.AppendHeader(&sip.ContactHeader{Address: c.contactURI("1001")})
	via := &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP", Host: "127.0.0.1", Port: portOf(c.local), Params: sip.NewParams()}
	via.Params.Add("branch", sip.GenerateBranchN(16))
	req.PrependHeader(via)
	if method == sip.PUBLISH {
		req.AppendHeader(sip.NewHeader("Event", "presence"))
	}
	return req
}

func sendRawUnhandled(t *testing.T, h *harness, conn *net.UDPConn, method sip.RequestMethod, callID string) {
	t.Helper()
	raw := &client{transport: "udp", local: conn.LocalAddr().String()}
	req := buildUnhandled(raw, method, callID)
	pub, err := net.ResolveUDPAddr("udp", h.publicUDP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDP([]byte(req.String()), pub); err != nil {
		t.Fatal(err)
	}
}

func assert405WithAllow(t *testing.T, what string, res *sip.Response) {
	t.Helper()
	if res.StatusCode != 405 {
		t.Fatalf("%s: got %d, want 405", what, res.StatusCode)
	}
	if got, want := headerValue(res, "Allow"), strings.Join(allowedMethods, ", "); got != want {
		t.Errorf("%s: Allow = %q, want %q", what, got, want)
	}
}

// method_not_admitted is exported from zero in Metrics.Snapshot().
func TestMethodNotAdmittedExportedFromZero(t *testing.T) {
	v, ok := NewMetrics().Snapshot().AdmissionDrops["method_not_admitted"]
	if !ok || v != 0 {
		t.Fatalf("AdmissionDrops[method_not_admitted] = (%d, %v), want (0, true)", v, ok)
	}
}

// PUBLISH (and an unknown method) from an unknown public source gets no
// response, one admission drop, one strike, and appears in dropSummary.
func TestUnhandledMethodUnregisteredSourceDropped(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	conn := auditUDP(t)
	sendRawUnhandled(t, h, conn, sip.PUBLISH, "mna-pub-1")

	if auditRecvUntil(conn, silenceWait, func([]byte) bool { return true }) {
		t.Fatal("the proxy answered PUBLISH from an unadmitted source; want silence")
	}
	if n := admissionDrops(h, dropMethodNotAdmitted); n != 1 {
		t.Errorf("method_not_admitted drops = %d, want 1", n)
	}
	if got := h.fs.received(sip.PUBLISH); len(got) != 0 {
		t.Errorf("the switch saw %d PUBLISH from an unadmitted source", len(got))
	}
	top, total := h.srv.currentShield().Offenders(10)
	if total != 1 || top[0].Reason != shield.StrikeAdmissionUDP || top[0].Source != "127.0.0.1" || top[0].Strikes != 1 {
		t.Errorf("offenders = %+v (total %d), want 1 admission_udp strike for 127.0.0.1", top, total)
	}
	msg, ok := h.srv.dropSummary.take(time.Minute)
	want := "admission drops: 1 in 1m0s (1 admission, 0 malformed, 0 connection) from 1 sources, top=127.0.0.1 (1 admission, 0 malformed, 0 connection)"
	if !ok || msg != want {
		t.Errorf("dropSummary = %q, %v; want %q", msg, ok, want)
	}

	// An unknown method takes the same path.
	sendRawUnhandled(t, h, conn, sip.RequestMethod("FOOBAR"), "mna-unknown-1")
	if auditRecvUntil(conn, silenceWait, func([]byte) bool { return true }) {
		t.Fatal("the proxy answered FOOBAR from an unadmitted source; want silence")
	}
	if n := admissionDrops(h, dropMethodNotAdmitted); n != 2 {
		t.Errorf("method_not_admitted drops after FOOBAR = %d, want 2", n)
	}
}

// A live registration source still gets 405 + Allow with no drop or strike.
func TestUnhandledMethodRegisteredSourceGets405(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	phone := newUDPClient(t)
	auditRegisterPhone(t, h, phone, "1001")

	assert405WithAllow(t, "registered PUBLISH", phone.do(t, buildUnhandled(phone, sip.PUBLISH, "mna-reg-1"), h.publicUDP))
	assert405WithAllow(t, "registered unknown method", phone.do(t, buildUnhandled(phone, sip.RequestMethod("FOOBAR"), "mna-reg-2"), h.publicUDP))

	if n := admissionDrops(h, dropMethodNotAdmitted); n != 0 {
		t.Errorf("method_not_admitted drops = %d, want 0", n)
	}
	if got := h.fs.received(sip.PUBLISH); len(got) != 0 {
		t.Errorf("the switch saw %d PUBLISH from a registered source", len(got))
	}
}

// A carrier source still gets 405 + Allow with no drop or strike.
func TestUnhandledMethodCarrierSourceGets405(t *testing.T) {
	carrier := newUDPClient(t)
	rig := startCarrierRig(t, fmt.Sprintf("alpha: 127.0.0.1:%d", portOf(carrier.local)), "", nil)

	res := carrier.do(t, buildUnhandled(carrier, sip.PUBLISH, "mna-car-1"), rig.publicUDP)
	assert405WithAllow(t, "carrier PUBLISH", res)

	if n := admissionDrops(rig.harness, dropMethodNotAdmitted); n != 0 {
		t.Errorf("method_not_admitted drops = %d, want 0", n)
	}
	if got := rig.fs.received(sip.PUBLISH); len(got) != 0 {
		t.Errorf("the switch saw %d PUBLISH from a carrier source", len(got))
	}
}

// A request naming a live dialog gets 405 + Allow even from an unregistered
// source; a made-up To tag gets silence and counts as method_not_admitted.
func TestUnhandledMethodInDialogGets405(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	phone := newUDPClient(t)
	auditRegisterPhone(t, h, phone, "1001")
	invite := phone.buildInvite("1001", "2002", "example.com", phoneOfferSDP(4000))
	res := phone.do(t, invite, h.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE: got %d, want 200", res.StatusCode)
	}

	other := newUDPClient(t)
	pub := inDialogRequest(other, sip.PUBLISH, 2, invite, res)
	assert405WithAllow(t, "in-dialog PUBLISH", other.do(t, pub, h.publicUDP))
	if n := admissionDrops(h, dropMethodNotAdmitted); n != 0 {
		t.Errorf("method_not_admitted drops = %d, want 0", n)
	}

	ghost, gres := ghostDialog(other)
	expectSilence(t, other, inDialogRequest(other, sip.PUBLISH, 2, ghost, gres), h.publicUDP)
	if n := admissionDrops(h, dropMethodNotAdmitted); n < 1 {
		t.Errorf("method_not_admitted drops = %d, want at least 1", n)
	}
}

// A switch request on the private socket keeps the 405 + Allow.
func TestUnhandledMethodSwitchGets405(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	ruri := sip.Uri{User: "1001", Host: "127.0.0.1", Port: portOf(h.privateSIP)}
	res := switchRequest(t, h.fs, sip.PUBLISH, ruri, h.privateSIP)
	assert405WithAllow(t, "switch PUBLISH", res)

	if n := admissionDrops(h, dropMethodNotAdmitted); n != 0 {
		t.Errorf("method_not_admitted drops = %d, want 0", n)
	}
	if _, total := h.srv.currentShield().Offenders(10); total != 0 {
		t.Errorf("switch PUBLISH recorded %d offenders, want 0", total)
	}
}

// Repeated method_not_admitted drops ban the source under shield.admission_ban.
// Timing-based over real UDP loopback: re-run once before treating a flake
// as failure.
func TestUnhandledMethodRepeatedDropsBanSource(t *testing.T) {
	h := startHarnessStrict(t, false, false)
	setAdmissionBan(h, "3/5m")

	sendOne := func(i int) {
		conn := auditUDP(t)
		sendRawUnhandled(t, h, conn, sip.PUBLISH, fmt.Sprintf("mna-ban-%d", i))
	}
	waitMethodDrops := func(want uint64) {
		t.Helper()
		waitFor(t, 5*time.Second, fmt.Sprintf("method_not_admitted drops == %d", want), func() bool {
			return admissionDrops(h, dropMethodNotAdmitted) >= want
		})
		time.Sleep(50 * time.Millisecond)
	}

	for i := 0; i < 3; i++ {
		sendOne(i)
	}
	waitMethodDrops(3)
	if bannedLoopbackUDP(h) {
		t.Fatal("banned at the threshold; want only past it")
	}

	sendOne(3)
	waitMethodDrops(4)
	if !bannedLoopbackUDP(h) {
		t.Fatal("the 4th dropped PUBLISH did not ban the source IP")
	}
	page, _, _ := h.srv.Bans(10, 0)
	if len(page) != 1 || page[0].Reason != shield.BanReasonAdmission || page[0].Kind != shield.BanKindUDPIP {
		t.Errorf("bans = %+v", page)
	}
	top, total := h.srv.currentShield().Offenders(10)
	if total != 1 || top[0].Reason != shield.StrikeAdmissionUDP || top[0].Source != "127.0.0.1" {
		t.Errorf("offenders = %+v (total %d)", top, total)
	}

	// Once banned, the read filter drops the next PUBLISH before admission sees it.
	sh := h.srv.currentShield()
	before := sh.Stats().DropsByReason["banned"]
	sendOne(4)
	waitFor(t, 5*time.Second, "banned drop after admission ban", func() bool {
		return sh.Stats().DropsByReason["banned"] >= before+1
	})
	if n := admissionDrops(h, dropMethodNotAdmitted); n != 4 {
		t.Errorf("method_not_admitted drops after ban = %d, want 4", n)
	}
}
