package edge

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/config"
)

// This file tests the hot reload of edge.carriers and edge.carrier_sources
// (issue #424) on a running edge, through the production path: the config
// is a file, config.Watch reloads it into the harness's store, and the
// edge's PrepareReload is the watcher's pre-publish hook, as app wires them.

// watchedConfig is a harness's config file under config.Watch.
type watchedConfig struct {
	path  string
	store *config.Store
}

// watchConfig writes yaml, the config h was built from, to a file and starts
// the watcher on it with h's PrepareReload hook. It stops with the test.
func watchConfig(t *testing.T, h *harness, yaml string) *watchedConfig {
	t.Helper()
	w := &watchedConfig{path: filepath.Join(t.TempDir(), "freesbc.yaml"), store: h.store}
	if err := os.WriteFile(w.path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = config.Watch(ctx, w.path, h.store, slog.New(slog.NewTextHandler(io.Discard, nil)), h.srv.PrepareReload)
	}()
	t.Cleanup(func() { cancel(); <-done })
	// The watcher has attached once it reloads the file: write the same
	// config until a reload of it is seen, rather than guess how long
	// attaching takes. A write it missed starts no reload.
	for i := 0; ; i++ {
		if published, done := w.write(t, yaml, time.Second); done {
			if !published {
				t.Fatalf("the startup config failed to reload: %s", h.store.ReloadStatus().LastError)
			}
			return w
		}
		if i == 9 {
			t.Fatal("the config watcher never reloaded the file")
		}
	}
}

// write writes yaml over the file and waits up to d for the watcher's
// verdict on it: published, or failed. done is false when none came. A
// published reload whose snapshot is not yaml's (one an earlier write
// started) is passed over: the verdict wanted follows it.
func (w *watchedConfig) write(t *testing.T, yaml string, d time.Duration) (published, done bool) {
	t.Helper()
	want, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Errorf("config under test: %v", err)
		return false, true
	}
	before := w.store.ReloadStatus()
	if err := os.WriteFile(w.path, []byte(yaml), 0o600); err != nil {
		t.Error(err)
		return false, true
	}
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		st := w.store.ReloadStatus()
		switch {
		case !st.LastOK.Equal(before.LastOK):
			if reflect.DeepEqual(w.store.Current(), want) {
				return true, true
			}
			before.LastOK = st.LastOK
		case !st.LastErrorAt.Equal(before.LastErrorAt):
			return false, true
		}
	}
	return false, false
}

// reload writes yaml over the file and waits for the watcher's verdict:
// true when the reload was published, false when it failed. It may be
// called off the test goroutine.
func (w *watchedConfig) reload(t *testing.T, yaml string) bool {
	t.Helper()
	published, done := w.write(t, yaml, 5*time.Second)
	if !done {
		t.Error("the watcher never reloaded the config")
	}
	return published
}

// mustReload is reload for a config that must be published.
func (w *watchedConfig) mustReload(t *testing.T, yaml string) {
	t.Helper()
	if !w.reload(t, yaml) {
		t.Fatalf("reload failed: %s", w.store.ReloadStatus().LastError)
	}
}

// startGateway starts a carrier gateway on a loopback UDP port, stopped
// with the rig.
func startGateway(t *testing.T) *fakeSwitch {
	t.Helper()
	return startFakeSwitch(t, fmt.Sprintf("127.0.0.1:%d", freePort(t)))
}

// beforeFirstTick waits for cond only until the carrier directory's first
// refresh tick could run (Run starts its ticker after start), so cond
// holding shows the reload itself asked for the lookup.
func beforeFirstTick(t *testing.T, start time.Time, what string, cond func() bool) {
	t.Helper()
	waitFor(t, time.Until(start.Add(carrierDNSNegTTL/2)), what+" before the directory's first tick", cond)
}

// requestByCallID returns the request in reqs with Call-ID id.
func requestByCallID(reqs []*sip.Request, id string) *sip.Request {
	for _, r := range reqs {
		if r.CallID().Value() == id {
			return r
		}
	}
	return nil
}

// assertCarrierServes checks the carrier name served by gw both ways
// through FreeSBC: gw's INVITE is admitted and reaches the switch's carrier
// port as name, and the switch's INVITE to ruri reaches gw. Both calls are
// ended with BYE. It runs on the test goroutine only.
func assertCarrierServes(t *testing.T, rig *carrierRig, gw *fakeSwitch, name string, ruri sip.Uri) {
	t.Helper()
	res := gw.call(t, sip.Uri{User: "+15551230000", Host: "example.com"}, rig.publicUDP, phoneOfferSDP(gw.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("INVITE from carrier %s: got %d, want 200", name, res.StatusCode)
	}
	id := res.CallID().Value()
	var got *sip.Request
	waitFor(t, 3*time.Second, "the switch's carrier port to see the INVITE", func() bool {
		got = requestByCallID(rig.cs.received(sip.INVITE), id)
		return got != nil
	})
	if hs := carrierHeaders(got); len(hs) != 1 || hs[0] != name {
		t.Errorf("X-FreeSBC-Carrier = %v, want [%s]", hs, name)
	}
	gw.sendAckTo2xx(t, res)
	if bye := gw.uacBye(t, res); bye.StatusCode != 200 {
		t.Fatalf("BYE from carrier %s: got %d, want 200", name, bye.StatusCode)
	}

	res = rig.fs.call(t, ruri, rig.privateSIP, phoneOfferSDP(rig.fs.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("switch INVITE to carrier %s: got %d, want 200", name, res.StatusCode)
	}
	id = res.CallID().Value()
	waitFor(t, 3*time.Second, "the carrier to see the switch's INVITE", func() bool {
		return requestByCallID(gw.received(sip.INVITE), id) != nil
	})
	rig.fs.sendAckTo2xx(t, res)
	if bye := rig.fs.uacBye(t, res); bye.StatusCode != 200 {
		t.Fatalf("BYE to carrier %s: got %d, want 200", name, bye.StatusCode)
	}
}

// Carriers added by a reload are admitted and reachable at once, a literal
// one and a DNS-named one (resolved at once, not at the directory's next
// tick), while a call through a carrier the reload keeps stays up.
func TestCarrierReloadAddsCarriers(t *testing.T) {
	start := time.Now()
	alpha, beta, named := startGateway(t), startGateway(t), startGateway(t)
	stub := &dnsStub{ips: map[string][]string{"gw.carrier.test": {"127.0.0.1"}}}
	alphaEntry := "alpha: " + alpha.addr
	rig := startCarrierRig(t, alphaEntry, "", func(s *Server) {
		s.carriers.lookupSRV, s.carriers.lookupIP = stub.lookupSRV, stub.lookupIP
	})
	for _, gw := range []*fakeSwitch{alpha, beta, named} {
		rig.upstreams[gw.addr] = gw
	}
	w := watchConfig(t, rig.harness, rig.yaml(alphaEntry, ""))
	betaURI := sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: portOf(beta.addr)}
	namedURI := sip.Uri{User: "+442071234567", Host: "gw.carrier.test", Port: portOf(named.addr)}
	for _, u := range []sip.Uri{betaURI, namedURI} {
		if res := switchRequest(t, rig.fs, sip.INVITE, u, rig.privateSIP); res.StatusCode != 404 {
			t.Fatalf("switch INVITE to %s before the reload: got %d, want 404", u.String(), res.StatusCode)
		}
	}

	// A live call through alpha.
	live := rig.fs.call(t, sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: portOf(alpha.addr)},
		rig.privateSIP, phoneOfferSDP(rig.fs.rtpPort))
	if live.StatusCode != 200 {
		t.Fatalf("call through alpha: got %d, want 200", live.StatusCode)
	}
	rig.fs.sendAckTo2xx(t, live)

	w.mustReload(t, rig.yaml(fmt.Sprintf(`%s, beta: %s, named: "gw.carrier.test:%d"`, alphaEntry, beta.addr, portOf(named.addr)), ""))
	assertCarrierServes(t, rig, beta, "beta", betaURI)
	beforeFirstTick(t, start, "the new DNS-named carrier to resolve", func() bool {
		dest, ok := rig.srv.carriers.snapshot().carrierDest("named")
		return ok && dest == named.addr
	})
	assertCarrierServes(t, rig, named, "named", namedURI)

	waitForDialog(t, rig.harness, live.CallID().Value()) // the call through alpha survived
	if bye := rig.fs.uacBye(t, live); bye.StatusCode != 200 {
		t.Fatalf("BYE on the call through alpha: got %d, want 200", bye.StatusCode)
	}
	if got := requestByCallID(alpha.waitFor(sip.BYE, 1, 3*time.Second), live.CallID().Value()); got == nil {
		t.Error("the BYE never reached alpha")
	}
	waitForRelease(t, rig.harness)
}

// The first tls carrier, added by a reload to an edge with no tls listener
// and no tls carrier, is dialed over the dial listener served since startup
// and named in the synthetic tls side the reload added; its own INVITE on
// that connection is admitted as it.
func TestCarrierReloadAddsFirstTLSCarrier(t *testing.T) {
	pki := newTestPKI(t)
	carrier := startStreamCarrier(t, "tls", tlsServerConf(pki.issue(false, nil, "127.0.0.1")), insecureClient())
	rig := startCarrierRig(t, "", "", nil)
	if _, ok := rig.srv.topo.publicSides()["tls"]; ok {
		t.Fatal("the edge has a tls side before any tls carrier")
	}
	w := watchConfig(t, rig.harness, rig.yaml("", ""))
	w.mustReload(t, rig.yaml(fmt.Sprintf(`tlsco: {host: "127.0.0.1:%d", transport: tls, ca_file: %q}`, carrier.port, pki.caFile()), ""))

	res := rig.fs.call(t, sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: carrier.port}, rig.privateSIP, phoneOfferSDP(rig.fs.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("switch INVITE to the new tls carrier: got %d, want 200", res.StatusCode)
	}
	inv := carrier.waitInbound(t, sip.INVITE)
	if v := inv.Via(); !strings.EqualFold(v.Transport, "TLS") || v.Port != config.DefaultCarrierTLSPort {
		t.Errorf("Via toward the carrier = %s %s:%d, want TLS on the default port", v.Transport, v.Host, v.Port)
	} else if _, ok := v.Params.Get("alias"); !ok {
		t.Errorf("Via %s has no alias parameter although no tls listener exists", v.String())
	}
	rig.fs.sendAckTo2xx(t, res)
	carrier.waitInbound(t, sip.ACK)

	dest := inv.Source() // FreeSBC's end of the connection it opened
	invite := carrier.buildInvite("+442071234567", "+15551230000", "example.com", phoneOfferSDP(carrier.rtpPort))
	in := carrier.do(t, invite, dest)
	if in.StatusCode != 200 {
		t.Fatalf("INVITE from the new tls carrier: got %d, want 200", in.StatusCode)
	}
	if got := rig.cs.waitFor(sip.INVITE, 1, 3*time.Second); len(got) != 1 || len(carrierHeaders(got[0])) != 1 || carrierHeaders(got[0])[0] != "tlsco" {
		t.Errorf("the switch's carrier port saw %v, want one INVITE from tlsco", got)
	}
	sendAck(t, carrier.client, invite, in, dest)
	if bye := carrier.do(t, buildBye(carrier.client, invite, in), dest); bye.StatusCode != 200 {
		t.Fatalf("BYE from the tls carrier: got %d, want 200", bye.StatusCode)
	}
	if bye := rig.fs.uacBye(t, res); bye.StatusCode != 200 {
		t.Fatalf("BYE to the tls carrier: got %d, want 200", bye.StatusCode)
	}
	if n := carrier.ln.accepted(); n != 1 {
		t.Errorf("the carrier accepted %d connections, want 1", n)
	}
	waitForRelease(t, rig.harness)
}

// A carrier removed by a reload: its live call still routes in-dialog
// requests and ends with BYE, the switch's request to its URI is 404, and a
// new INVITE from its address is an ordinary public one, dropped unadmitted.
func TestCarrierReloadRemovesCarrier(t *testing.T) {
	phone := newUDPClient(t) // the carrier's gateway
	alphaEntry := fmt.Sprintf("alpha: %s", phone.local)
	rig := startCarrierRig(t, alphaEntry, "", nil)
	w := watchConfig(t, rig.harness, rig.yaml(alphaEntry, ""))
	offer := phoneOfferSDP(4000)
	invite := phone.buildInvite("+442071234567", "+15551230000", "example.com", offer)
	res := phone.do(t, invite, rig.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("carrier INVITE: got %d, want 200", res.StatusCode)
	}
	sendAck(t, phone, invite, res, rig.publicUDP)
	waitForDialog(t, rig.harness, invite.CallID().Value())

	w.mustReload(t, rig.yaml("far: 198.51.100.7:5060", ""))

	if _, re := auditPhoneReInvite(t, rig.harness, phone, invite, res, 2, offer); re.StatusCode != 200 {
		t.Fatalf("re-INVITE on the removed carrier's call: got %d, want 200", re.StatusCode)
	}
	got := rig.cs.waitFor(sip.INVITE, 2, 3*time.Second)
	if len(got) != 2 {
		t.Fatalf("the switch's carrier port saw %d INVITEs, want 2", len(got))
	}
	if hs := carrierHeaders(got[1]); len(hs) != 1 || hs[0] != "alpha" {
		t.Errorf("re-INVITE X-FreeSBC-Carrier = %v, want [alpha]: the dialog keeps its carrier", hs)
	}
	// The other way: the switch's in-dialog request reaches the carrier.
	toTag, _ := res.To().Params.Get("tag")
	if r := rig.cs.inDialog(t, sip.INFO, got[0], toTag); r.StatusCode != 200 {
		t.Fatalf("INFO from the switch on the removed carrier's call: got %d, want 200", r.StatusCode)
	}
	if bye := phone.do(t, buildBye(phone, invite, res), rig.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE on the removed carrier's call: got %d, want 200", bye.StatusCode)
	}
	if got := rig.cs.waitFor(sip.BYE, 1, 3*time.Second); len(got) != 1 {
		t.Errorf("the switch's carrier port saw %d BYEs, want 1", len(got))
	}
	waitForRelease(t, rig.harness)

	if r := switchRequest(t, rig.fs, sip.INVITE, sip.Uri{User: "+1555", Host: "127.0.0.1", Port: portOf(phone.local)}, rig.privateSIP); r.StatusCode != 404 {
		t.Errorf("switch INVITE to the removed carrier: got %d, want 404", r.StatusCode)
	}
	before := admissionDrops(rig.harness, dropInviteNotAdmitted)
	expectSilence(t, phone, phone.buildInvite("+442071234567", "+15551230000", "example.com", offer), rig.publicUDP)
	if admissionDrops(rig.harness, dropInviteNotAdmitted) == before {
		t.Error("the INVITE from the removed carrier was not counted as invite_not_admitted")
	}
	if n := len(rig.cs.received(sip.INVITE)); n != 2 {
		t.Errorf("the switch's carrier port saw %d INVITEs, want still 2", n)
	}
}

// A call still ringing counts as using its carrier's address (usesRemote),
// so a stream connection to a carrier a reload removed, no longer kept busy
// as a carrier source, is not closed as idle under a call that waits for its
// final response (streamBusy).
func TestRingingCarrierCallUsesRemote(t *testing.T) {
	o := startOutboundRig(t)
	release := make(chan struct{})
	o.carrier.setInviteHook(func(req *sip.Request, tx sip.ServerTransaction) bool {
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		_ = tx.Respond(sip.NewResponseFromRequest(req, 486, "Busy Here", nil))
		return true
	})
	_, final := o.fs.callAsync(t, o.ruri("+442071234567"), o.privateSIP, phoneOfferSDP(o.fs.rtpPort))
	waitFor(t, 3*time.Second, "the ringing call to use the carrier's address", func() bool {
		return o.srv.dialogs.usesRemote("udp", o.carrier.addr)
	})
	close(release)
	if res := <-final; res == nil || res.StatusCode != 486 {
		t.Fatalf("final response = %v, want 486", res)
	}
	waitForRelease(t, o.harness)
}

// A carrier that keeps its name and moves to another host is reached at the
// new host at once, never at the old one, whose URI is no carrier any more.
func TestCarrierReloadMovesCarrier(t *testing.T) {
	start := time.Now()
	gw1, gw2 := startGateway(t), startGateway(t)
	stub := &dnsStub{ips: map[string][]string{"gw1.carrier.test": {"127.0.0.1"}, "gw2.carrier.test": {"127.0.0.1"}}}
	entry := func(host string, gw *fakeSwitch) string { return fmt.Sprintf(`alpha: "%s:%d"`, host, portOf(gw.addr)) }
	rig := startCarrierRig(t, entry("gw1.carrier.test", gw1), "", func(s *Server) {
		s.carriers.lookupSRV, s.carriers.lookupIP = stub.lookupSRV, stub.lookupIP
	})
	rig.upstreams[gw1.addr], rig.upstreams[gw2.addr] = gw1, gw2
	w := watchConfig(t, rig.harness, rig.yaml(entry("gw1.carrier.test", gw1), ""))
	uri1 := sip.Uri{User: "+442071234567", Host: "gw1.carrier.test", Port: portOf(gw1.addr)}
	uri2 := sip.Uri{User: "+442071234567", Host: "gw2.carrier.test", Port: portOf(gw2.addr)}
	waitFor(t, 3*time.Second, "alpha to resolve", func() bool {
		_, ok := rig.srv.carriers.snapshot().carrierDest("alpha")
		return ok
	})
	assertCarrierServes(t, rig, gw1, "alpha", uri1)

	w.mustReload(t, rig.yaml(entry("gw2.carrier.test", gw2), ""))
	if dest, ok := rig.srv.carriers.snapshot().carrierDest("alpha"); ok && dest != gw2.addr {
		t.Fatalf("after the reload alpha is still sent to %s", dest)
	}
	beforeFirstTick(t, start, "alpha to resolve to its new host", func() bool {
		dest, ok := rig.srv.carriers.snapshot().carrierDest("alpha")
		return ok && dest == gw2.addr
	})
	assertCarrierServes(t, rig, gw2, "alpha", uri2)
	if r := switchRequest(t, rig.fs, sip.INVITE, uri1, rig.privateSIP); r.StatusCode != 404 {
		t.Errorf("switch INVITE to alpha's old host: got %d, want 404", r.StatusCode)
	}
	if n := len(gw1.received(sip.INVITE)); n != 1 {
		t.Errorf("the old host saw %d INVITEs, want only the one before the reload", n)
	}
	waitForRelease(t, rig.harness)
}

// edge.carrier_sources added by a reload admits its sources at once, as an
// unknown carrier; removed again, a new INVITE from them is dropped.
func TestCarrierReloadCarrierSources(t *testing.T) {
	phone := newUDPClient(t)
	const far = "far: 198.51.100.7:5060"
	rig := startCarrierRig(t, far, "", nil)
	w := watchConfig(t, rig.harness, rig.yaml(far, ""))

	w.mustReload(t, rig.yaml(far, "127.0.0.1"))
	invite := phone.buildInvite("+442071234567", "+15551230000", "example.com", phoneOfferSDP(4000))
	res := phone.do(t, invite, rig.publicUDP)
	if res.StatusCode != 200 {
		t.Fatalf("INVITE from an added carrier source: got %d, want 200", res.StatusCode)
	}
	if got := rig.cs.waitFor(sip.INVITE, 1, 3*time.Second); len(got) != 1 || len(carrierHeaders(got[0])) != 1 || carrierHeaders(got[0])[0] != config.CarrierUnknown {
		t.Errorf("the switch's carrier port saw %v, want one INVITE from carrier %q", got, config.CarrierUnknown)
	}
	sendAck(t, phone, invite, res, rig.publicUDP)
	if bye := phone.do(t, buildBye(phone, invite, res), rig.publicUDP); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}
	waitForRelease(t, rig.harness)

	w.mustReload(t, rig.yaml(far, ""))
	before := admissionDrops(rig.harness, dropInviteNotAdmitted)
	expectSilence(t, phone, phone.buildInvite("+442071234567", "+15551230000", "example.com", phoneOfferSDP(4000)), rig.publicUDP)
	if admissionDrops(rig.harness, dropInviteNotAdmitted) == before {
		t.Error("the INVITE from a removed carrier source was not counted as invite_not_admitted")
	}
}

// A tls carrier whose ca_file is missing fails the reload: the store keeps
// its snapshot with the failure recorded (config_reload_failed), the edge
// changes nothing, and the running carrier still works.
func TestCarrierReloadMissingCAFileFails(t *testing.T) {
	gw := startGateway(t)
	alphaEntry := "alpha: " + gw.addr
	rig := startCarrierRig(t, alphaEntry, "", nil)
	rig.upstreams[gw.addr] = gw
	w := watchConfig(t, rig.harness, rig.yaml(alphaEntry, ""))
	running, view := rig.store.Current(), rig.srv.carriers.snapshot().carrierView

	bad := alphaEntry + `, tlsco: {host: "127.0.0.1:5061", transport: tls, ca_file: "/nonexistent/ca.pem"}`
	if w.reload(t, rig.yaml(bad, "")) {
		t.Fatal("a reload with a missing ca_file was published")
	}
	if e := rig.store.ReloadStatus().LastError; !strings.Contains(e, "edge.carriers.tlsco") {
		t.Errorf("reload error = %q, want it to name edge.carriers.tlsco", e)
	}
	if rig.store.Current() != running {
		t.Error("the store replaced its snapshot after a failed reload")
	}
	if rig.srv.carriers.snapshot().carrierView != view {
		t.Error("the edge swapped its carrier view after a failed reload")
	}
	if _, ok := rig.srv.topo.publicSides()["tls"]; ok {
		t.Error("a failed reload added a tls side")
	}
	assertCarrierServes(t, rig, gw, "alpha", sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: portOf(gw.addr)})
	waitForRelease(t, rig.harness)
}

// Carriers are checked against the listeners the process runs, not the
// candidate's: a udp carrier added with a new edge.listen.udp, on a process
// without a udp listener, fails the reload.
func TestCarrierReloadNeedsRunningListener(t *testing.T) {
	pub, priv := freePort(t), freePort(t)
	yaml := harnessYAML(t, []string{fmt.Sprintf("127.0.0.1:%d", freePort(t))}, pub, 0, 0, nextMediaBase(t), "")
	tcpOnly := strings.Replace(yaml, fmt.Sprintf("listen: {udp: %d}", pub), fmt.Sprintf("listen: {tcp: %d}", pub), 1)
	h := newHarness(t, tcpOnly, priv)
	h.run()
	w := watchConfig(t, h, tcpOnly)
	running := h.store.Current()

	next := strings.Replace(tcpOnly, fmt.Sprintf("listen: {tcp: %d}", pub), fmt.Sprintf("listen: {tcp: %d, udp: %d}", pub, freePort(t)), 1)
	next = strings.Replace(next, "edge:\n", "edge:\n  carriers: {b: 198.51.100.4}\n", 1)
	if w.reload(t, next) {
		t.Fatal("a udp carrier the running process cannot serve was published")
	}
	if e := h.store.ReloadStatus().LastError; !strings.Contains(e, "edge.carriers.b: a udp carrier requires edge.listen.udp") {
		t.Errorf("reload error = %q, want the udp listener the process lacks", e)
	}
	if h.store.Current() != running {
		t.Error("the store replaced its snapshot after a failed reload")
	}
	if len(h.srv.carriers.snapshot().carriers) != 0 {
		t.Error("the edge took the carrier of a failed reload")
	}
}

// Reloads that add and remove carriers and sources run while calls cross
// a carrier they keep (and -race watches the swaps against the requests).
func TestCarrierReloadDuringCalls(t *testing.T) {
	gw := startGateway(t)
	alphaEntry := "alpha: " + gw.addr
	rig := startCarrierRig(t, alphaEntry, "", nil)
	rig.upstreams[gw.addr] = gw
	w := watchConfig(t, rig.harness, rig.yaml(alphaEntry, ""))
	configs := []string{
		rig.yaml(fmt.Sprintf(`%s, beta: {host: "127.0.0.1:%d", transport: tcp}`, alphaEntry, freePort(t)), "198.51.100.0/24"),
		rig.yaml(alphaEntry, ""),
	}
	var reloads atomic.Int32
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if !w.reload(t, configs[i%len(configs)]) {
				t.Errorf("reload %d failed: %s", i, rig.store.ReloadStatus().LastError)
				return
			}
			reloads.Add(1)
		}
	}()
	t.Cleanup(func() { close(stop); <-done })

	uri := sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: portOf(gw.addr)}
	for reloads.Load() < 4 {
		assertCarrierServes(t, rig, gw, "alpha", uri)
	}
	waitForRelease(t, rig.harness)
}
