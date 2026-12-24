package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/freesbc/freesbc/internal/config"
)

// ask makes one asked reload of the watched file and returns its outcome.
func (w *watchedConfig) ask(t *testing.T) config.ReloadStatus {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := w.store.AskReload(ctx)
	if err != nil {
		t.Fatalf("AskReload: %v", err)
	}
	select {
	case st := <-result:
		return st
	case <-ctx.Done():
		t.Fatal("the request was never answered")
		return config.ReloadStatus{}
	}
}

// A client pair renewed in place loads on an asked reload: the open
// connection to the carrier and the call on it stay, and the next connection
// presents the new certificate.
func TestAskedReloadRenewsCarrierClientPair(t *testing.T) {
	pki := newTestPKI(t)
	current, renewed := pki.issue(true, nil), pki.issue(true, nil)
	var mu sync.Mutex
	var presented []*big.Int // one serial per handshake
	serverConf := tlsServerConf(pki.issue(false, nil, "127.0.0.1"))
	serverConf.ClientAuth, serverConf.ClientCAs = tls.RequireAndVerifyClientCert, pki.pool()
	serverConf.VerifyConnection = func(cs tls.ConnectionState) error {
		mu.Lock()
		defer mu.Unlock()
		presented = append(presented, cs.PeerCertificates[0].SerialNumber)
		return nil
	}
	serials := func() string {
		mu.Lock()
		defer mu.Unlock()
		return fmt.Sprint(presented)
	}
	carrier := startStreamCarrier(t, "tls", serverConf, insecureClient())
	entry := fmt.Sprintf(`tlsco: {host: "127.0.0.1:%d", transport: tls, ca_file: %q, client_cert: %q, client_key: %q}`,
		carrier.port, pki.caFile(), current.certFile, current.keyFile)
	rig := startCarrierRig(t, entry, "", nil)
	w := watchConfig(t, rig.harness, rig.yaml(entry, ""))
	ruri := sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: carrier.port}
	call := func() *sip.Response {
		t.Helper()
		res := rig.fs.call(t, ruri, rig.privateSIP, phoneOfferSDP(rig.fs.rtpPort))
		if res.StatusCode != 200 {
			t.Fatalf("switch INVITE to the tls carrier: got %d, want 200", res.StatusCode)
		}
		rig.fs.sendAckTo2xx(t, res)
		carrier.waitInbound(t, sip.ACK)
		return res
	}
	live := call()
	before := serials()

	for to, from := range map[string]string{current.certFile: renewed.certFile, current.keyFile: renewed.keyFile} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if st := w.ask(t); st.LastError != "" {
		t.Fatalf("asked reload: %s", st.LastError)
	}
	second := call()
	if n := carrier.ln.accepted(); n != 1 || serials() != before {
		t.Errorf("after the reload: %d connections with serials %s, want the open one kept", n, serials())
	}
	for _, res := range []*sip.Response{second, live} {
		if bye := rig.fs.uacBye(t, res); bye.StatusCode != 200 {
			t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
		}
		carrier.waitInbound(t, sip.BYE)
	}

	carrier.ln.closeAccepted()
	waitFor(t, 5*time.Second, "FreeSBC to notice the closed connection", func() bool {
		c, err := rig.srv.srv.TransportLayer().GetConnection("tls", carrier.ln.Addr().String())
		if err == nil && c != nil {
			_, _ = c.TryClose()
			return false
		}
		return true
	})
	third := call()
	leafOf, err := x509.ParseCertificate(renewed.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n, last := len(presented), presented[len(presented)-1]
	mu.Unlock()
	if n != 2 || last.Cmp(leafOf.SerialNumber) != 0 {
		t.Errorf("serials presented %s, want the second handshake to carry the renewed %s", serials(), leafOf.SerialNumber)
	}
	if bye := rig.fs.uacBye(t, third); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}
	waitForRelease(t, rig.harness)
}

// A file event with the carriers unchanged reads no certificate, so it does
// not fail over one that is gone; an asked reload reads them all, refuses with
// the file's name and leaves the edge as it was.
func TestAskedReloadReadsUnchangedCarrierFiles(t *testing.T) {
	pki := newTestPKI(t)
	ca := pki.caFile()
	carrier := startStreamCarrier(t, "tls", tlsServerConf(pki.issue(false, nil, "127.0.0.1")), insecureClient())
	entry := fmt.Sprintf(`tlsco: {host: "127.0.0.1:%d", transport: tls, ca_file: %q}`, carrier.port, ca)
	rig := startCarrierRig(t, entry, "", nil)
	yaml := rig.yaml(entry, "")
	w := watchConfig(t, rig.harness, yaml)
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}

	edited := yaml + "  ban: 99m\n" // into the shield section
	w.mustReload(t, edited)
	running, view := w.store.Current(), rig.srv.carriers.snapshot().carrierView

	st := w.ask(t)
	if st.LastError == "" || st.Partial || st.FailedSHA256 != st.SHA256 || st.SHA256 != config.Sum([]byte(edited)) {
		t.Errorf("status = %+v, want the running bytes refused", st)
	}
	if !strings.Contains(st.LastError, "edge.carriers.tlsco") || !strings.Contains(st.LastError, ca) {
		t.Errorf("error %q does not name the carrier and the file", st.LastError)
	}
	if w.store.Current() != running || rig.srv.carriers.snapshot().carrierView != view {
		t.Error("a refused reload changed what the process runs")
	}
	res := rig.fs.call(t, sip.Uri{User: "+442071234567", Host: "127.0.0.1", Port: carrier.port}, rig.privateSIP, phoneOfferSDP(rig.fs.rtpPort))
	if res.StatusCode != 200 {
		t.Fatalf("a call after the refusal: got %d, want 200", res.StatusCode)
	}
	rig.fs.sendAckTo2xx(t, res)
	if bye := rig.fs.uacBye(t, res); bye.StatusCode != 200 {
		t.Fatalf("BYE: got %d, want 200", bye.StatusCode)
	}

	if err := os.WriteFile(ca, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := w.ask(t); st.LastError != "" {
		t.Errorf("asked reload with the file back: %s", st.LastError)
	}
	waitForRelease(t, rig.harness)
}

// An asked reload builds the carrier view again and keeps the DNS answers of
// the carriers it did not change: nothing is looked up a second time.
func TestAskedReloadKeepsDNSAnswers(t *testing.T) {
	gw := startGateway(t)
	stub := &dnsStub{ips: map[string][]string{"gw.carrier.test": {"127.0.0.1"}}}
	entry := fmt.Sprintf(`named: "gw.carrier.test:%d"`, portOf(gw.addr))
	rig := startCarrierRig(t, entry, "", func(s *Server) {
		s.carriers.lookupSRV, s.carriers.lookupIP = stub.lookupSRV, stub.lookupIP
	})
	w := watchConfig(t, rig.harness, rig.yaml(entry, ""))
	resolved := func() bool {
		dest, ok := rig.srv.carriers.snapshot().carrierDest("named")
		return ok && dest == gw.addr
	}
	waitFor(t, 3*time.Second, "the carrier to resolve", resolved)
	lookups := func() int {
		stub.mu.Lock()
		defer stub.mu.Unlock()
		return len(stub.srvCalls) + len(stub.ipCalls)
	}
	before, view := lookups(), rig.srv.carriers.snapshot().carrierView
	if st := w.ask(t); st.LastError != "" {
		t.Fatalf("asked reload: %s", st.LastError)
	}
	if rig.srv.carriers.snapshot().carrierView == view {
		t.Error("the carrier view was not built again")
	}
	if !resolved() {
		t.Error("the resolved address was dropped")
	}
	time.Sleep(200 * time.Millisecond) // a dropped entry is looked up at once
	if after := lookups(); after != before {
		t.Errorf("%d lookups after the reload, want none", after-before)
	}
}
