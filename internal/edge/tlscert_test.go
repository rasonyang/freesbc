package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func tlsTestServer(t *testing.T, cert, key string) *Server {
	t.Helper()
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
public: {ip: 127.0.0.1}
private: {ip: 192.0.2.250}
tls: {cert: %q, key: %q}
edge:
  switch: [127.0.0.1:5060]
  listen: {udp: %d, wss: %d}
`, cert, key, nextPort(t), nextPort(t))))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(config.NewStore(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithPrivateAddr(netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", nextPort(t)))))
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// writeTestTLSNamed writes a freshly generated self-signed ECDSA certificate
// with the given common name and notAfter (plus an optional intermediate CA
// certificate appended to the chain) to dir/cert.pem and dir/key.pem.
func writeTestTLSNamed(t testing.TB, dir, cn string, notAfter time.Time, intermediateCN string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"sbc.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if intermediateCN != "" {
		certPEM = append(certPEM, makeIntermediatePEM(t, intermediateCN)...)
	}
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func makeIntermediatePEM(t testing.TB, cn string) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

// dialPeerCerts completes a TLS handshake to addr with the given ServerName
// (empty sends no SNI) and returns the peer certificate chain presented.
func dialPeerCerts(t *testing.T, addr, serverName string) []*x509.Certificate {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // self-signed test listener
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
	})
	if err != nil {
		t.Fatalf("tls dial %s (sni=%q): %v", addr, serverName, err)
	}
	certs := conn.ConnectionState().PeerCertificates
	_ = conn.Close()
	if len(certs) == 0 {
		t.Fatalf("tls dial %s: no peer certificates", addr)
	}
	return certs
}

// The leaf of the pair a wss listener loads is kept for the admin surface,
// with the transport that loaded it; before any load there is none.
func TestTLSCertKeptOnLoad(t *testing.T) {
	cert, key := writeTestTLS(t, t.TempDir())
	srv := tlsTestServer(t, cert, key)
	if info := srv.TLSCert(); info.Leaf != nil {
		t.Fatal("leaf set before any listener loaded the pair")
	}
	l, err := srv.openListener("wss", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(nextPort(t))).String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info := srv.TLSCert()
	if info.Leaf == nil || info.Leaf.Subject.CommonName != "freesbc-test" || info.LoadedAt.IsZero() {
		t.Fatalf("TLSCert = %+v", info)
	}
	if len(info.Users) != 1 || info.Users[0] != "wss" {
		t.Fatalf("users = %v, want [wss]", info.Users)
	}
	if info.DiskDiffers || info.DiskError != "" {
		t.Fatalf("unexpected disk status: %+v", info)
	}
}

// A malformed certificate or key still fails the bind, and no leaf is kept.
func TestTLSMalformedPairFailsBind(t *testing.T) {
	cert, key := writeTestTLS(t, t.TempDir())
	if err := os.WriteFile(cert, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := tlsTestServer(t, cert, key)
	if _, err := srv.openListener("wss", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(nextPort(t))).String()); err == nil {
		t.Fatal("malformed certificate did not fail the listener")
	}
	if info := srv.TLSCert(); info.Leaf != nil {
		t.Fatal("leaf kept for a pair that failed to load")
	}
}

// Concurrent UseTLS calls (edge listeners and remote admin starting together)
// load the pair once safely and record every listener in deterministic order.
func TestTLSCertConcurrentUseTLS(t *testing.T) {
	cert, key := writeTestTLS(t, t.TempDir())
	srv := tlsTestServer(t, cert, key)
	users := []string{"admin", "wss", "tls"}
	var wg sync.WaitGroup
	errs := make(chan error, len(users))
	for _, u := range users {
		u := u
		wg.Add(1)
		go func() {
			defer wg.Done()
			getCert, err := srv.UseTLS(u)
			if err != nil {
				errs <- err
				return
			}
			c, err := getCert(&tls.ClientHelloInfo{})
			if err != nil || c == nil || c.Leaf == nil {
				errs <- fmt.Errorf("%s: getCert = %v, %v", u, c, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	info := srv.TLSCert()
	if !slices.Equal(info.Users, []string{"tls", "wss", "admin"}) {
		t.Fatalf("users = %v, want [tls wss admin]", info.Users)
	}
}

func startTLSRotationHarness(t *testing.T, dir, cert, key string, opts ...Option) (srv *Server, tlsAddr, wssAddr string, logs *syncBuffer) {
	t.Helper()
	fsAddr := fmt.Sprintf("127.0.0.1:%d", nextPort(t))
	fs := startFakeSwitch(t, fsAddr)
	pubUDP := nextPort(t)
	pubTLS := nextPort(t)
	pubWSS := nextPort(t)
	priv := nextPort(t)
	mediaBase := nextMediaBase(t)
	// No admin: section: rotation must work without admin.
	yml := fmt.Sprintf(`
public: {ip: 127.0.0.1}
private: {ip: %s}
rtp: "%d-%d"
tls: {cert: %q, key: %q}
edge:
  switch: [%s]
  listen: {udp: %d, tls: %d, wss: %d}
shield:
  rate_limit: "5000/s per_ip"
  carrier_rate_limit: "5000/s per_ip"
`, harnessPrivatePlaceholder, mediaBase, mediaBase+mediaWindow-1, cert, key, fsAddr, pubUDP, pubTLS, pubWSS)
	logs = &syncBuffer{}
	h := newHarnessLog(t, yml, priv, slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}), opts...)
	h.fs = fs
	h.run()
	tlsAddr = fmt.Sprintf("127.0.0.1:%d", pubTLS)
	wssAddr = fmt.Sprintf("127.0.0.1:%d", pubWSS)
	return h.srv, tlsAddr, wssAddr, logs
}

// Replacing the top-level tls pair on disk and running a check serves the new
// leaf to new TLS and WSS connections (with and without SNI), keeps pre-swap
// TLS and WSS connections working, updates TLSCert(), logs the swap at Info
// without leaking key/PEM material, and needs no admin: section.
func TestTLSCertRotationTLSAndWSS(t *testing.T) {
	dir := t.TempDir()
	oldNotAfter := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	cert, key := writeTestTLSNamed(t, dir, "old.example.test", oldNotAfter, "")
	srv, tlsAddr, wssAddr, logs := startTLSRotationHarness(t, dir, cert, key)

	// Verify initial leaf on both listeners, including without SNI.
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "old.example.test" {
		t.Fatalf("initial tls (no SNI) CN = %q, want old.example.test", got)
	}
	if got := dialPeerCerts(t, wssAddr, "")[0].Subject.CommonName; got != "old.example.test" {
		t.Fatalf("initial wss (no SNI) CN = %q, want old.example.test", got)
	}

	// Open real TLS and WSS SIP clients BEFORE the swap and register over them.
	tlsClient := newTLSClient(t)
	wssClient := newWSSClient(t)
	aliceAuth := `Digest username="alice", realm="example.test", nonce="n1", uri="sip:example.test", response="ok"`
	bobAuth := `Digest username="bob", realm="example.test", nonce="n1", uri="sip:example.test", response="ok"`

	if res := tlsClient.do(t, tlsClient.buildRegister("alice", "example.test", 60, aliceAuth), tlsAddr); res.StatusCode != 200 {
		t.Fatalf("pre-swap tls REGISTER = %d, want 200", res.StatusCode)
	}
	if res := wssClient.do(t, wssClient.buildRegister("bob", "example.test", 60, bobAuth), wssAddr); res.StatusCode != 200 {
		t.Fatalf("pre-swap wss REGISTER = %d, want 200", res.StatusCode)
	}

	beforeInfo := srv.TLSCert()
	if beforeInfo.Leaf.Subject.CommonName != "old.example.test" {
		t.Fatalf("before swap leaf = %q", beforeInfo.Leaf.Subject.CommonName)
	}

	// Replace the pair on disk and run a check.
	newNotAfter := time.Now().Add(80 * 24 * time.Hour).Truncate(time.Second)
	writeTestTLSNamed(t, dir, "new.example.test", newNotAfter, "")
	srv.tls.check()

	// New TLS (with and without SNI) and new WSS (without SNI) connections get the new leaf.
	if got := dialPeerCerts(t, tlsAddr, "sbc.example.test")[0].Subject.CommonName; got != "new.example.test" {
		t.Fatalf("post-swap tls (with SNI) CN = %q, want new.example.test", got)
	}
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "new.example.test" {
		t.Fatalf("post-swap tls (no SNI) CN = %q, want new.example.test", got)
	}
	if got := dialPeerCerts(t, wssAddr, "")[0].Subject.CommonName; got != "new.example.test" {
		t.Fatalf("post-swap wss (no SNI) CN = %q, want new.example.test", got)
	}

	// Connections opened before the swap keep working.
	if res := tlsClient.do(t, tlsClient.buildRegister("alice", "example.test", 60, aliceAuth), tlsAddr); res.StatusCode != 200 {
		t.Fatalf("post-swap existing tls connection REGISTER = %d, want 200", res.StatusCode)
	}
	if res := wssClient.do(t, wssClient.buildRegister("bob", "example.test", 60, bobAuth), wssAddr); res.StatusCode != 200 {
		t.Fatalf("post-swap existing wss connection REGISTER = %d, want 200", res.StatusCode)
	}

	// TLSCert reports the new leaf, updated load time, and clear disk status.
	afterInfo := srv.TLSCert()
	if afterInfo.Leaf.Subject.CommonName != "new.example.test" || !afterInfo.LoadedAt.After(beforeInfo.LoadedAt) {
		t.Fatalf("after swap TLSCert = %+v (before LoadedAt %v)", afterInfo, beforeInfo.LoadedAt)
	}
	if afterInfo.DiskDiffers || afterInfo.DiskError != "" {
		t.Fatalf("after swap disk status = %+v, want clear", afterInfo)
	}
	if !slices.Equal(afterInfo.Users, []string{"tls", "wss"}) {
		t.Fatalf("users = %v, want [tls wss]", afterInfo.Users)
	}

	// Swap is logged at Info with subject and not-after, never key or PEM.
	logText := logs.String()
	for _, want := range []string{"TLS certificate reloaded", "new.example.test", newNotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(logText, want) {
			t.Errorf("logs missing %q:\n%s", want, logText)
		}
	}
	for _, forbid := range []string{"BEGIN", "PRIVATE"} {
		if strings.Contains(logText, forbid) {
			t.Errorf("logs leak %q:\n%s", forbid, logText)
		}
	}

	// Checking again with the same pair leaves LoadedAt unchanged.
	srv.tls.check()
	if sameInfo := srv.TLSCert(); !sameInfo.LoadedAt.Equal(afterInfo.LoadedAt) {
		t.Fatalf("same pair check changed LoadedAt from %v to %v", afterInfo.LoadedAt, sameInfo.LoadedAt)
	}
}

// A corrected intermediate certificate (same leaf, different chain) is applied.
func TestTLSCertRotationIntermediateChainChange(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestTLSNamed(t, dir, "chain.example.test", time.Now().Add(60*24*time.Hour), "inter-old")
	srv, tlsAddr, _, _ := startTLSRotationHarness(t, dir, cert, key)

	certs := dialPeerCerts(t, tlsAddr, "")
	if len(certs) != 2 || certs[0].Subject.CommonName != "chain.example.test" || certs[1].Subject.CommonName != "inter-old" {
		t.Fatalf("initial chain = %d certs, want [chain.example.test, inter-old]", len(certs))
	}

	// Keep the exact same leaf PEM and key, replace only the intermediate.
	rawCert, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	leafBlk, _ := pem.Decode(rawCert)
	if leafBlk == nil {
		t.Fatal("decode leaf block")
	}
	updated := append(pem.EncodeToMemory(leafBlk), makeIntermediatePEM(t, "inter-new")...)
	if err := os.WriteFile(cert, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.tls.check()

	certs = dialPeerCerts(t, tlsAddr, "")
	if len(certs) != 2 || certs[0].Subject.CommonName != "chain.example.test" || certs[1].Subject.CommonName != "inter-new" {
		t.Fatalf("after intermediate swap chain = %d certs (%q, %q), want inter-new",
			len(certs), certs[0].Subject.CommonName, certs[len(certs)-1].Subject.CommonName)
	}
}

// A broken cert file and a mismatched cert/key each leave the old leaf served
// with the right disk status and deduplicated Warn logs; a later valid pair
// recovers and clears all errors.
func TestTLSCertRotationFailuresAndRecovery(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestTLSNamed(t, dir, "old.example.test", time.Now().Add(60*24*time.Hour), "")
	srv, tlsAddr, _, logs := startTLSRotationHarness(t, dir, cert, key)

	// 1. Unparsable cert file: old leaf stays served, differs=false, err!= "".
	if err := os.WriteFile(cert, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.tls.check()
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "old.example.test" {
		t.Fatalf("after garbage cert CN = %q, want old.example.test", got)
	}
	info := srv.TLSCert()
	if info.DiskDiffers || info.DiskError == "" {
		t.Fatalf("after garbage cert status = %+v, want differs=false err!=empty", info)
	}
	warns1 := strings.Count(logs.String(), "TLS certificate reload failed")
	if warns1 != 1 {
		t.Fatalf("warn count = %d, want 1", warns1)
	}
	// Repeating the same failure logs no duplicate Warn.
	srv.tls.check()
	if warns2 := strings.Count(logs.String(), "TLS certificate reload failed"); warns2 != 1 {
		t.Fatalf("duplicate warn logged: count = %d, want 1", warns2)
	}

	// 2. Missing cert file: error changes -> new Warn, differs=false, err!="".
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	srv.tls.check()
	info = srv.TLSCert()
	if info.DiskDiffers || info.DiskError == "" {
		t.Fatalf("after missing cert status = %+v, want differs=false err!=empty", info)
	}
	if warns := strings.Count(logs.String(), "TLS certificate reload failed"); warns != 2 {
		t.Fatalf("changed error did not warn: count = %d, want 2", warns)
	}

	// 3. Mismatched cert/key (new valid cert with old key): old leaf stays
	// served, differs=true AND err!="".
	stageDir := t.TempDir()
	newCert, newKey := writeTestTLSNamed(t, stageDir, "new.example.test", time.Now().Add(90*24*time.Hour), "")
	newCertBytes, err := os.ReadFile(newCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, newCertBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.tls.check()
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "old.example.test" {
		t.Fatalf("after mismatched pair CN = %q, want old.example.test", got)
	}
	info = srv.TLSCert()
	if !info.DiskDiffers || info.DiskError == "" {
		t.Fatalf("after mismatched pair status = %+v, want differs=true err!=empty", info)
	}

	// 4. Write the matching key: next check applies the new pair and clears both.
	newKeyBytes, err := os.ReadFile(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, newKeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.tls.check()
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "new.example.test" {
		t.Fatalf("after recovery CN = %q, want new.example.test", got)
	}
	info = srv.TLSCert()
	if info.Leaf.Subject.CommonName != "new.example.test" || info.DiskDiffers || info.DiskError != "" {
		t.Fatalf("after recovery status = %+v, want new leaf and clear disk status", info)
	}
	if strings.Contains(logs.String(), "BEGIN") || strings.Contains(logs.String(), "PRIVATE") {
		t.Fatalf("logs leaked key/PEM material:\n%s", logs.String())
	}
}

// The background periodic check runs for the lifetime of the edge (with no
// admin: section), applies a renewal automatically, and stops cleanly on
// shutdown.
func TestTLSCertPeriodicCheckAndShutdown(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestTLSNamed(t, dir, "old.example.test", time.Now().Add(60*24*time.Hour), "")
	fsAddr := fmt.Sprintf("127.0.0.1:%d", nextPort(t))
	startFakeSwitch(t, fsAddr)
	pubUDP := nextPort(t)
	pubTLS := nextPort(t)
	priv := nextPort(t)
	mediaBase := nextMediaBase(t)
	yml := fmt.Sprintf(`
public: {ip: 127.0.0.1}
private: {ip: %s}
rtp: "%d-%d"
tls: {cert: %q, key: %q}
edge:
  switch: [%s]
  listen: {udp: %d, tls: %d}
`, harnessPrivatePlaceholder, mediaBase, mediaBase+mediaWindow-1, cert, key, fsAddr, pubUDP, pubTLS)
	cfg, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(config.NewStore(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithPrivateAddr(netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", priv))),
		WithTLSCheckInterval(20*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	select {
	case <-srv.ready:
	case err := <-done:
		t.Fatalf("Run exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("edge never became ready")
	}

	tlsAddr := fmt.Sprintf("127.0.0.1:%d", pubTLS)
	if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got != "old.example.test" {
		t.Fatalf("initial CN = %q, want old.example.test", got)
	}
	writeTestTLSNamed(t, dir, "periodic.example.test", time.Now().Add(80*24*time.Hour), "")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := dialPeerCerts(t, tlsAddr, "")[0].Subject.CommonName; got == "periodic.example.test" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("periodic check never rotated the certificate")
		}
		time.Sleep(25 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run after cancel = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
