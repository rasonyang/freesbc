package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// writeTLSPair writes a self-signed ECDSA leaf valid until notAfter to
// dir/cert.pem and its key to dir/key.pem. With chain, a CA certificate is
// appended after the leaf, as a chain file has it.
func writeTLSPair(t *testing.T, dir, cn string, notAfter time.Time, chain bool) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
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
	if chain {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ca := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "chain-ca"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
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

func loadPair(t *testing.T, certPath, keyPath string) tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
	}
	return pair
}

// tlsServerWithState builds a server whose Deps.TLSCert reads from a mutable
// state cell, mirroring what edge.Server.TLSCert provides.
func tlsServerWithState(t *testing.T, certPath, keyPath string, state *atomic.Pointer[TLSCertInfo]) *Server {
	t.Helper()
	deps := emptyDeps()
	deps.TLSCert = func() TLSCertInfo {
		if p := state.Load(); p != nil {
			return *p
		}
		return TLSCertInfo{}
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	cfg := &config.AdminConfig{Listen: "127.0.0.1:0", PasswordHash: string(hash)}
	return New(cfg, &config.TLSConfig{Cert: certPath, Key: keyPath}, config.NewStore(mustCfg(t)), deps,
		slog.New(slog.NewTextHandler(io.Discard, nil)), "")
}

// tlsServer builds a server whose Deps.TLSCert reports the pair on disk as
// loaded now, as the edge does at bind.
func tlsServer(t *testing.T, certPath, keyPath string) *Server {
	t.Helper()
	pair := loadPair(t, certPath, keyPath)
	var state atomic.Pointer[TLSCertInfo]
	state.Store(&TLSCertInfo{Leaf: pair.Leaf, LoadedAt: time.Now(), Listeners: []string{"wss"}})
	return tlsServerWithState(t, certPath, keyPath, &state)
}

func getTLS(t *testing.T, s *Server) (TLSResponse, string) {
	t.Helper()
	raw := string(authGET(t, s, "/api/tls"))
	var b TLSResponse
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		t.Fatalf("decode %q: %v", raw, err)
	}
	return b, raw
}

// Valid, expiring and expired leaves report the right days, verdicts and
// banner thresholds, and the response never carries the key or a PEM body.
func TestAPITLSExpiry(t *testing.T) {
	cases := []struct {
		name     string
		left     time.Duration
		days     int
		expired  bool
		expiring bool
	}{
		{"valid", 90*24*time.Hour + time.Hour, 90, false, false},
		{"exactly30d", 30*24*time.Hour + time.Hour, 30, false, false},
		{"expiring", 10*24*time.Hour + time.Hour, 10, false, true},
		{"almost10d", 10*24*time.Hour - time.Hour, 9, false, true},
		{"expired", -(2*24*time.Hour + time.Hour), -2, true, false},
		{"expired3d4m", -(3*24*time.Hour + 4*time.Minute), -3, true, false},
		{"expiredHours", -5 * time.Hour, 0, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert, key := writeTLSPair(t, t.TempDir(), "sbc.example.test", time.Now().Add(c.left), false)
			b, raw := getTLS(t, tlsServer(t, cert, key))
			if !b.Loaded || b.DaysToExpiry != c.days || b.Expired != c.expired || b.ExpiringSoon != c.expiring {
				t.Fatalf("got loaded=%v days=%d expired=%v soon=%v, want days=%d expired=%v soon=%v",
					b.Loaded, b.DaysToExpiry, b.Expired, b.ExpiringSoon, c.days, c.expired, c.expiring)
			}
			if b.Subject != "sbc.example.test" || b.KeyType != "ECDSA" || b.KeyCurve != "P-256" || b.KeySize != 256 ||
				len(b.Fingerprint) != 95 || b.CertFile != cert || b.KeyFile != key ||
				strings.Join(b.SANs, ",") != "sbc.example.test,127.0.0.1" || strings.Join(b.Listeners, ",") != "wss" ||
				b.DiskDiffers || b.DiskError != "" {
				t.Fatalf("unexpected body: %s", raw)
			}
			if strings.Contains(raw, "BEGIN") || strings.Contains(raw, "PRIVATE") {
				t.Fatalf("response leaks key or PEM material: %s", raw)
			}
		})
	}
}

// A chain file's leaf is its first certificate.
func TestAPITLSChainFileLeafIsFirst(t *testing.T) {
	cert, key := writeTLSPair(t, t.TempDir(), "leaf.example.test", time.Now().Add(60*24*time.Hour), true)
	b, _ := getTLS(t, tlsServer(t, cert, key))
	if b.Subject != "leaf.example.test" || strings.Contains(b.Issuer, "chain-ca") || b.DiskDiffers {
		t.Fatalf("chain file reported %+v", b)
	}
}

// With nothing loaded the endpoint answers {"loaded": false}, and other
// methods are refused.
func TestAPITLSNotConfigured(t *testing.T) {
	s := testServer(t)
	if got := strings.TrimSpace(string(authGET(t, s, "/api/tls"))); got != `{"loaded":false}` {
		t.Fatalf("got %s", got)
	}
	if rr := authREQ(t, s, "POST", "/api/tls", ""); rr.Code != 405 {
		t.Fatalf("POST got %d want 405", rr.Code)
	}
	// tls configured but no listener loaded it: still nothing.
	deps := emptyDeps()
	deps.TLSCert = func() TLSCertInfo { return TLSCertInfo{} }
	s2 := New(&config.AdminConfig{Listen: "127.0.0.1:0", PasswordHash: s.cfg.PasswordHash},
		&config.TLSConfig{Cert: "c", Key: "k"}, config.NewStore(mustCfg(t)), deps, slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	if got := strings.TrimSpace(string(authGET(t, s2, "/api/tls"))); got != `{"loaded":false}` {
		t.Fatalf("got %s", got)
	}
}

func TestAPITLSRequiresAuth(t *testing.T) {
	rr := httptest.NewRecorder()
	testServer(t).handler().ServeHTTP(rr, newReq("GET", "/api/tls", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d want 401", rr.Code)
	}
}

// Remote admin HTTPS obtains its certificate through Deps.UseTLS (never
// loading the files itself), serves a swapped leaf without a restart even
// when a client sends no SNI, and fails Run if Deps.UseTLS returns an error.
func TestAdminRunServesRotatedTLS(t *testing.T) {
	dir := t.TempDir()
	notAfter1 := time.Now().Add(40 * 24 * time.Hour).Truncate(time.Second)
	cert1Path, key1Path := writeTLSPair(t, dir, "old-admin.example.test", notAfter1, false)
	pair1 := loadPair(t, cert1Path, key1Path)

	var (
		mu       sync.Mutex
		cur      *tls.Certificate
		loadedAt time.Time
		users    []string
	)
	deps := emptyDeps()
	deps.UseTLS = func() (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
		mu.Lock()
		cur = &pair1
		loadedAt = time.Now().Add(-time.Minute).Truncate(time.Second)
		users = []string{"admin"}
		mu.Unlock()
		return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			return cur, nil
		}, nil
	}
	deps.TLSCert = func() TLSCertInfo {
		mu.Lock()
		defer mu.Unlock()
		if cur == nil {
			return TLSCertInfo{}
		}
		return TLSCertInfo{Leaf: cur.Leaf, LoadedAt: loadedAt, Listeners: append([]string(nil), users...)}
	}

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	cfg := &config.AdminConfig{Listen: "127.0.0.1:10101", AllowRemote: true, PasswordHash: string(hash)}
	s := New(cfg, &config.TLSConfig{Cert: cert1Path, Key: key1Path}, config.NewStore(mustCfg(t)), deps,
		slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	dialCN := func() string {
		deadline := time.Now().Add(5 * time.Second)
		for {
			// Empty ServerName: client sends no SNI.
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", cfg.Listen,
				&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
			if err == nil {
				cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName
				_ = conn.Close()
				return cn
			}
			if time.Now().After(deadline) {
				t.Fatalf("tls dial %s: %v", cfg.Listen, err)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}

	httpsGet := func(path string) string {
		t.Helper()
		cli := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
			},
		}
		req, err := http.NewRequest("GET", "https://"+cfg.Listen+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d body=%s", path, resp.StatusCode, body)
		}
		return string(body)
	}

	if got := dialCN(); got != "old-admin.example.test" {
		t.Fatalf("initial HTTPS (no SNI) CN = %q, want old-admin.example.test", got)
	}
	var b1 TLSResponse
	if err := json.Unmarshal([]byte(httpsGet("/api/tls")), &b1); err != nil {
		t.Fatal(err)
	}
	if b1.Subject != "old-admin.example.test" || strings.Join(b1.Listeners, ",") != "admin" {
		t.Fatalf("initial /api/tls = %+v", b1)
	}

	// Swap the served certificate to a new leaf with a later load time.
	notAfter2 := time.Now().Add(85 * 24 * time.Hour).Truncate(time.Second)
	cert2Path, key2Path := writeTLSPair(t, t.TempDir(), "new-admin.example.test", notAfter2, false)
	pair2 := loadPair(t, cert2Path, key2Path)
	mu.Lock()
	cur = &pair2
	loadedAt = time.Now().Truncate(time.Second)
	mu.Unlock()

	if got := dialCN(); got != "new-admin.example.test" {
		t.Fatalf("rotated HTTPS (no SNI) CN = %q, want new-admin.example.test", got)
	}
	var b2 TLSResponse
	if err := json.Unmarshal([]byte(httpsGet("/api/tls")), &b2); err != nil {
		t.Fatal(err)
	}
	if b2.Subject != "new-admin.example.test" || b2.LoadedAt == b1.LoadedAt {
		t.Fatalf("rotated /api/tls = %+v (old loaded_at %s)", b2, b1.LoadedAt)
	}
	metrics := httpsGet("/metrics")
	wantExpiry := fmt.Sprintf("freesbc_tls_cert_expiry_timestamp_seconds{path=%q} %s",
		cert1Path, strconv.FormatFloat(float64(notAfter2.Unix()), 'g', -1, 64))
	if !strings.Contains(metrics, wantExpiry) {
		t.Fatalf("/metrics missing updated expiry %q:\n%s", wantExpiry, metrics)
	}

	// Failing UseTLS still fails Run fatally.
	badDeps := emptyDeps()
	badDeps.UseTLS = func() (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
		return nil, errors.New("broken pair")
	}
	cfg2 := &config.AdminConfig{Listen: "127.0.0.1:10102", AllowRemote: true, PasswordHash: string(hash)}
	bad := New(cfg2, &config.TLSConfig{Cert: cert1Path, Key: key1Path}, config.NewStore(mustCfg(t)), badDeps,
		slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	if err := bad.Run(context.Background()); err == nil {
		t.Fatal("failing UseTLS did not fail Run")
	}
}

// Certificate expiry feeds the health conditions: none for a healthy leaf,
// degraded within 30 days, critical once expired.
func TestHealthTLSCertExpiry(t *testing.T) {
	cases := []struct {
		name     string
		notAfter time.Duration
		want     HealthSeverity
	}{
		{"healthy", 90 * 24 * time.Hour, ""},
		{"expiring", 10 * 24 * time.Hour, HealthDegraded},
		{"expired", -time.Hour, HealthCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := writeTLSPair(t, t.TempDir(), "h.example.test", time.Now().Add(tc.notAfter), false)
			var found []ActiveCondition
			for _, c := range getHealth(t, tlsServer(t, cert, key)).Conditions {
				if c.ID == "tls_cert_expiry" {
					found = append(found, c)
				}
			}
			if tc.want == "" {
				if len(found) != 0 {
					t.Fatalf("unexpected condition %+v", found)
				}
				return
			}
			if len(found) != 1 || found[0].Severity != tc.want {
				t.Fatalf("conditions = %+v, want one %s", found, tc.want)
			}
		})
	}
	for _, c := range getHealth(t, testServer(t)).Conditions {
		if c.ID == "tls_cert_expiry" {
			t.Errorf("condition raised with no certificate loaded")
		}
	}
}

// healthByID returns the active conditions with the given id.
func healthByID(t *testing.T, s *Server, id string) []ActiveCondition {
	t.Helper()
	var out []ActiveCondition
	for _, c := range getHealth(t, s).Conditions {
		if c.ID == id {
			out = append(out, c)
		}
	}
	return out
}

// differsGauge reads freesbc_tls_cert_disk_differs from /metrics.
func differsGauge(t *testing.T, s *Server) string {
	t.Helper()
	for _, l := range strings.Split(string(authGET(t, s, "/metrics")), "\n") {
		if strings.HasPrefix(l, "freesbc_tls_cert_disk_differs ") {
			return strings.TrimPrefix(l, "freesbc_tls_cert_disk_differs ")
		}
	}
	return ""
}

// Health conditions and freesbc_tls_cert_disk_differs match the 4-row check
// table, and never read files from disk (only cached state from Deps.TLSCert).
func TestHealthAndMetricsTLSCertStatusTable(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTLSPair(t, dir, "old.example.test", time.Now().Add(5*24*time.Hour), false)
	oldPair := loadPair(t, cert, key)

	var state atomic.Pointer[TLSCertInfo]
	state.Store(&TLSCertInfo{
		Leaf:      oldPair.Leaf,
		LoadedAt:  time.Now().Add(-time.Hour),
		Listeners: []string{"wss"},
	})
	s := tlsServerWithState(t, cert, key, &state)

	// Row 1: Same pair -> renewed clear (0), disk_error clear.
	if got := healthByID(t, s, "tls_cert_renewed"); len(got) != 0 {
		t.Fatalf("row 1 tls_cert_renewed = %+v", got)
	}
	if got := healthByID(t, s, "tls_cert_disk_error"); len(got) != 0 {
		t.Fatalf("row 1 tls_cert_disk_error = %+v", got)
	}
	if g := differsGauge(t, s); g != "0" {
		t.Fatalf("row 1 gauge = %q, want 0", g)
	}

	// Mutating files on disk must NOT change health or /metrics (they read cached state only).
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	if got := healthByID(t, s, "tls_cert_disk_error"); len(got) != 0 {
		t.Fatalf("health read disk directly: %+v", got)
	}
	if g := differsGauge(t, s); g != "0" {
		t.Fatalf("metrics read disk directly: gauge = %q", g)
	}

	// Row 3: Cert file unreadable or not a certificate -> renewed clear (0), disk_error raised.
	state.Store(&TLSCertInfo{
		Leaf:        oldPair.Leaf,
		LoadedAt:    time.Now().Add(-time.Hour),
		Listeners:   []string{"wss"},
		DiskDiffers: false,
		DiskError:   "open cert.pem: no such file or directory",
	})
	if got := healthByID(t, s, "tls_cert_renewed"); len(got) != 0 {
		t.Fatalf("row 3 tls_cert_renewed = %+v, want none", got)
	}
	if got := healthByID(t, s, "tls_cert_disk_error"); len(got) != 1 || got[0].Severity != HealthDegraded {
		t.Fatalf("row 3 tls_cert_disk_error = %+v, want 1 degraded", got)
	}
	if g := differsGauge(t, s); g != "0" {
		t.Fatalf("row 3 gauge = %q, want 0", g)
	}
	if b, _ := getTLS(t, s); b.DiskDiffers || b.DiskError == "" {
		t.Fatalf("row 3 /api/tls = %+v", b)
	}

	// Row 4: Different cert, but pair does not load -> renewed raised (1), disk_error raised.
	state.Store(&TLSCertInfo{
		Leaf:        oldPair.Leaf,
		LoadedAt:    time.Now().Add(-time.Hour),
		Listeners:   []string{"wss"},
		DiskDiffers: true,
		DiskError:   "tls: private key does not match public key",
	})
	if got := healthByID(t, s, "tls_cert_renewed"); len(got) != 1 || got[0].Severity != HealthDegraded {
		t.Fatalf("row 4 tls_cert_renewed = %+v, want 1 degraded", got)
	} else if strings.Contains(strings.ToLower(got[0].Message), "restart") {
		t.Fatalf("row 4 tls_cert_renewed message mentions restart: %q", got[0].Message)
	}
	if got := healthByID(t, s, "tls_cert_disk_error"); len(got) != 1 || got[0].Severity != HealthDegraded {
		t.Fatalf("row 4 tls_cert_disk_error = %+v, want 1 degraded", got)
	} else if strings.Contains(strings.ToLower(got[0].Message), "restart") {
		t.Fatalf("row 4 tls_cert_disk_error message mentions restart: %q", got[0].Message)
	}
	if g := differsGauge(t, s); g != "1" {
		t.Fatalf("row 4 gauge = %q, want 1", g)
	}
	exp := healthByID(t, s, "tls_cert_expiry")
	if len(exp) != 1 || strings.Contains(strings.ToLower(exp[0].Message), "restart") || !strings.Contains(exp[0].Message, "could not be loaded") {
		t.Fatalf("row 4 expiry message = %+v", exp)
	}
	if b, _ := getTLS(t, s); !b.DiskDiffers || b.DiskError == "" {
		t.Fatalf("row 4 /api/tls = %+v", b)
	}

	// Row 2: New valid pair applied -> new leaf, renewed clear (0), disk_error clear, expiry clear.
	newCert, newKey := writeTLSPair(t, dir, "new.example.test", time.Now().Add(80*24*time.Hour), false)
	newPair := loadPair(t, newCert, newKey)
	state.Store(&TLSCertInfo{
		Leaf:      newPair.Leaf,
		LoadedAt:  time.Now(),
		Listeners: []string{"wss"},
	})
	if got := healthByID(t, s, "tls_cert_renewed"); len(got) != 0 {
		t.Fatalf("row 2 tls_cert_renewed = %+v, want none", got)
	}
	if got := healthByID(t, s, "tls_cert_disk_error"); len(got) != 0 {
		t.Fatalf("row 2 tls_cert_disk_error = %+v, want none", got)
	}
	if got := healthByID(t, s, "tls_cert_expiry"); len(got) != 0 {
		t.Fatalf("row 2 tls_cert_expiry = %+v, want none", got)
	}
	if g := differsGauge(t, s); g != "0" {
		t.Fatalf("row 2 gauge = %q, want 0", g)
	}
	if b, _ := getTLS(t, s); b.Subject != "new.example.test" || b.DiskDiffers || b.DiskError != "" {
		t.Fatalf("row 2 /api/tls = %+v", b)
	}
}

// With no certificate loaded there is no gauge and no disk condition.
func TestHealthTLSCertDiskNotLoaded(t *testing.T) {
	s := testServer(t)
	if g := differsGauge(t, s); g != "" {
		t.Fatalf("gauge exported with no certificate: %q", g)
	}
}
