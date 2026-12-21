package app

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
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/edge"
	"golang.org/x/crypto/bcrypt"
)

func writeAppTLSPair(t *testing.T, dir, cn string, notAfter time.Time) (certPath, keyPath string) {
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
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// When admin.allow_remote is the ONLY TLS user (no edge.listen.tls or wss),
// the edge's periodic check still rotates the certificate served by the admin
// HTTPS listener, raises conditions on a mismatched pair, and clears them
// once a valid pair is applied.
func TestAdminOnlyTLSRotation(t *testing.T) {
	dir := t.TempDir()
	notAfter1 := time.Now().Add(40 * 24 * time.Hour).Truncate(time.Second)
	certPath, keyPath := writeAppTLSPair(t, dir, "admin-only-old.example.test", notAfter1)
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}

	sipPort, privPort, upPort := freeUDPPort(t), freeUDPPort(t), freeUDPPort(t)
	adminPort := freeTCPPort(t)
	adminAddr := fmt.Sprintf("127.0.0.1:%d", adminPort)

	yml := fmt.Sprintf(`
public: { ip: 127.0.0.1 }
private: { ip: 192.0.2.250 }
rtp: 10010-10029
tls: { cert: %q, key: %q }
edge:
  switch: [127.0.0.1:%d]
  listen: { udp: %d }
admin:
  listen: %s
  allow_remote: true
  password_hash: %q
`, certPath, keyPath, upPort, sipPort, adminAddr, string(hash))
	cfgPath := writeConfig(t, yml)

	testHookEdgeOptions = []edge.Option{
		edge.WithPrivateAddr(netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", privPort))),
		edge.WithTLSCheckInterval(25 * time.Millisecond),
	}
	t.Cleanup(func() { testHookEdgeOptions = nil })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			ConfigPath:    cfgPath,
			ControlSocket: "off",
			Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
			Version:       "test",
		})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run after cancel = %v, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}()

	dialAdminCN := func() (string, error) {
		// Empty ServerName: client sends no SNI.
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", adminAddr,
			&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
		if err != nil {
			return "", err
		}
		cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName
		_ = conn.Close()
		return cn, nil
	}

	httpClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		},
	}
	adminGet := func(path string) string {
		t.Helper()
		req, err := http.NewRequest("GET", "https://"+adminAddr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		resp, err := httpClient.Do(req)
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

	// Wait for admin HTTPS to come up.
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("Run exited before admin came up: %v", err)
		default:
		}
		cn, err := dialAdminCN()
		if err == nil {
			if cn != "admin-only-old.example.test" {
				t.Fatalf("initial admin CN = %q, want admin-only-old.example.test", cn)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin HTTPS never came up: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	var tls1 struct {
		Loaded      bool     `json:"loaded"`
		Subject     string   `json:"subject"`
		LoadedAt    string   `json:"loaded_at"`
		Listeners   []string `json:"listeners"`
		DiskDiffers bool     `json:"disk_differs"`
		DiskError   string   `json:"disk_error"`
	}
	if err := json.Unmarshal([]byte(adminGet("/api/tls")), &tls1); err != nil {
		t.Fatal(err)
	}
	if !tls1.Loaded || tls1.Subject != "admin-only-old.example.test" || strings.Join(tls1.Listeners, ",") != "admin" {
		t.Fatalf("initial /api/tls = %+v", tls1)
	}

	// 1. Write a mismatched pair (new cert, old key): old leaf stays served,
	// both tls_cert_renewed and tls_cert_disk_error raise, gauge becomes 1.
	stage := t.TempDir()
	notAfter2 := time.Now().Add(85 * 24 * time.Hour).Truncate(time.Second)
	newCert, newKey := writeAppTLSPair(t, stage, "admin-only-new.example.test", notAfter2)
	newCertPEM, err := os.ReadFile(newCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, newCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		m := adminGet("/metrics")
		if strings.Contains(m, "\nfreesbc_tls_cert_disk_differs 1\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mismatched pair never raised freesbc_tls_cert_disk_differs 1:\n%s", m)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cn, err := dialAdminCN(); err != nil || cn != "admin-only-old.example.test" {
		t.Fatalf("during mismatch CN = %q, err = %v", cn, err)
	}
	h := adminGet("/api/health")
	if !strings.Contains(h, `"tls_cert_renewed"`) || !strings.Contains(h, `"tls_cert_disk_error"`) {
		t.Fatalf("during mismatch /api/health missing conditions: %s", h)
	}

	// 2. Write the matching new key: periodic check swaps to the new leaf.
	newKeyPEM, err := os.ReadFile(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, newKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		cn, err := dialAdminCN()
		if err == nil && cn == "admin-only-new.example.test" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin HTTPS never served rotated leaf (last cn=%q err=%v)", cn, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	var tls2 struct {
		Subject     string `json:"subject"`
		LoadedAt    string `json:"loaded_at"`
		DiskDiffers bool   `json:"disk_differs"`
		DiskError   string `json:"disk_error"`
	}
	if err := json.Unmarshal([]byte(adminGet("/api/tls")), &tls2); err != nil {
		t.Fatal(err)
	}
	if tls2.Subject != "admin-only-new.example.test" || tls2.DiskDiffers || tls2.DiskError != "" {
		t.Fatalf("after rotation /api/tls = %+v", tls2)
	}
	h = adminGet("/api/health")
	if strings.Contains(h, `"tls_cert_renewed"`) || strings.Contains(h, `"tls_cert_disk_error"`) {
		t.Fatalf("after rotation /api/health still has cert error conditions: %s", h)
	}
	m := adminGet("/metrics")
	wantExpiry := fmt.Sprintf("freesbc_tls_cert_expiry_timestamp_seconds{path=%q} %s",
		certPath, strconv.FormatFloat(float64(notAfter2.Unix()), 'g', -1, 64))
	if !strings.Contains(m, "\nfreesbc_tls_cert_disk_differs 0\n") || !strings.Contains(m, "\n"+wantExpiry+"\n") {
		t.Fatalf("after rotation /metrics unexpected:\n%s", m)
	}
}
