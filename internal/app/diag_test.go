package app

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// serveDiagStub serves deps as the process running a fresh config file.
func serveDiagStub(t *testing.T, tlsCfg *config.TLSConfig, deps admin.Deps) (cfg, sock string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg, sock = filepath.Join(dir, "freesbc.yaml"), filepath.Join(dir, "control.sock")
	if err := os.WriteFile(cfg, []byte("public: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := admin.New(nil, tlsCfg, config.NewStore(&config.Config{}), deps, nil, cfg)
	srv.SetControlSocket(sock)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	cli := admin.DialControl(cfg, sock)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if err = cli.Get(ctx, "/api/status", nil); err == nil {
			return cfg, sock
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// The certificate of the process is reported with its expiry, and its health
// condition is the one finding about it.
func TestDiagCertificate(t *testing.T) {
	certPath, keyPath := writeAppTLSPair(t, t.TempDir(), "sbc.example", time.Now().Add(10*24*time.Hour+time.Hour))
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, sock := serveDiagStub(t, &config.TLSConfig{Cert: certPath, Key: keyPath}, admin.Deps{
		TLSCert: func() admin.TLSCertInfo { return admin.TLSCertInfo{Leaf: pair.Leaf, LoadedAt: time.Now()} },
	})
	res, _ := Diag(context.Background(), DiagOptions{RuntimeOptions: RuntimeOptions{ConfigPath: cfg, Socket: sock, Timeout: 5 * time.Second}}, "")
	if res.Runtime == nil || res.Runtime.TLS == nil {
		t.Fatalf("no tls in %+v", res)
	}
	got := res.Runtime.TLS
	if !got.Loaded || got.NotAfter == "" || *got.DaysToExpiry != 10 || *got.Expired || !*got.ExpiringSoon || *got.DiskDiffers {
		t.Errorf("tls = %+v", got)
	}
	n := 0
	for _, f := range res.Findings.Items {
		if f.Code == "tls_cert_expiry" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("findings = %+v", res.Findings.Items)
	}
}

// Every counter diag shows is one the collector exports: with something
// counted in each, each is read back from a real /metrics.
func TestDiagCountersAreExported(t *testing.T) {
	one := map[string]uint64{"x": 1}
	cfg, sock := serveDiagStub(t, nil, admin.Deps{
		Shield: func() admin.ShieldStats { return admin.ShieldStats{DropsByReason: map[string]int64{"x": 1}} },
		Proxy: func() admin.ProxyStats {
			return admin.ProxyStats{AdmissionDrops: one, InviteRejects: one, InviteFailures: map[string]uint64{"a/b/c": 1},
				CallsEnded: one, ParseFailures: one, PeerErrors: one,
				RegisterBreakerRejects: 1, RegisterAuthFailures: 1, RTPRejectedPublic: 1}
		},
	})
	body, err := admin.DialControl(cfg, sock).GetText(context.Background(), "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	counters, err := nonZeroCounters(body)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range counters {
		got = append(got, c.Name)
	}
	if !slices.Equal(got, diagCounters) {
		t.Errorf("read %v, want %v", got, diagCounters)
	}
}
