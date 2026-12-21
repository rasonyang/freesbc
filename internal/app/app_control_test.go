package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
)

// TestRunControlSocketNoAdmin verifies that app.Run without an admin: section
// serves the local control socket, reports an absolute config_path (without
// resolving symlinks), exposes loaded TLS metadata when edge.listen.tls is
// configured, allows drain, and removes the socket file on shutdown.
func TestRunControlSocketNoAdmin(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "fsbc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "control.sock")

	certDir := t.TempDir()
	certPath, keyPath := writeAppTLSPair(t, certDir, "app-control.example.test", time.Now().Add(60*24*time.Hour))

	realDir := t.TempDir()
	linkDir := t.TempDir()
	realCfg := filepath.Join(realDir, "real.yaml")
	linkCfg := filepath.Join(linkDir, "freesbc.yaml")

	for attempt := 1; ; attempt++ {
		sipPort, privPort, upPort := freeUDPPort(t), freeUDPPort(t), freeUDPPort(t)
		tlsPort := freeTCPPort(t)
		setPrivate(t, privPort)

		yml := fmt.Sprintf(`
public: { ip: 127.0.0.1 }
private: { ip: 192.0.2.250 }
rtp: 10010-10029
tls: { cert: %q, key: %q }
edge:
  switch: [127.0.0.1:%d]
  listen: { udp: %d, tls: %d }
`, certPath, keyPath, upPort, sipPort, tlsPort)
		if err := os.WriteFile(realCfg, []byte(yml), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(linkCfg)
		if err := os.Symlink(realCfg, linkCfg); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, Options{
				ConfigPath:    linkCfg,
				ControlSocket: sockPath,
				Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				Version:       "app-control-test",
			})
		}()

		if err := waitServing(sipPort, done); err != nil {
			cancel()
			<-done
			if isAddrInUse(err) && attempt < 3 {
				continue
			}
			t.Fatalf("edge plane never served: %v", err)
		}

		cli := admin.DialControl(linkCfg, sockPath)
		var st admin.StatusResponse
		deadline := time.Now().Add(5 * time.Second)
		for {
			err = cli.Get(context.Background(), "/api/status", &st)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				<-done
				t.Fatalf("control socket never answered /api/status: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}

		wantAbs, err := filepath.Abs(linkCfg)
		if err != nil {
			t.Fatal(err)
		}
		if !filepath.IsAbs(st.ConfigPath) || st.ConfigPath != wantAbs {
			t.Errorf("config_path = %q, want absolute symlink path %q", st.ConfigPath, wantAbs)
		}
		if st.PID != os.Getpid() || st.Version != "app-control-test" {
			t.Errorf("status = %+v", st)
		}

		// With edge.listen.tls and no admin: section, /api/tls must report the
		// top-level tls leaf as loaded.
		var tlsRaw map[string]any
		if err := cli.Get(context.Background(), "/api/tls", &tlsRaw); err != nil {
			t.Fatalf("GET /api/tls: %v", err)
		}
		if loaded, _ := tlsRaw["loaded"].(bool); !loaded || tlsRaw["subject"] != "app-control.example.test" {
			b, _ := json.Marshal(tlsRaw)
			t.Fatalf("/api/tls = %s, want loaded=true subject=app-control.example.test", b)
		}

		var h admin.HealthResponse
		if err := cli.Get(context.Background(), "/api/health", &h); err != nil {
			t.Fatalf("GET /api/health: %v", err)
		}
		if h.Status != "ok" {
			t.Errorf("/api/health = %+v, want ok", h)
		}

		var dr admin.DrainResponse
		if err := cli.Post(context.Background(), "/api/drain", &dr); err != nil {
			t.Fatalf("POST /api/drain: %v", err)
		}
		if !dr.Draining {
			t.Errorf("POST /api/drain = %+v, want draining=true", dr)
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
		if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("control socket file still exists after Run shutdown: %v", err)
		}
		return
	}
}
