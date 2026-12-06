package edge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
	"golang.org/x/crypto/bcrypt"
)

type registrationPage struct {
	Items []json.RawMessage `json:"items"`
	Total int               `json:"total"`
}

// startRegistrationAdmin serves only the test's registrations endpoint view
// of h and returns its URL. It is a real admin HTTP server rather than a
// direct Location read because the regression is the operator API and the
// gauge disagreeing.
func startRegistrationAdmin(t *testing.T, h *harness) string {
	t.Helper()
	const password = "register-prune-test"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), config.MinBcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	adminPort := freeTCPPort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", adminPort)
	body := fmt.Sprintf(`
public: { ip: 127.0.0.1 }
private: { ip: 192.0.2.250 }
rtp: "28000-28019"
edge:
  switch: [127.0.0.1:25001]
  listen: { udp: 25002 }
admin: { listen: %q, password_hash: %q }
`, listen, string(hash))
	cfg, err := config.Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	store := config.NewStore(cfg)
	deps := admin.Deps{
		Registrations: func(user string, limit, offset int) ([]admin.Registration, int) {
			page, total := h.srv.Registrations(user, limit, offset)
			out := make([]admin.Registration, 0, len(page))
			for _, r := range page {
				out = append(out, admin.Registration{AOR: r.AOR, User: r.User, Transport: r.Transport,
					Source: r.Source, Client: r.Client, ExpiresAt: r.ExpiresAt})
			}
			return out, total
		},
	}
	srv := admin.New(cfg.Admin, cfg.TLS, store, deps, slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("admin Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("admin server did not stop")
		}
	})

	url := "http://" + listen + "/api/registrations"
	deadline := time.Now().Add(3 * time.Second)
	for {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(config.AdminUser, password)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("admin server exited before serving: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin server never served /api/registrations: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return url
}

func getRegistrationPage(t *testing.T, url string) registrationPage {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(config.AdminUser, "register-prune-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/registrations: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/registrations: %s", resp.Status)
	}
	var page registrationPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatalf("decode /api/registrations: %v", err)
	}
	return page
}

// A client that disappears without an un-REGISTER leaves expiry to Prune.
// The prune path must leave the active-registrations gauge agreeing with
// /api/registrations.
func TestPruneExpiredRegistrationRefreshesGauge(t *testing.T) {
	h := startHarness(t, false)
	h.fs.mu.Lock()
	h.fs.registerGrant = 1
	h.fs.mu.Unlock()
	adminURL := startRegistrationAdmin(t, h)

	phone := newUDPClient(t)
	registerUser(t, phone, "1001", h.publicUDP)
	if got := h.srv.Metrics().Snapshot().ActiveRegistrations; got != 1 {
		t.Fatalf("ActiveRegistrations after REGISTER = %d, want 1", got)
	}

	time.Sleep(1100 * time.Millisecond)
	if got := h.srv.loc.Count(); got != 1 {
		t.Fatalf("stored bindings before prune = %d, want the expired binding still present", got)
	}
	if n := h.srv.pruneExpiredRegistrations(); n != 1 {
		t.Fatalf("pruneExpiredRegistrations = %d, want 1", n)
	}
	if got := h.srv.Metrics().Snapshot().ActiveRegistrations; got != 0 {
		t.Errorf("ActiveRegistrations after prune = %d, want 0", got)
	}
	page := getRegistrationPage(t, adminURL)
	if page.Total != 0 || len(page.Items) != 0 {
		t.Errorf("/api/registrations after prune = %+v, want empty", page)
	}
}
