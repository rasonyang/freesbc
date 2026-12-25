package admin

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// wireMembers GETs path on the control socket and returns the decoded body.
func wireMembers(t *testing.T, sock, path string) any {
	t.Helper()
	resp, err := unixHTTPClient(sock).Get("http://localhost" + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: code=%d err=%v", path, resp.StatusCode, err)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("GET %s: %v: %s", path, err, raw)
	}
	return v
}

// wantMembers checks the exact member set of one object and returns it.
func wantMembers(t *testing.T, label string, v any, want ...string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object: %v", label, v)
	}
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s members = %v, want %v", label, got, want)
	}
	return m
}

func serveWire(t *testing.T, deps Deps, tlsCfg *config.TLSConfig) (*Server, string) {
	t.Helper()
	dir := shortSockDir(t)
	sock := filepath.Join(dir, "wire.sock")
	s := New(nil, tlsCfg, config.NewStore(mustCfg(t)), deps, slog.New(slog.NewTextHandler(io.Discard, nil)), writeDummyConfig(t, dir, "freesbc.yaml"))
	s.SetControlSocket(sock)
	startServerRun(t, s)
	waitUnixStatus(t, sock)
	return s, sock
}

// The routes diag decodes keep their members, also those that are null or
// hold a zero value.
func TestDiagRouteWireShapes(t *testing.T) {
	deps := stateDeps()
	deps.SwitchNodes = func() []SwitchNode {
		return []SwitchNode{{Address: "10.0.0.6:5060", State: "healthy"}}
	}
	deps.Carriers = func() []Carrier {
		return []Carrier{{Name: "lit", Host: "192.0.2.9", Transport: "udp"},
			{Name: "acme", Host: "sip.acme.example", Transport: "tls", Mode: "srv",
				Addresses:  []CarrierAddress{{Address: "192.0.2.1:5061"}},
				ResolvedAt: time.Now(), ExpiresAt: time.Now()}}
	}
	deps.Health = func() []HealthCondition {
		return []HealthCondition{{ID: "rtp_ports", Severity: HealthDegraded, Message: "high"}}
	}
	_, sock := serveWire(t, deps, nil)

	nodes := wireMembers(t, sock, "/api/switch-nodes").([]any)
	n := wantMembers(t, "switch node", nodes[0], "address", "cooldown_remaining", "draining", "last_failure", "retiring", "state")
	if n["last_failure"] != nil {
		t.Errorf("last_failure = %v, want null", n["last_failure"])
	}

	carriers := wireMembers(t, sock, "/api/carriers").([]any)
	for i, c := range carriers {
		m := wantMembers(t, "carrier", c, "addresses", "cache_age_seconds", "expires_at", "failing",
			"host", "last_error", "mode", "name", "resolved_at", "transport")
		if i == 0 {
			if m["resolved_at"] != nil || m["expires_at"] != nil || m["cache_age_seconds"] != nil {
				t.Errorf("literal carrier times = %v, want null", m)
			}
			if a, ok := m["addresses"].([]any); !ok || len(a) != 0 {
				t.Errorf("addresses = %v, want []", m["addresses"])
			}
		} else {
			wantMembers(t, "carrier address", m["addresses"].([]any)[0], "address", "in_use")
		}
	}

	history := wantMembers(t, "history", wireMembers(t, sock, "/api/health/history"), "events")
	wantMembers(t, "event", history["events"].([]any)[0], "event", "id", "message", "severity", "time")

	wantMembers(t, "tls without a certificate", wireMembers(t, sock, "/api/tls"), "loaded")
}

func TestDiagTLSWireShape(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTLSPair(t, dir, "sbc.example", time.Now().Add(90*24*time.Hour), false)
	pair := loadPair(t, certPath, keyPath)
	deps := emptyDeps()
	deps.TLSCert = func() TLSCertInfo {
		return TLSCertInfo{Leaf: pair.Leaf, LoadedAt: time.Now(), Listeners: []string{"wss"}}
	}
	_, sock := serveWire(t, deps, &config.TLSConfig{Cert: certPath, Key: keyPath})
	// days_to_expiry, expired, expiring_soon and disk_differs are sent also
	// when zero; disk_error and key_curve only with a value.
	wantMembers(t, "tls", wireMembers(t, sock, "/api/tls"), "cert_file", "days_to_expiry", "disk_differs",
		"expired", "expiring_soon", "fingerprint_sha256", "issuer", "key_curve", "key_file", "key_size",
		"key_type", "listeners", "loaded", "loaded_at", "not_after", "not_before", "sans", "subject")
}
