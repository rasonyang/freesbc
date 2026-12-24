package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
)

// A carrier file that was missing when the carrier was added loads on reload,
// with no edit of the YAML; two reloads at once both answer.
func TestReloadLoadsCarrierFileOnRunningProcess(t *testing.T) {
	a := startRunningApp(t, nil)
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.Watching })
	opts := RuntimeOptions{ConfigPath: a.path, Socket: a.sock, Timeout: 5 * time.Second, Wait: 5 * time.Second}
	reload := func() (ReloadSummary, error) {
		res, _, err := Reload(context.Background(), opts)
		return res, err
	}

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	host, transport := "127.0.0.1:15099", "tls"
	res, err := CarrierAdd(EditOptions{Path: a.path, Apply: &opts}, "sec",
		CarrierFlags{Host: &host, Transport: &transport, CAFile: &ca})
	wantCode(t, err, CodeReloadFailed)
	if !res.Written {
		t.Fatalf("%+v", res)
	}
	_, err = reload()
	wantCode(t, err, CodeReloadFailed)
	if all := err.Error(); !strings.Contains(all, ca) {
		t.Errorf("the refusal does not name %s: %s", ca, all)
	}

	cert, _ := writeAppTLSPair(t, dir, "ca", time.Now().Add(time.Hour))
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res, err := reload(); err != nil || !res.InSync {
				t.Errorf("reload = %+v, %v", res, err)
			}
		}()
	}
	wg.Wait()
	if now, _ := os.ReadFile(a.path); string(now) != string(written) {
		t.Error("the YAML changed")
	}
	var carriers []map[string]any
	if err := a.cli.Get(context.Background(), "/api/carriers", &carriers); err != nil {
		t.Fatal(err)
	}
	if len(carriers) != 1 || carriers[0]["name"] != "sec" {
		t.Errorf("carriers = %v, want sec in use", carriers)
	}
	var events []admin.AuditEvent
	if err := a.cli.Get(context.Background(), "/api/audit", &events); err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Type != admin.AuditReload {
		t.Errorf("audit = %+v, want one entry for each of the three requests", events)
	}
}
