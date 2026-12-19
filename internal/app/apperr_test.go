package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckConfigDeployFindingsAndCertificates(t *testing.T) {
	dir := t.TempDir()
	cert, key := deployPEM(t, dir, "soon", time.Now().Add(10*24*time.Hour))
	cfgPath := deployConfig(t, fmt.Sprintf("tls: { cert: %q, key: %q }\n", cert, key))

	res, err := CheckConfig(CheckOptions{Path: cfgPath, Deploy: true})
	if err != nil {
		t.Fatalf("CheckConfig: %v", err)
	}
	if !res.Deploy || res.Path != cfgPath {
		t.Fatalf("unexpected res metadata: %+v", res)
	}
	if len(res.Certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(res.Certificates))
	}
	c := res.Certificates[0]
	if c.Subject != "CN=soon" || c.Issuer != "CN=soon" || len(c.SANs) != 2 || c.NotAfter == "" {
		t.Fatalf("unexpected cert: %+v", c)
	}
	if _, err := time.Parse(time.RFC3339, c.NotAfter); err != nil {
		t.Errorf("not_after not RFC3339: %q", c.NotAfter)
	}
	var sawWarn bool
	for _, f := range res.Findings {
		if f.Severity == "warning" && f.Key == "tls.cert/tls.key" && strings.Contains(f.Message, "expires in") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Errorf("expected expiry warning finding, got %+v", res.Findings)
	}
}

func TestCheckConfigDeployFailureCode(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent.pem")
	cfgPath := deployConfig(t, fmt.Sprintf("tls: { cert: %q, key: %q }\n", missing, missing))

	res, err := CheckConfig(CheckOptions{Path: cfgPath, Deploy: true})
	if err == nil {
		t.Fatal("want error")
	}
	errs := AsErrors(err)
	if len(errs) != 1 || errs[0].Code != CodeCheckFailed || errs[0].Key != "tls.cert/tls.key" {
		t.Fatalf("unexpected errs: %+v", errs)
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != "error" {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
}

func TestCheckConfigEnvUndefinedHasHintAndPassesWithEnvFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "freesbc.yaml")
	src := "public: { ip: \"${APP_TEST_PUB_IP}\" }\nprivate: { ip: 10.77.0.2 }\nedge:\n  switch: [10.77.0.10:5060]\n  listen: { udp: 5060 }\n"
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := CheckConfig(CheckOptions{Path: cfgPath})
	if err == nil {
		t.Fatal("want env_undefined error")
	}
	errs := AsErrors(err)
	if len(errs) != 1 || errs[0].Code != CodeEnvUndefined || !strings.Contains(errs[0].Hint, "--env-file") {
		t.Fatalf("unexpected errs: %+v", errs)
	}

	envPath := filepath.Join(dir, "freesbc.env")
	if err := os.WriteFile(envPath, []byte("APP_TEST_PUB_IP=203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := CheckConfig(CheckOptions{Path: cfgPath, EnvFile: envPath})
	if err != nil {
		t.Fatalf("CheckConfig with env file: %v", err)
	}
	if res.Path != cfgPath || res.NATForwards == nil || len(res.NATForwards) != 0 {
		t.Fatalf("unexpected res: %+v", res)
	}
}

func TestInitConfigDryRunAndFileExists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "freesbc.yaml")
	var out bytes.Buffer
	res, err := InitConfig(context.Background(), InitOptions{
		Path:           path,
		Switch:         "10.77.0.10:5060",
		PrivateIP:      "10.77.0.2",
		PublicIP:       "203.0.113.7",
		PublicBind:     "172.31.5.10",
		NoPublicLookup: true,
		DryRun:         true,
		Out:            &out,
	})
	if err != nil {
		t.Fatalf("InitConfig dry-run: %v", err)
	}
	if res.Written || res.YAML == "" || out.String() != res.YAML || len(res.NATForwards) == 0 {
		t.Fatalf("unexpected dry-run res: %+v, out=%q", res, out.String())
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created %s", path)
	}

	if err := os.WriteFile(path, []byte("existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = InitConfig(context.Background(), InitOptions{
		Path:           path,
		Switch:         "10.77.0.10:5060",
		PrivateIP:      "10.77.0.2",
		PublicIP:       "203.0.113.7",
		NoPublicLookup: true,
	})
	if !errors.Is(err, ErrInitFileExists) {
		t.Fatalf("expected ErrInitFileExists, got %v", err)
	}
	errs := AsErrors(err)
	if len(errs) != 1 || errs[0].Code != CodeFileExists {
		t.Fatalf("expected file_exists, got %+v", errs)
	}
}
