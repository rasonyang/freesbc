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

	"github.com/freesbc/freesbc/internal/config"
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
	// On Linux, CheckConfig may also append net.core.* UDP buffer warnings, so
	// check error findings rather than total finding count.
	var errFindings []DeployFinding
	for _, f := range res.Findings {
		if f.Severity == "error" {
			errFindings = append(errFindings, f)
		}
	}
	if len(errFindings) != 1 || errFindings[0].Key != "tls.cert/tls.key" {
		t.Fatalf("unexpected error findings: %+v (all: %+v)", errFindings, res.Findings)
	}
}

func TestCheckConfigDeployLocalAddressesErrorCleanMessage(t *testing.T) {
	cfgPath := deployConfig(t, "")
	_, err := CheckConfig(CheckOptions{Path: cfgPath, Deploy: true, LocalAddresses: true})
	if err == nil {
		t.Fatal("want error for non-local 192.0.2.250")
	}
	errs := AsErrors(err)
	if len(errs) != 1 || errs[0].Code != CodeCheckFailed || errs[0].Key != "private.ip" {
		t.Fatalf("unexpected errs: %+v", errs)
	}
	if strings.HasPrefix(errs[0].Message, "proxy:") || strings.HasPrefix(errs[0].Message, "private.ip") {
		t.Errorf("local-addresses error message repeats prefix/key: %q", errs[0].Message)
	}
	if !strings.Contains(errs[0].Message, "192.0.2.250") {
		t.Errorf("local-addresses error message missing address: %q", errs[0].Message)
	}
}

func TestCheckConfigDeployRedactsEnvInTextAndJSON(t *testing.T) {
	dir := t.TempDir()
	secretCert := filepath.Join(dir, "secret-cert-path.pem")
	secretKey := filepath.Join(dir, "secret-key-path.key")
	envPath := filepath.Join(dir, "freesbc.env")
	if err := os.WriteFile(envPath, []byte("DEPLOY_TLS_CERT="+secretCert+"\nDEPLOY_TLS_KEY="+secretKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := deployConfig(t, "tls: { cert: \"${DEPLOY_TLS_CERT}\", key: \"${DEPLOY_TLS_KEY}\" }\n")
	res, err := CheckConfig(CheckOptions{Path: cfgPath, Deploy: true, EnvFile: envPath})
	if err == nil {
		t.Fatal("want deploy error for missing cert")
	}
	if strings.Contains(err.Error(), "secret-cert-path.pem") || strings.Contains(err.Error(), "secret-key-path.key") {
		t.Errorf("text error leaked expanded ${VAR} path: %v", err)
	}
	if strings.Contains(res.Report, "secret-cert-path.pem") || strings.Contains(res.Report, "secret-key-path.key") {
		t.Errorf("text report leaked expanded ${VAR} path: %s", res.Report)
	}
	for _, e := range AsErrors(err) {
		if strings.Contains(e.Message, "secret-cert-path.pem") || strings.Contains(e.Message, "secret-key-path.key") {
			t.Errorf("structured error leaked expanded ${VAR} path: %+v", e)
		}
	}

	// Expanded bind IP on a passing --local-addresses line is also redacted.
	envPath2 := filepath.Join(dir, "bind.env")
	if err := os.WriteFile(envPath2, []byte("DEPLOY_BIND_IP=127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath2 := filepath.Join(dir, "bind.yaml")
	if err := os.WriteFile(cfgPath2, []byte(`
public: { ip: "${DEPLOY_BIND_IP}" }
private: { ip: 192.0.2.250 }
rtp: 10010-10029
edge:
  switch: [127.0.0.1:5062]
  listen: { udp: 5060 }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, _ := CheckConfig(CheckOptions{Path: cfgPath2, Deploy: true, LocalAddresses: true, EnvFile: envPath2})
	if !strings.Contains(res2.Report, "public.bind ${DEPLOY_BIND_IP}: on interface ") || strings.Contains(res2.Report, "public.bind 127.0.0.1:") {
		t.Errorf("text report did not redact expanded public.bind:\n%s", res2.Report)
	}
	var sawRedacted bool
	for _, f := range res2.Findings {
		if f.Key == "public.bind" && f.Severity == "ok" {
			if strings.Contains(f.Message, "127.0.0.1") || !strings.Contains(f.Message, "${DEPLOY_BIND_IP}") {
				t.Errorf("finding leaked expanded public.bind: %+v", f)
			}
			sawRedacted = true
		}
	}
	if !sawRedacted {
		t.Errorf("missing public.bind ok finding: %+v", res2.Findings)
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
	// --dry-run on an existing file succeeds for preview without touching the file.
	out.Reset()
	dryRes, err := InitConfig(context.Background(), InitOptions{
		Path:           path,
		Switch:         "10.77.0.10:5060",
		PrivateIP:      "10.77.0.2",
		PublicIP:       "203.0.113.7",
		PublicBind:     "203.0.113.7",
		NoPublicLookup: true,
		DryRun:         true,
		Out:            &out,
	})
	if err != nil || dryRes.Written || dryRes.YAML == "" {
		t.Fatalf("dry-run on existing file failed: res=%+v err=%v", dryRes, err)
	}
	if data, _ := os.ReadFile(path); string(data) != "existing\n" {
		t.Fatalf("dry-run modified existing file: %q", data)
	}

	// Interactive --dry-run prompts on Err, keeps Out pure valid YAML, and skips
	// the admin password prompt so no hash is printed.
	out.Reset()
	var errOut bytes.Buffer
	pwCalled := false
	dryIntRes, err := InitConfig(context.Background(), InitOptions{
		Path:           filepath.Join(dir, "interactive-dry.yaml"),
		NoPublicLookup: true,
		Interactive:    true,
		DryRun:         true,
		In:             strings.NewReader("10.77.0.10:5060\n10.77.0.2\n203.0.113.7\n203.0.113.7\n5060\n"),
		Out:            &out,
		Err:            &errOut,
		ReadPassword: func() (string, error) {
			pwCalled = true
			return "secret", nil
		},
	})
	if err != nil {
		t.Fatalf("interactive dry-run: %v", err)
	}
	if pwCalled {
		t.Error("interactive --dry-run must not prompt for admin password")
	}
	if !strings.Contains(errOut.String(), "edge.switch") {
		t.Errorf("expected interactive prompts on Err, got %q", errOut.String())
	}
	if out.String() != dryIntRes.YAML {
		t.Errorf("stdout under interactive --dry-run mixed non-YAML output:\n%s", out.String())
	}
	if _, perr := config.Parse(out.Bytes()); perr != nil {
		t.Errorf("stdout under interactive --dry-run is not valid YAML: %v\n%s", perr, out.String())
	}
	if strings.Contains(out.String(), "password_hash") || strings.Contains(dryIntRes.YAML, "password_hash") {
		t.Errorf("interactive --dry-run output contains password_hash:\n%s", out.String())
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
