package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/freesbc/freesbc/internal/config"
	"github.com/freesbc/freesbc/internal/edge"
)

// certWarnWindow is how close to expiry a leaf draws a warning.
const certWarnWindow = 30 * 24 * time.Hour

// CheckOptions configures CheckConfig.
type CheckOptions struct {
	Path           string
	Deploy         bool
	LocalAddresses bool
	EnvFile        string
}

// DeployFinding is one item reported by `check --deploy`.
type DeployFinding struct {
	Severity string `json:"severity"` // "ok", "warning" or "error"
	Key      string `json:"key"`
	Message  string `json:"message"`
}

// DeployCert is one loaded certificate leaf reported by `check --deploy`.
type DeployCert struct {
	Key      string   `json:"key,omitempty"`
	Subject  string   `json:"subject"`
	SANs     []string `json:"sans"`
	Issuer   string   `json:"issuer"`
	NotAfter string   `json:"not_after"`
}

// CheckResult is the structured output of CheckConfig. Report and Note carry
// the human-readable text output for non-JSON callers.
type CheckResult struct {
	Path         string
	NATForwards  []config.NATForward
	Deploy       bool
	Findings     []DeployFinding
	Certificates []DeployCert
	Report       string
	Note         string
}

// CheckConfig validates the config file (optionally with --env-file and
// --deploy / --local-addresses) and returns both structured results and the
// existing text output. Any error is returned as *Errors so callers get
// structured codes alongside the unchanged text.
func CheckConfig(opts CheckOptions) (CheckResult, error) {
	lookup, err := LoadEnvLookup(opts.EnvFile)
	if err != nil {
		return CheckResult{}, err
	}
	cfg, err := config.LoadWithEnv(opts.Path, lookup)
	if err != nil {
		return CheckResult{}, ConfigErrors(err)
	}
	fw := cfg.NATForwards()
	if fw == nil {
		fw = []config.NATForward{}
	}
	if !opts.Deploy {
		return CheckResult{
			Path:        opts.Path,
			NATForwards: fw,
			Note:        cfg.NATChecklist(),
		}, nil
	}
	report, note, findings, certs, appErrs, joinErr := checkDeployDetailed(opts.Path, cfg, opts.LocalAddresses, time.Now(), runtime.GOOS, os.ReadFile)
	res := CheckResult{
		Path:         opts.Path,
		NATForwards:  fw,
		Deploy:       true,
		Findings:     findings,
		Certificates: certs,
		Report:       report,
		Note:         note,
	}
	if joinErr != nil {
		return res, &Errors{
			List:  appErrs,
			Text:  joinErr.Error(),
			cause: joinErr,
		}
	}
	return res, nil
}

// CheckDeploy is Check plus what `run` would open: the tls pair, every tls
// carrier's ca_file and client pair, the HEP TLS files and, with
// localAddresses, the bind addresses. It binds no configured port, resolves
// no name and contacts no peer (an unaliased 127/8 address is probed with a
// bind on an ephemeral port, as run does). Every failure is collected, not
// just the first. report is the "config OK" line and the findings, one block
// per file. err (nil when all checks passed) joins the failures and is
// returned even when report is not empty. note is advice that never fails the
// check: the NAT checklist and, on Linux, a line per UDP socket buffer cap
// (net.core.rmem_max, wmem_max) below what every UDP SIP socket requests
// (udpBufferNote). A config that does not load returns that error with an
// empty report. Private keys are never printed.
func CheckDeploy(path string, localAddresses bool) (report, note string, err error) {
	cfg, err := config.Load(path)
	if err != nil {
		return "", "", err
	}
	return checkDeploy(path, cfg, localAddresses, time.Now(), runtime.GOOS, os.ReadFile)
}

func checkDeploy(path string, cfg *config.Config, localAddresses bool, now time.Time, goos string, read func(string) ([]byte, error)) (report, note string, err error) {
	report, note, _, _, _, err = checkDeployDetailed(path, cfg, localAddresses, now, goos, read)
	return report, note, err
}

func checkDeployDetailed(path string, cfg *config.Config, localAddresses bool, now time.Time, goos string, read func(string) ([]byte, error)) (report, note string, findings []DeployFinding, certs []DeployCert, appErrs []Error, err error) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s: config OK\n", path)
	findings = []DeployFinding{}
	certs = []DeployCert{}
	var errs []error
	addErr := func(key, msg string, textErr error) {
		errs = append(errs, textErr)
		redacted := cfg.RedactEnv(msg)
		findings = append(findings, DeployFinding{Severity: "error", Key: key, Message: redacted})
		appErrs = append(appErrs, Error{Code: CodeCheckFailed, Key: key, Message: redacted})
	}
	fail := func(key, files string, cause error) {
		addErr(key, fmt.Sprintf("%s: %v", files, cause), fmt.Errorf("%s %s: %w", key, files, cause))
	}
	leaf := func(key, files string, cert tls.Certificate) {
		out.WriteString(describeLeaf(key, cert.Leaf, now))
		if cert.Leaf != nil {
			sans := certSANs(cert.Leaf)
			certs = append(certs, DeployCert{
				Key:      key,
				Subject:  cert.Leaf.Subject.String(),
				SANs:     sans,
				Issuer:   cert.Leaf.Issuer.String(),
				NotAfter: cert.Leaf.NotAfter.UTC().Format(time.RFC3339),
			})
			switch left := cert.Leaf.NotAfter.Sub(now); {
			case left < 0:
				expMsg := fmt.Sprintf("certificate expired %s", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
				addErr(key, fmt.Sprintf("%s: %s", files, expMsg), fmt.Errorf("%s %s: %s", key, files, expMsg))
			case left < certWarnWindow:
				findings = append(findings, DeployFinding{
					Severity: "warning",
					Key:      key,
					Message:  fmt.Sprintf("expires in %d days", int(left.Hours()/24)),
				})
			default:
				findings = append(findings, DeployFinding{Severity: "ok", Key: key, Message: "loaded"})
			}
		} else {
			findings = append(findings, DeployFinding{Severity: "ok", Key: key, Message: "loaded"})
		}
	}
	pair := func(key, certFile, keyFile string) {
		cert, err := edge.LoadTLSPair(certFile, keyFile)
		if err != nil {
			fail(key, certFile+" "+keyFile, err)
			return
		}
		leaf(key, certFile, cert)
	}

	if t := cfg.TLS; t != nil {
		pair("tls.cert/tls.key", t.Cert, t.Key)
	}
	for _, c := range cfg.CarrierList() {
		if c.Transport != config.CarrierTLS {
			continue
		}
		key := "edge.carriers." + c.Name
		if c.CAFile == "" {
			fmt.Fprintf(&out, "%s.ca_file: unset, system roots\n", key)
			findings = append(findings, DeployFinding{Severity: "ok", Key: key + ".ca_file", Message: "unset, system roots"})
		} else if _, err := edge.LoadCAPool(c.CAFile); err != nil {
			fail(key+".ca_file", c.CAFile, err)
		} else {
			fmt.Fprintf(&out, "%s.ca_file %s: loaded\n", key, c.CAFile)
			findings = append(findings, DeployFinding{Severity: "ok", Key: key + ".ca_file", Message: "loaded"})
		}
		if c.ClientCert != "" {
			pair(key+".client_cert/client_key", c.ClientCert, c.ClientKey)
		}
	}
	if h := cfg.HEP; h != nil && h.Transport == config.HEPTLS {
		var ca, cert, key string
		if h.TLS != nil {
			ca, cert, key = h.TLS.CA, h.TLS.Cert, h.TLS.Key
		}
		if conf, err := hepTLSConfig(h); err != nil {
			fail("hep.tls", fmt.Sprintf("ca %q cert %q key %q", ca, cert, key), err)
		} else {
			if ca == "" {
				out.WriteString("hep.tls.ca: unset, system roots\n")
				findings = append(findings, DeployFinding{Severity: "ok", Key: "hep.tls.ca", Message: "unset, system roots"})
			} else {
				fmt.Fprintf(&out, "hep.tls.ca %s: loaded\n", ca)
				findings = append(findings, DeployFinding{Severity: "ok", Key: "hep.tls.ca", Message: "loaded"})
			}
			for _, c := range conf.Certificates {
				leaf("hep.tls.cert/hep.tls.key", cert, c)
			}
		}
	}
	if localAddresses {
		for _, a := range []struct {
			key string
			ip  netip.Addr
		}{{"public.bind", cfg.PublicBind()}, {"private.ip", cfg.PrivateIP()}} {
			if iface, err := edge.CheckLocalAddr(a.key, a.ip); err != nil {
				addErr(a.key, err.Error(), err)
			} else {
				fmt.Fprintf(&out, "%s %s: on interface %s\n", a.key, a.ip, iface)
				findings = append(findings, DeployFinding{
					Severity: "ok",
					Key:      a.key,
					Message:  fmt.Sprintf("%s on interface %s", a.ip, iface),
				})
			}
		}
	}
	bufNote, bufFindings := udpBufferFindings(goos, read)
	findings = append(findings, bufFindings...)
	return out.String(), cfg.NATChecklist() + bufNote, findings, certs, appErrs, errors.Join(errs...)
}

func certSANs(c *x509.Certificate) []string {
	sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	for _, d := range c.DNSNames {
		sans = append(sans, "DNS:"+d)
	}
	for _, ip := range c.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	return sans
}

// describeLeaf is the report block for one certificate: subject, SANs,
// issuer and not-after, with a warning inside certWarnWindow of expiry.
func describeLeaf(key string, c *x509.Certificate, now time.Time) string {
	if c == nil {
		return key + ": loaded\n"
	}
	sans := certSANs(c)
	if len(sans) == 0 {
		sans = []string{"none"}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: loaded\n  subject:   %s\n  sans:      %s\n  issuer:    %s\n  not after: %s",
		key, c.Subject, strings.Join(sans, ", "), c.Issuer, c.NotAfter.UTC().Format(time.RFC3339))
	switch left := c.NotAfter.Sub(now); {
	case left < 0:
		b.WriteString(" (expired)")
	case left < certWarnWindow:
		fmt.Fprintf(&b, "\n  warning:   expires in %d days", int(left.Hours()/24))
	}
	b.WriteByte('\n')
	return b.String()
}

// udpBufferNote is one line per Linux socket buffer cap below what every UDP
// SIP socket requests (edge.UDPSIPBuffers): a capped receive buffer drops
// datagrams silently under bursts, and the only other signal is a start-up
// warning per socket. A cap that cannot be read or parsed, equal to or above
// the request, or any other OS (macOS has kern.ipc.maxsockbuf), gives no
// line; read is not called off Linux.
func udpBufferNote(goos string, read func(path string) ([]byte, error)) string {
	note, _ := udpBufferFindings(goos, read)
	return note
}

func udpBufferFindings(goos string, read func(path string) ([]byte, error)) (string, []DeployFinding) {
	if goos != "linux" {
		return "", nil
	}
	rcv, snd := edge.UDPSIPBuffers()
	var out strings.Builder
	var findings []DeployFinding
	for _, k := range []struct {
		key, effect string
		want        int
	}{
		{"rmem_max", "datagrams may drop silently under bursts", rcv},
		{"wmem_max", "sends may stall under bursts", snd},
	} {
		b, err := read("/proc/sys/net/core/" + k.key)
		if err != nil {
			continue
		}
		got, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || got >= k.want {
			continue
		}
		line := fmt.Sprintf("net.core.%s %d < %d requested by every UDP SIP socket: %s; add /etc/sysctl.d/90-freesbc.conf (docs/edge.md#udp-socket-buffers)", k.key, got, k.want, k.effect)
		out.WriteString(line)
		out.WriteByte('\n')
		findings = append(findings, DeployFinding{
			Severity: "warning",
			Key:      "net.core." + k.key,
			Message:  line,
		})
	}
	return out.String(), findings
}
