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

// CheckResult is the outcome of CheckConfig. Report and Note are the
// human-readable text.
type CheckResult struct {
	Path         string
	NATForwards  []config.NATForward
	Deploy       bool
	Findings     []DeployFinding
	Certificates []DeployCert
	Report       string
	Note         string
}

// hostNet is what `check --deploy --local-addresses` asks this host.
type hostNet struct {
	// localAddr is edge.CheckLocalAddr: the interface that holds ip, or an
	// error when ip is not on this host.
	localAddr func(key string, ip netip.Addr) (iface string, err error)
	// sourceFor is PrivateIPToward: the source address the kernel picks to
	// send to sw.
	sourceFor func(sw netip.AddrPort) (netip.Addr, error)
}

// CheckConfig validates the config file. Any error is returned as *Errors.
//
// With Deploy, it opens what `run` opens (the tls pair, every tls carrier's
// ca_file and client pair, the HEP TLS files and, with LocalAddresses, the
// bind addresses) and collects every failure. With LocalAddresses it also
// warns about a switch the kernel would reach over another interface than
// private.ip's (switchRouteWarnings). It binds no configured port, resolves no name and
// contacts no peer (an unaliased 127/8 address is probed with a bind on an
// ephemeral port, as run does; the route lookup connects a UDP socket, which
// sends no packet). Expanded ${VAR} values are
// redacted from errors, findings and the report; the NAT checklist shows
// resolved addresses on purpose. Private keys are never printed.
func CheckConfig(opts CheckOptions) (CheckResult, error) {
	lookup, err := LoadEnvLookup(opts.EnvFile)
	if err != nil {
		return CheckResult{}, err
	}
	data, err := config.ReadFile(opts.Path)
	if err != nil {
		return CheckResult{}, ConfigErrors(err, opts.EnvFile)
	}
	cfg, err := config.ParseWithEnv(data, lookup)
	if err != nil {
		return CheckResult{}, withLines(ConfigErrors(err, opts.EnvFile), data)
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
	report, note, findings, certs, appErrs, joinErr := checkDeployDetailed(opts.Path, cfg, opts.LocalAddresses, time.Now(), runtime.GOOS, os.ReadFile,
		hostNet{localAddr: edge.CheckLocalAddr, sourceFor: PrivateIPToward})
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

func checkDeployDetailed(path string, cfg *config.Config, localAddresses bool, now time.Time, goos string, read func(string) ([]byte, error), host hostNet) (report, note string, findings []DeployFinding, certs []DeployCert, appErrs []Error, err error) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s: config OK\n", path)
	findings = []DeployFinding{}
	certs = []DeployCert{}
	var errs []error
	addErr := func(key, msg string, textErr error) {
		errs = append(errs, errors.New(cfg.RedactEnv(textErr.Error())))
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
			fmt.Fprintf(&out, "%s.ca_file %s: loaded\n", key, cfg.RedactEnv(c.CAFile))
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
				fmt.Fprintf(&out, "hep.tls.ca %s: loaded\n", cfg.RedactEnv(ca))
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
			if iface, err := host.localAddr(a.key, a.ip); err != nil {
				msg := strings.TrimPrefix(err.Error(), "proxy: ")
				msg = strings.TrimPrefix(msg, a.key+" ")
				addErr(a.key, msg, err)
			} else {
				addr := cfg.RedactEnv(a.ip.String())
				fmt.Fprintf(&out, "%s %s: on interface %s\n", a.key, addr, iface)
				findings = append(findings, DeployFinding{
					Severity: "ok",
					Key:      a.key,
					Message:  fmt.Sprintf("%s on interface %s", addr, iface),
				})
			}
		}
		// In the report, not the note: it must show when another check fails.
		for _, f := range switchRouteWarnings(cfg, host) {
			fmt.Fprintf(&out, "%s: warning: %s\n", f.Key, f.Message)
			findings = append(findings, f)
		}
	}
	bufNote, bufFindings := udpBufferFindings(goos, read)
	findings = append(findings, bufFindings...)
	return out.String(), cfg.NATChecklist() + bufNote, findings, certs, appErrs, errors.Join(errs...)
}

// switchRouteWarnings warns for each edge.switch node that has no route, or
// toward which the kernel picks a source address on another interface than
// the one that holds private.ip (in the single-IP layout, the shared address).
// The source itself need not be private.ip: the private socket is bound to it,
// so a second or floating address on the interface toward the switch works,
// while the kernel picks the primary one for an unbound socket. A node on this
// host never warns: for a local destination the kernel picks a source of its
// own, and that layout works. A private.ip that is not on this host is already
// an error, so it draws no warning on top.
func switchRouteWarnings(cfg *config.Config, host hostNet) []DeployFinding {
	priv := cfg.PrivateIP().Unmap()
	privIface, err := host.localAddr("private.ip", priv)
	if err != nil {
		return nil
	}
	var findings []DeployFinding
	for i, sw := range cfg.Switches() {
		if _, err := host.localAddr("edge.switch", sw.Addr()); err == nil {
			continue
		}
		// The node and private.ip as configured: RedactEnv recognises a
		// ${VAR} value only whole, not an address cut out of it.
		node := cfg.Edge.Switch[i]
		var msg string
		switch src, err := host.sourceFor(sw); {
		case err != nil:
			msg = fmt.Sprintf("%s: this host has no route to this switch; check the address in edge.switch, and that this host has an interface or a route toward it", node)
		default:
			held := ""
			if iface, err := host.localAddr("source", src); err == nil {
				if iface == privIface {
					continue
				}
				held = fmt.Sprintf(" (an address of interface %s)", iface)
			}
			msg = fmt.Sprintf("%s: the kernel picks source %s%s to reach this switch, not private.ip %s; check that private.ip is this host's address toward the switch and that the route to the switch is correct (a VPN or a policy route can make this intended)", node, src, held, cfg.Private.IP)
		}
		findings = append(findings, DeployFinding{
			Severity: "warning",
			Key:      fmt.Sprintf("edge.switch[%d]", i),
			Message:  cfg.RedactEnv(msg),
		})
	}
	return findings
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

// udpBufferFindings reports each Linux socket buffer cap below what every UDP
// SIP socket requests (edge.UDPSIPBuffers): a capped receive buffer drops
// datagrams silently under bursts, and the only other signal is a start-up
// warning per socket. A cap that cannot be read or parsed gives no finding,
// and nor does any other OS (macOS has kern.ipc.maxsockbuf).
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
