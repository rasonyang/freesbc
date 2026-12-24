package app

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/config"
)

// fakeHost is a host with the given addresses on their interfaces, whose
// kernel picks routes[switch IP] as the source toward a switch and has no
// route to any other. It asks this machine nothing.
func fakeHost(addrs, routes map[string]string) hostNet {
	return hostNet{
		localAddr: func(key string, ip netip.Addr) (string, error) {
			if iface, ok := addrs[ip.String()]; ok {
				return iface, nil
			}
			return "", errors.New("proxy: " + key + " " + ip.String() + " is not assigned to any local interface")
		},
		sourceFor: func(sw netip.AddrPort) (netip.Addr, error) {
			if src, ok := routes[sw.Addr().String()]; ok {
				return netip.MustParseAddr(src), nil
			}
			return netip.Addr{}, errors.New("connect: network is unreachable")
		},
	}
}

func TestSwitchRouteWarnings(t *testing.T) {
	const (
		twoAddr  = "public: { ip: 203.0.113.7, bind: 192.0.2.10 }\nprivate: { ip: 10.77.0.2 }\n"
		singleIP = "public: { ip: 203.0.113.7, bind: 10.77.0.2 }\nprivate: { ip: 10.77.0.2 }\n"
		loopback = "public: { ip: 203.0.113.7, bind: 192.0.2.10 }\nprivate: { ip: 127.0.0.3 }\n"
	)
	host := map[string]string{"10.77.0.2": "eth1", "192.0.2.10": "eth0"}
	local := map[string]string{"127.0.0.2": "lo", "127.0.0.3": "lo", "10.99.0.2": "wg0", "192.0.2.10": "eth0"}
	// One NIC whose primary address is 10.77.0.3; 10.77.0.2 is its second
	// address and 10.77.0.100 a floating one. The kernel picks the primary.
	oneNIC := map[string]string{"10.77.0.3": "eth0", "10.77.0.2": "eth0", "10.77.0.100": "eth0"}
	const (
		floating       = "public: { ip: 203.0.113.7, bind: 192.0.2.100 }\nprivate: { ip: 10.77.0.100 }\n"
		singleFloating = "public: { ip: 203.0.113.7, bind: 10.77.0.100 }\nprivate: { ip: 10.77.0.100 }\n"
		secondAddr     = "public: { ip: 203.0.113.7, bind: 10.77.0.3 }\nprivate: { ip: 10.77.0.2 }\n"
	)
	fromPrimary := map[string]string{"10.77.0.10": "10.77.0.3"}
	for _, tc := range []struct {
		name          string
		addrs, routes map[string]string
		yaml, sw      string
		want          []string // "key|part of the message|..."
	}{
		{name: "two addresses, correct", addrs: host, yaml: twoAddr, sw: "10.77.0.10:5060",
			routes: map[string]string{"10.77.0.10": "10.77.0.2"}},
		{name: "single IP, correct", addrs: host, yaml: singleIP, sw: "10.77.0.10:5060",
			routes: map[string]string{"10.77.0.10": "10.77.0.2"}},
		{name: "second address on one interface", addrs: oneNIC, yaml: secondAddr, sw: "10.77.0.10:5060",
			routes: fromPrimary},
		{name: "single IP, second address", addrs: oneNIC, yaml: singleIP, sw: "10.77.0.10:5060",
			routes: fromPrimary},
		{name: "floating address", addrs: oneNIC, yaml: floating, sw: "10.77.0.10:5060",
			routes: fromPrimary},
		{name: "single IP, floating address", addrs: oneNIC, yaml: singleFloating, sw: "10.77.0.10:5060",
			routes: fromPrimary},
		{name: "alias on lo", addrs: map[string]string{"10.77.0.2": "lo", "192.0.2.10": "eth0"}, yaml: twoAddr,
			sw: "10.77.0.10:5060", routes: map[string]string{"10.77.0.10": "192.0.2.10"},
			want: []string{"edge.switch[0]|source 192.0.2.10 (an address of interface eth0)|private.ip 10.77.0.2"}},
		{name: "the public address is the source", addrs: host, yaml: twoAddr, sw: "10.77.0.10:5060",
			routes: map[string]string{"10.77.0.10": "192.0.2.10"},
			want:   []string{"edge.switch[0]|10.77.0.10:5060|source 192.0.2.10 (an address of interface eth0)|private.ip 10.77.0.2"}},
		{name: "single IP, another source", addrs: host, yaml: singleIP, sw: "10.77.0.10:5060",
			routes: map[string]string{"10.77.0.10": "192.0.2.10"},
			want:   []string{"edge.switch[0]|source 192.0.2.10|private.ip 10.77.0.2"}},
		{name: "one finding for each node concerned", addrs: host, yaml: twoAddr,
			sw:     "10.77.0.10:5060, 10.77.0.11:5060, 10.88.0.1:5060",
			routes: map[string]string{"10.77.0.10": "10.77.0.2", "10.77.0.11": "192.0.2.10"},
			want:   []string{"edge.switch[1]|10.77.0.11:5060|source 192.0.2.10", "edge.switch[2]|10.88.0.1:5060|no route"}},
		{name: "switch on this host, loopback", addrs: local, yaml: loopback, sw: "127.0.0.2:5060",
			routes: map[string]string{"127.0.0.2": "127.0.0.1"}},
		{name: "switch on this host, another interface", addrs: local, yaml: loopback, sw: "10.99.0.2:5060",
			routes: map[string]string{"10.99.0.2": "10.99.0.2"}},
		{name: "no route", addrs: host, yaml: twoAddr, sw: "10.88.0.1:5060",
			want: []string{"edge.switch[0]|10.88.0.1:5060|no route to this switch"}},
		{name: "private.ip not on this host", addrs: map[string]string{"192.0.2.10": "eth0"}, yaml: twoAddr,
			sw: "10.77.0.10:5060, 10.88.0.1:5060", routes: map[string]string{"10.77.0.10": "192.0.2.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Parse([]byte(tc.yaml + "edge:\n  switch: [" + tc.sw + "]\n  listen: { udp: 5060 }\n"))
			if err != nil {
				t.Fatal(err)
			}
			got := switchRouteWarnings(cfg, fakeHost(tc.addrs, tc.routes))
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v, want %d findings", got, len(tc.want))
			}
			for i, w := range tc.want {
				parts := strings.Split(w, "|")
				if got[i].Severity != "warning" || got[i].Key != parts[0] {
					t.Errorf("finding %d is %+v, want a warning on %s", i, got[i], parts[0])
				}
				for _, part := range parts[1:] {
					if !strings.Contains(got[i].Message, part) {
						t.Errorf("finding %d message %q lacks %q", i, got[i].Message, part)
					}
				}
			}
		})
	}
}

// The warning is in the report, so it shows when another check fails; it adds
// no error of its own, hides ${VAR} values and needs --local-addresses.
func TestCheckDeploySwitchRouteWarningInReport(t *testing.T) {
	cfg, err := config.ParseWithEnv([]byte(`
public: { ip: 203.0.113.7, bind: 192.0.2.10 }
private: { ip: "${PRIV}" }
edge:
  switch: ["${SW}"]
  listen: { udp: 5060 }
`), func(name string) (string, bool) {
		v, ok := map[string]string{"PRIV": "10.77.0.2", "SW": "10.77.0.10:5060"}[name]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	host := fakeHost(map[string]string{"10.77.0.2": "eth1", "192.0.2.10": "eth0"},
		map[string]string{"10.77.0.10": "192.0.2.10"})
	noFile := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	check := func(localAddresses bool, h hostNet) (string, []DeployFinding, error) {
		report, _, findings, _, _, err := checkDeployDetailed("f.yaml", cfg, localAddresses, time.Now(), "linux", noFile, h)
		return report, findings, err
	}
	warned := func(f DeployFinding) bool { return f.Key == "edge.switch[0]" }

	report, findings, err := check(true, host)
	if err != nil {
		t.Fatalf("a warning must not fail the check: %v", err)
	}
	i := slices.IndexFunc(findings, warned)
	if i < 0 || findings[i].Severity != "warning" {
		t.Fatalf("no warning on edge.switch[0]: %+v", findings)
	}
	for _, text := range []string{report, findings[i].Message} {
		if !strings.Contains(text, "${SW}") || !strings.Contains(text, "private.ip ${PRIV}") {
			t.Errorf("want the references in %q", text)
		}
		if strings.Contains(text, "10.77.0.10") || strings.Contains(text, "10.77.0.2") {
			t.Errorf("an expanded ${VAR} value shows in %q", text)
		}
	}

	// public.bind is not on this host: an error, and the warning stays.
	failing := fakeHost(map[string]string{"10.77.0.2": "eth1"}, map[string]string{"10.77.0.10": "192.0.2.99"})
	report, _, err = check(true, failing)
	if err == nil || !strings.Contains(report, "edge.switch[0]: warning: ${SW}: ") {
		t.Errorf("want an error and the warning in the report, got %v:\n%s", err, report)
	}

	report, findings, err = check(false, host)
	if err != nil || slices.ContainsFunc(findings, warned) || strings.Contains(report, "edge.switch") {
		t.Errorf("without --local-addresses: %v %+v\n%s", err, findings, report)
	}
}

// The check asks the kernel for a source address without sending the switch
// anything.
func TestPrivateIPTowardSendsNoPacket(t *testing.T) {
	sw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	src, err := PrivateIPToward(netip.MustParseAddrPort(sw.LocalAddr().String()))
	if err != nil || src != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("source %v, %v", src, err)
	}
	if err := sw.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, from, err := sw.ReadFrom(make([]byte, 64)); err == nil {
		t.Errorf("the switch got %d bytes from %v", n, from)
	}
}
