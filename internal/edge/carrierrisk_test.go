package edge

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/freesbc/freesbc/internal/config"
)

// The literal-address risks of an edit (config.EditRisks) and the clamp on DNS
// answers judge an address alike: what one refuses, the other does not let
// through.
func TestCarrierRisksMatchClamp(t *testing.T) {
	addrs := []string{
		"0.1.2.3", "224.0.0.1", "255.255.255.255", "ff02::1", "127.0.0.1", "127.0.0.3", "::1",
		"169.254.1.1", "fe80::1", "10.0.0.9", "172.16.0.9", "192.168.0.9", "100.64.0.9", "fd00::9",
		"203.0.113.7", "203.0.113.8", "10.77.0.2", "10.77.0.10", "10.1.1.1", "192.0.2.1", "2001:db8::1",
		"::ffff:10.0.0.9", "::ffff:127.0.0.1", "0.0.0.0", "::",
	}
	for _, public := range []string{
		"{ip: 203.0.113.7}",
		"{ip: 203.0.113.7, bind: 203.0.113.8}",
		"{ip: 10.1.1.1}",
		"{ip: 100.64.1.1}",
		"{ip: 127.0.0.1}",
		"{ip: 203.0.113.7, bind: 127.0.0.1}",
	} {
		parse := func(carriers string) (*config.Config, error) {
			return config.Parse([]byte(fmt.Sprintf("public: %s\nprivate: {ip: 10.77.0.2}\nedge:\n  listen: {udp: 5060}\n  switch: [10.77.0.10:5060]\n%s", public, carriers)))
		}
		base, err := parse("")
		if err != nil {
			t.Fatal(err)
		}
		policy := newCarrierAddrPolicy(base, base.PrivateAddr().Addr(), configSwitches(base))
		for _, addr := range addrs {
			ip := netip.MustParseAddr(addr).Unmap()
			reason := policy.refuses(ip)
			cfg, err := parse(fmt.Sprintf("  carriers: {c: %q}\n", netip.AddrPortFrom(netip.MustParseAddr(addr), 5999)))
			if err != nil {
				// Only validation is stricter than both.
				if !ip.IsUnspecified() {
					t.Errorf("%s %s: %v", public, addr, err)
				}
				continue
			}
			var got []string
			raised, _ := config.EditRisks(nil, cfg)
			for _, r := range raised {
				got = append(got, r.Code)
			}
			want := "[carrier_non_public_address]"
			switch reason {
			case "":
				want = "[]"
			case clampOwn, clampSwitch:
				want = "[carrier_own_address]"
			}
			if fmt.Sprint(got) != want {
				t.Errorf("public %s, %s: clamp %q, risks %v, want %s", public, addr, reason, got, want)
			}
		}
	}
}
