package shield

import (
	"net/netip"
	"testing"
)

// Connection strikes (issue #404) share the stream scope of the
// admission_ban budget with admission and malformed strikes, ban every
// transport with reason "connection", and keep their own offender row.
func TestConnectionSharesAdmissionBudget(t *testing.T) {
	s := admissionShield(t, "4/10m")
	ip := netip.MustParseAddr("198.51.100.50")
	s.StrikeOn(ip, StrikeAdmission, "tcp")
	s.StrikeOn(ip, StrikeMalformed, "wss")
	s.StrikeOn(ip, StrikeConnection, "tls")
	s.StrikeOn(ip, StrikeConnection, "ws")
	if s.Banned(ip) {
		t.Fatal("banned at the shared threshold")
	}
	top, total := s.Offenders(10)
	if total != 3 {
		t.Fatalf("offenders = %+v, want one row per reason", top)
	}
	got := map[string]int{}
	for _, o := range top {
		got[o.Reason] = o.Strikes
	}
	if got[StrikeAdmission] != 1 || got[StrikeMalformed] != 1 || got[StrikeConnection] != 2 {
		t.Errorf("per-reason counts = %v", got)
	}
	if !s.StrikeOn(ip, StrikeConnection, "wss") {
		t.Fatal("the connection strike over the shared budget did not ban")
	}
	page, _ := s.Bans(10, 0)
	if len(page) != 1 || page[0].Kind != BanKindIP || page[0].Reason != BanReasonConnection {
		t.Errorf("bans = %+v", page)
	}
	for _, tr := range []string{"udp", "tcp", "tls", "ws", "wss"} {
		if !s.BannedFrom(netip.AddrPortFrom(ip, 5060), tr) {
			t.Errorf("%s not covered by a connection ban", tr)
		}
	}
}

// UDP admission strikes and connection strikes never add up: they are in
// different scopes of the budget.
func TestConnectionStrikesApartFromUDPScope(t *testing.T) {
	s := admissionShield(t, "2/10m")
	ip := netip.MustParseAddr("198.51.100.51")
	s.StrikeOn(ip, StrikeAdmission, "udp")
	s.StrikeOn(ip, StrikeAdmission, "udp")
	s.StrikeOn(ip, StrikeConnection, "tls")
	s.StrikeOn(ip, StrikeConnection, "tls")
	if s.Banned(ip) || s.BannedFrom(netip.AddrPortFrom(ip, 5060), "udp") {
		t.Fatal("UDP and connection strikes added up")
	}
}

// A 2xx clears the whole admission budget, connection strikes included; a
// carrier source and "off" count nothing.
func TestConnectionStrikesClearedAndExempt(t *testing.T) {
	s := admissionShield(t, "2/10m")
	ip := netip.MustParseAddr("198.51.100.52")
	s.StrikeOn(ip, StrikeConnection, "wss")
	s.ClearStrikes(ip, StrikeAdmission)
	if _, total := s.Offenders(10); total != 0 {
		t.Errorf("offenders after clear = %d", total)
	}

	carrier := netip.MustParseAddr("192.0.2.61")
	c, store := strikeShield(t, "100/10m", func(a netip.Addr) bool { return a == carrier })
	next := *store.Current()
	next.Shield.AdmissionBan = "1/10m"
	store.Replace(&next)
	for i := 0; i < 5; i++ {
		if c.StrikeOn(carrier, StrikeConnection, "tls") {
			t.Fatal("a carrier source was banned")
		}
	}
	if _, total := c.Offenders(10); total != 0 {
		t.Error("a carrier source was counted")
	}

	off := admissionShield(t, "off")
	for i := 0; i < 5; i++ {
		if off.StrikeOn(ip, StrikeConnection, "tls") {
			t.Fatal("admission_ban off banned a source")
		}
	}
}
