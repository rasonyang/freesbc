package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/freesbc/freesbc/internal/admin"
	"github.com/freesbc/freesbc/internal/config"
)

// listStub is a running process with calls, bindings and bans.
type listStub struct {
	cfg, sock string

	mu    sync.Mutex
	calls []admin.Call
	regs  []admin.Registration
	bans  []admin.Ban
	asked []string // one "limit@offset" per page the routes were asked
	// onPage runs before a page is cut, with the number of pages before it.
	onPage func(n int)
}

func startListStub(t *testing.T) *listStub {
	t.Helper()
	p := &listStub{sock: shortSocket(t)}
	p.cfg = writeFile(t, t.TempDir(), "freesbc.yaml", "public: {}\n")
	serveControl(t, p.cfg, p.sock, config.NewStore(&config.Config{}), admin.Deps{
		Version: version,
		Calls: func() []admin.Call {
			p.mu.Lock()
			defer p.mu.Unlock()
			// The dialog table is a map: every answer has another order.
			m := map[int]admin.Call{}
			for i, c := range p.calls {
				m[i] = c
			}
			return slices.Collect(maps.Values(m))
		},
		Registrations: func(_ string, limit, offset int) ([]admin.Registration, int) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.page(limit, offset)
			return cut(p.regs, limit, offset), len(p.regs)
		},
		Bans: func(limit, offset int) ([]admin.Ban, int, int64) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.page(limit, offset)
			return cut(p.bans, limit, offset), len(p.bans), 0
		},
	})
	return p
}

func (p *listStub) page(limit, offset int) {
	if p.onPage != nil {
		p.onPage(len(p.asked))
	}
	p.asked = append(p.asked, fmt.Sprintf("%d@%d", limit, offset))
}

func cut[T any](all []T, limit, offset int) []T {
	offset = min(offset, len(all))
	return slices.Clone(all[offset:min(offset+limit, len(all))])
}

// set replaces the stub's state and forgets the pages asked.
func (p *listStub) set(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked, p.onPage = nil, nil
	f()
}

func (p *listStub) pages() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

type listResult struct {
	Total     int              `json:"total"`
	Returned  int              `json:"returned"`
	Truncated bool             `json:"truncated"`
	Items     []map[string]any `json:"items"`
}

func (p *listStub) list(t *testing.T, args ...string) listResult {
	t.Helper()
	code, env := runRuntime(t, p.sock, p.cfg, args...)
	if code != ExitOK || !env.OK || env.Command != args[0] {
		t.Fatalf("%v: exit %d, errors %+v", args, code, env.Errors)
	}
	var r listResult
	if err := json.Unmarshal(env.Result, &r); err != nil {
		t.Fatal(err)
	}
	if r.Returned != len(r.Items) || r.Items == nil {
		t.Errorf("%v: returned %d, %d items", args, r.Returned, len(r.Items))
	}
	return r
}

func column(r listResult, member string) []string {
	out := make([]string, len(r.Items))
	for i, item := range r.Items {
		out[i], _ = item[member].(string)
	}
	return out
}

func members(t *testing.T, item map[string]any, want ...string) {
	t.Helper()
	got := slices.Sorted(maps.Keys(item))
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("members %v, want %v", got, want)
	}
}

// uniqueWant checks that col has want entries, none of them twice.
func uniqueWant(t *testing.T, col []string, want int) {
	t.Helper()
	seen := map[string]bool{}
	for _, v := range col {
		if seen[v] {
			t.Errorf("%s is printed twice", v)
		}
		seen[v] = true
	}
	if len(col) != want {
		t.Errorf("%d entries, want %d", len(col), want)
	}
}

func testCalls(n int, id func(int) string) []admin.Call {
	calls := make([]admin.Call, n)
	for i := range calls {
		// Call 0 is the oldest.
		start := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
		calls[i] = admin.Call{ID: "edge:" + id(i) + ";tag", CallID: id(i), FromPeer: "carrier:mobile",
			ToPeer: "switch:10.77.0.10:5060", StartUnixNano: start.UnixNano(),
			RTPPublicTarget: "198.51.100.200:40000", RTPPublicPort: 20000,
			RTPPrivateTarget: "10.77.0.10:30000", RTPPrivatePort: 20002}
	}
	return calls
}

func callName(i int) string { return fmt.Sprintf("call-%05d", i) }

func testRegs(n int) []admin.Registration {
	regs := make([]admin.Registration, n)
	for i := range regs {
		regs[i] = admin.Registration{AOR: fmt.Sprintf("sip:%05d@example.com", i), User: fmt.Sprintf("%05d", i),
			Transport: "udp", Source: "198.51.100.1:5060", ExpiresAt: time.Now().Add(time.Hour)}
	}
	return regs
}

// testBan is ban i; testBans lists them newest first.
func testBan(i int) admin.Ban {
	since := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
	return admin.Ban{Source: fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff), Kind: "ip", Reason: "scanner",
		Since: since, Until: time.Now().Add(time.Hour)}
}

func testBans(n int) []admin.Ban {
	bans := make([]admin.Ban, n)
	for i := range bans {
		bans[i] = testBan(n - 1 - i)
	}
	return bans
}

func TestCalls(t *testing.T) {
	// A process in another zone than UTC, set before it starts to serve.
	local := time.Local
	time.Local = time.FixedZone("", 8*3600)
	t.Cleanup(func() { time.Local = local })
	p := startListStub(t)
	p.set(func() { p.calls = testCalls(5000, callName) })

	code, out, _ := runCLI("calls", "--json", "-c", p.cfg, "--socket", p.sock)
	if code != ExitOK || len(out) >= 8<<10 {
		t.Fatalf("exit %d, %d bytes", code, len(out))
	}
	// The shape of the sample in #413.
	const head = `{"ok":true,"command":"calls","exit":0,"result":{"total":5000,"returned":20,"truncated":true,` +
		`"items":[{"call_id":"call-00000","from":"carrier:mobile","to":"switch:10.77.0.10:5060","started":"2026-01-02T03:00:00Z","duration_seconds":`
	if !strings.HasPrefix(out, head) {
		t.Errorf("line = %.300s", out)
	}
	r := p.list(t, "calls")
	want := make([]string, 20)
	for i := range want {
		want[i] = callName(i)
	}
	if got := column(r, "call_id"); !slices.Equal(got, want) {
		t.Errorf("not longest first: %v", got)
	}
	members(t, r.Items[0], "call_id", "from", "to", "started", "duration_seconds",
		"rtp_public_target", "rtp_public_port", "rtp_private_target", "rtp_private_port")
	for k, want := range map[string]any{"rtp_public_target": "198.51.100.200:40000", "rtp_public_port": 20000.0,
		"rtp_private_target": "10.77.0.10:30000", "rtp_private_port": 20002.0} {
		if got := r.Items[0][k]; got != want {
			t.Errorf("%s = %v, want %v", k, got, want)
		}
	}

	for _, limit := range []string{"5000", "1000000"} {
		if r := p.list(t, "calls", "--limit", limit); r.Total != 5000 || r.Returned != 5000 || r.Truncated {
			t.Errorf("--limit %s: total %d, returned %d, truncated %v", limit, r.Total, r.Returned, r.Truncated)
		}
	}
}

func TestCallsOfOneSecondKeepTheirOrder(t *testing.T) {
	p := startListStub(t)
	calls := testCalls(50, callName)
	for i := range calls {
		// The same second, at different instants within it.
		calls[i].StartUnixNano = time.Date(2026, 1, 2, 3, 0, 0, (50-i)*1000, time.UTC).UnixNano()
	}
	p.set(func() { p.calls = calls })
	first := column(p.list(t, "calls", "--limit", "50"), "call_id")
	if !slices.IsSorted(first) {
		t.Errorf("order = %v", first)
	}
	for range 5 {
		if got := column(p.list(t, "calls", "--limit", "50"), "call_id"); !slices.Equal(got, first) {
			t.Fatalf("order changed: %v", got)
		}
	}
}

// The widest rtp range holds about 32000 calls, and the peer chooses the
// Call-ID, which /api/calls carries twice.
func TestCallsAtTheWidestRange(t *testing.T) {
	p := startListStub(t)
	long := strings.Repeat("a", 700)
	p.set(func() { p.calls = testCalls(32000, func(i int) string { return long + callName(i) }) })
	if r := p.list(t, "calls"); r.Total != 32000 || r.Returned != 20 {
		t.Errorf("total %d, returned %d", r.Total, r.Returned)
	}
}

func TestPagedLists(t *testing.T) {
	p := startListStub(t)
	p.set(func() { p.regs, p.bans = testRegs(2500), testBans(2500) })
	for _, c := range []struct{ name, key string }{{"registrations", "aor"}, {"bans", "source"}} {
		p.set(func() {})
		r := p.list(t, c.name)
		if r.Total != 2500 || r.Returned != 20 || !r.Truncated || !slices.Equal(p.pages(), []string{"20@0"}) {
			t.Errorf("%s: total %d, returned %d, truncated %v, pages %v", c.name, r.Total, r.Returned, r.Truncated, p.pages())
		}
		p.set(func() {})
		r = p.list(t, c.name, "--limit", "5000")
		uniqueWant(t, column(r, c.key), 2500)
		// The stub sees the limit as the route clamps it.
		if r.Total != 2500 || r.Truncated || !slices.Equal(p.pages(), []string{"1000@0", "1000@980", "1000@1960"}) {
			t.Errorf("%s: total %d, truncated %v, pages %v", c.name, r.Total, r.Truncated, p.pages())
		}
		p.set(func() {})
		r = p.list(t, c.name, "--limit", "1200")
		if r.Returned != 1200 || !r.Truncated || !slices.Equal(p.pages(), []string{"1000@0", "220@980"}) {
			t.Errorf("%s: returned %d, truncated %v, pages %v", c.name, r.Returned, r.Truncated, p.pages())
		}
		if r = p.list(t, c.name, "--limit", "2500"); r.Returned != 2500 || r.Truncated {
			t.Errorf("%s: returned %d, truncated %v at the size of the table", c.name, r.Returned, r.Truncated)
		}
	}

	regs := p.list(t, "registrations", "--limit", "1")
	members(t, regs.Items[0], "aor", "user", "transport", "source", "expires_in_seconds")
	p.set(func() { p.regs[0].Client = "198.51.100.9" })
	regs = p.list(t, "registrations", "--limit", "1")
	members(t, regs.Items[0], "aor", "user", "transport", "source", "client", "expires_in_seconds")

	bans := p.list(t, "bans", "--limit", "1")
	members(t, bans.Items[0], "source", "kind", "reason", "since", "remaining_seconds")
	if bans.Items[0]["source"] != testBan(2499).Source || bans.Items[0]["since"] != "2026-01-02T03:41:39Z" {
		t.Errorf("newest first: %v", bans.Items[0])
	}
	p.set(func() { p.bans[0].Since = time.Time{} })
	bans = p.list(t, "bans", "--limit", "1")
	members(t, bans.Items[0], "source", "kind", "reason", "remaining_seconds")
}

func TestListsOfAMovingTable(t *testing.T) {
	p := startListStub(t)

	// Three bans arrive before the second page: they push three read entries
	// into it.
	p.set(func() {
		p.bans = testBans(1500)
		p.onPage = func(n int) {
			if n == 1 {
				p.bans = append([]admin.Ban{testBan(1502), testBan(1501), testBan(1500)}, p.bans...)
			}
		}
	})
	r := p.list(t, "bans", "--limit", "5000")
	uniqueWant(t, column(r, "source"), 1500)
	if r.Total != 1503 || r.Truncated {
		t.Errorf("grown: total %d, truncated %v", r.Total, r.Truncated)
	}

	p.set(func() {
		p.bans = testBans(2500)
		p.onPage = func(n int) {
			if n == 1 {
				p.bans = p.bans[2000:]
			}
		}
	})
	r = p.list(t, "bans", "--limit", "5000")
	uniqueWant(t, column(r, "source"), 1500) // the 1000 read before, and the 500 left
	if r.Total != 500 || r.Truncated {
		t.Errorf("shrunk: total %d, truncated %v", r.Total, r.Truncated)
	}

	// Bans that never stop arriving, against a small last page: the command
	// still gets past what it has read and ends.
	p.set(func() {
		p.bans = testBans(1500)
		next := 1500
		p.onPage = func(int) {
			for range 3 {
				p.bans = append([]admin.Ban{testBan(next)}, p.bans...)
				next++
			}
		}
	})
	r = p.list(t, "bans", "--limit", "1001")
	uniqueWant(t, column(r, "source"), 1001)
	if !r.Truncated || len(p.pages()) > 4 {
		t.Errorf("never still: truncated %v, pages %v", r.Truncated, p.pages())
	}

	// A binding that comes again, seconds later, is the same one.
	p.set(func() {
		p.regs = testRegs(1500)
		p.onPage = func(n int) {
			if n == 1 {
				first := testRegs(1)[0]
				first.AOR = "sip:00000@a.example.com"
				p.regs = append([]admin.Registration{first}, p.regs...)
			}
		}
	})
	r = p.list(t, "registrations", "--limit", "5000")
	uniqueWant(t, column(r, "aor"), 1500)
	if r.Total != 1501 {
		t.Errorf("total %d", r.Total)
	}

	// One phone's two bindings, alike on every member, on two pages.
	p.set(func() {
		p.regs = testRegs(1500)
		p.regs[1000] = p.regs[999]
	})
	if r = p.list(t, "registrations", "--limit", "5000"); r.Returned != 1500 {
		t.Errorf("returned %d, want both bindings of the pair", r.Returned)
	}
}

// Entries that were read leave before the next page: what moves up past the
// offset is still listed.
func TestListsKeepWhatStays(t *testing.T) {
	p := startListStub(t)
	for _, gone := range []int{1, 25, 400} {
		for _, c := range []struct{ name, key string }{{"registrations", "aor"}, {"bans", "source"}} {
			p.set(func() {
				p.regs, p.bans = testRegs(2500), testBans(2500)
				p.onPage = func(n int) {
					if n == 1 {
						p.regs, p.bans = p.regs[gone:], p.bans[gone:]
					}
				}
			})
			r := p.list(t, c.name, "--limit", "5000")
			// All 2500: the ones that left had been read.
			uniqueWant(t, column(r, c.key), 2500)
			if r.Total != 2500-gone || r.Truncated {
				t.Errorf("%s, %d gone: total %d, truncated %v", c.name, gone, r.Total, r.Truncated)
			}
		}
	}
}

func TestEmptyLists(t *testing.T) {
	p := startListStub(t)
	for _, name := range []string{"calls", "registrations", "bans"} {
		code, env := runRuntime(t, p.sock, p.cfg, name)
		if want := `{"total":0,"returned":0,"truncated":false,"items":[]}`; code != ExitOK || string(env.Result) != want {
			t.Errorf("%s: exit %d, result %s", name, code, env.Result)
		}
		code, out, _ := runCLI(name, "-c", p.cfg, "--socket", p.sock)
		if code != ExitOK || out != "0 of 0 "+name+"\n" {
			t.Errorf("%s: exit %d, text %q", name, code, out)
		}
	}
}

func TestListFailsOnALaterPage(t *testing.T) {
	p := startListStub(t)
	for _, name := range []string{"registrations", "bans"} {
		p.set(func() {
			p.regs, p.bans = testRegs(1500), testBans(1500)
			p.onPage = func(n int) {
				if n == 1 {
					panic("the second page fails")
				}
			}
		})
		code, env := runRuntime(t, p.sock, p.cfg, name, "--limit", "5000")
		wantError(t, code, env, ExitFailed, "failed")
		code, out, errOut := runCLI(name, "--limit", "5000", "-c", p.cfg, "--socket", p.sock)
		if out != "" || errOut == "" {
			t.Errorf("%s: exit %d, stdout %.100q, stderr %q", name, code, out, errOut)
		}
	}
}

func TestListUsage(t *testing.T) {
	p := startListStub(t)
	for _, name := range []string{"calls", "registrations", "bans"} {
		for _, args := range [][]string{{"--limit", "0"}, {"--limit", "-1"}, {"--limit", "many"}, {"extra"}, {"--wait", "1s"}} {
			code, env := runRuntime(t, p.sock, p.cfg, append([]string{name}, args...)...)
			wantError(t, code, env, ExitUsage, "usage")
		}
		code, env := runRuntime(t, p.sock+".none", p.cfg, name)
		wantError(t, code, env, ExitUnreachable, "not_running")
	}
}

func TestListTextOutput(t *testing.T) {
	p := startListStub(t)
	const evil = "a\x1b[2J\r\n\tb\u009b\u202e\x7f\"\\"
	p.set(func() {
		p.calls = testCalls(21, func(i int) string { return strconv.Itoa(i) + evil })
		p.regs = testRegs(1)
		p.regs[0].AOR, p.regs[0].User = evil, evil
		p.bans = testBans(1)
	})
	for name, lines := range map[string]int{"calls": 22, "registrations": 3, "bans": 3} {
		code, out, errOut := runCLI(name, "-c", p.cfg, "--socket", p.sock)
		if code != ExitOK || errOut != "" || strings.Count(out, "\n") != lines {
			t.Errorf("%s: exit %d, stderr %q, text %q", name, code, errOut, out)
		}
		if i := strings.IndexFunc(out, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }); i >= 0 {
			t.Errorf("%s: unprintable at %d in %q", name, i, out)
		}
	}
	_, out, _ := runCLI("calls", "-c", p.cfg, "--socket", p.sock)
	for _, want := range []string{"CALL-ID", `0a\x1b[2J\r\n\tb\u009b\u202e\x7f\"\\`, "20 of 21 calls (--limit N prints more)\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q: %s", want, out)
		}
	}
	p.set(func() { p.regs[0].AOR = `sip:"x"\y@example.com` })
	if _, out, _ := runCLI("registrations", "-c", p.cfg, "--socket", p.sock); !strings.Contains(out, `sip:"x"\y@example.com  `) {
		t.Errorf("a printable AoR is changed: %s", out)
	}
}

func TestListJSONHoldsNothingUnprintable(t *testing.T) {
	p := startListStub(t)
	const evil = "a\x1b[2J\u009b\x7f\u202e\U000e0001\u00a0"
	const plain = "呼叫é😀<&>\\u009b"
	p.set(func() {
		p.calls = testCalls(1, func(int) string { return evil + plain })
		p.regs = testRegs(1)
		p.regs[0].AOR, p.regs[0].User = evil+plain, evil+plain
	})
	for name, keys := range map[string][]string{"calls": {"call_id"}, "registrations": {"aor", "user"}} {
		code, out, errOut := runCLI(name, "--json", "-c", p.cfg, "--socket", p.sock)
		if code != ExitOK || errOut != "" {
			t.Fatalf("%s: exit %d, stderr %q", name, code, errOut)
		}
		line, ok := strings.CutSuffix(out, "\n")
		if i := strings.IndexFunc(line, func(r rune) bool { return !strconv.IsPrint(r) }); !ok || i >= 0 {
			t.Errorf("%s: unprintable at %d in %q", name, i, out)
		}
		// The backslash of the text is escaped, its printable rest is as it was.
		want := `"a\u001b[2J\u009b\u007f\u202e\udb40\udc01\u00a0呼叫é😀<&>\\u009b"`
		if strings.Count(line, want) != len(keys) {
			t.Errorf("%s: %s lacks %s", name, line, want)
		}
		r := p.list(t, name)
		for _, key := range keys {
			if got := column(r, key); !slices.Equal(got, []string{evil + plain}) {
				t.Errorf("%s: %s decodes to %q", name, key, got)
			}
		}
	}
}
