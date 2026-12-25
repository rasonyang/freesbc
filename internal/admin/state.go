package admin

import (
	"net/http"
	"strconv"
	"time"
)

// The read-only live-state tables. No type here carries a client token, Call-ID,
// Contact or credential.

// Registration is one live client binding.
type Registration struct {
	AOR       string
	User      string
	Transport string
	Source    string // transport source "IP:port"
	Client    string // client address a same-host proxy reported, or ""
	ExpiresAt time.Time
}

// CarrierRegistration is one live switch-to-carrier registration.
type CarrierRegistration struct {
	Carrier string
	User    string
	Token   string // the opaque fsbc token FreeSBC put in the carrier Contact
	Node    string // switch node "IP:port"
	Expires time.Time
}

// Ban is one live shield ban.
type Ban struct {
	Source string // IP, or IP:port for a UDP socket ban
	Kind   string // "ip", "udp_ip" or "udp_socket"
	Reason string // "scanner", "register", "admission", "malformed" or "connection"
	Since  time.Time
	Until  time.Time
}

// Offender is one source with shield strikes in an open window.
type Offender struct {
	Source string // IPv4 address, IPv6 /64 prefix, or the AoR for "register_aor"
	// Reason is "register", "register_aor", "admission", "admission_udp",
	// "malformed", "malformed_udp" or "connection".
	Reason  string
	Strikes int       // the short stage's count
	Since   time.Time // the short window opened (zero when closed)
	Until   time.Time // the short window closes (the lock end for a locked AoR)
	// LongStrikes, LongSince and LongUntil are the long stage's (zero when
	// its window is closed).
	LongStrikes int
	LongSince   time.Time
	LongUntil   time.Time
}

// SwitchNode is the passive health of one switch node.
type SwitchNode struct {
	Address           string
	State             string // "healthy" or "cooling_down"
	CooldownRemaining time.Duration
	LastFailure       time.Time // zero if never
	// Draining marks a node edge.switch_drain names.
	Draining bool
	// Retiring marks a node a reload removed from edge.switch that a call, a
	// subscription or a carrier registration still uses.
	Retiring bool
}

// CarrierAddress is one resolved carrier destination.
type CarrierAddress struct {
	Address string
	InUse   bool
}

// Carrier is the resolution state of one configured carrier.
type Carrier struct {
	Name       string
	Host       string
	Transport  string
	Mode       string // "literal", "srv", "a", or "" until resolved
	Addresses  []CarrierAddress
	ResolvedAt time.Time // zero for a literal or unresolved carrier
	ExpiresAt  time.Time
	Failing    bool
	LastError  string
}

const (
	// A limit larger than maxPageLimit is clamped, not refused.
	defaultPageLimit = 100
	maxPageLimit     = 1000
	maxUserFilter    = 256
)

func pageParams(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	q := r.URL.Query()
	limit = defaultPageLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			http.Error(w, "limit must be a positive integer", http.StatusBadRequest)
			return 0, 0, false
		}
		limit = min(n, maxPageLimit)
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "offset must be a non-negative integer", http.StatusBadRequest)
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

// stateGET admits only GET and a configured closure.
func stateGET(w http.ResponseWriter, r *http.Request, configured bool) bool {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !configured {
		http.NotFound(w, r)
		return false
	}
	return true
}

func secondsUntil(t, now time.Time) int {
	return max(int(t.Sub(now).Seconds()), 0)
}

// rfc3339 returns nil for the zero time (JSON null).
func rfc3339(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// RegistrationItem is one entry in /api/registrations.
type RegistrationItem struct {
	AOR       string `json:"aor"`
	User      string `json:"user"`
	Transport string `json:"transport"`
	Source    string `json:"source"`
	Client    string `json:"client,omitempty"`
	ExpiresIn int    `json:"expires_in"`
}

// RegistrationsResponse is the /api/registrations response, also decoded by
// ControlClient.
type RegistrationsResponse struct {
	Items  []RegistrationItem `json:"items"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
	Total  int                `json:"total"`
}

func (s *Server) handleRegistrations(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.Registrations != nil) {
		return
	}
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	user := r.URL.Query().Get("user")
	if len(user) > maxUserFilter {
		http.Error(w, "user filter too long", http.StatusBadRequest)
		return
	}
	regs, total := s.deps.Registrations(user, limit, offset)
	now := time.Now()
	items := make([]RegistrationItem, 0, len(regs))
	for _, g := range regs {
		items = append(items, RegistrationItem{
			AOR:       g.AOR,
			User:      g.User,
			Transport: g.Transport,
			Source:    g.Source,
			Client:    g.Client,
			ExpiresIn: secondsUntil(g.ExpiresAt, now),
		})
	}
	writeJSON(w, RegistrationsResponse{Items: items, Limit: limit, Offset: offset, Total: total})
}

func (s *Server) handleCarrierRegistrations(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.CarrierRegistrations != nil) {
		return
	}
	now := time.Now()
	out := []map[string]any{}
	for _, c := range s.deps.CarrierRegistrations() {
		out = append(out, map[string]any{
			"carrier":    c.Carrier,
			"user":       c.User,
			"token":      c.Token,
			"node":       c.Node,
			"expires_in": secondsUntil(c.Expires, now),
		})
	}
	writeJSON(w, out)
}

// BanItem is one entry in /api/shield/bans. Since is null for a zero time.
// The fields are in the order of their members, as a map would write them.
type BanItem struct {
	Kind      string  `json:"kind"`
	Reason    string  `json:"reason"`
	Remaining int     `json:"remaining"`
	Since     *string `json:"since"`
	Source    string  `json:"source"`
}

// BansResponse is the /api/shield/bans response, also decoded by
// ControlClient.
type BansResponse struct {
	BanAddsRejected int64     `json:"ban_adds_rejected"`
	Items           []BanItem `json:"items"`
	Limit           int       `json:"limit"`
	Offset          int       `json:"offset"`
	Total           int       `json:"total"`
}

func (s *Server) handleBans(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.Bans != nil) {
		return
	}
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	bans, total, rejected := s.deps.Bans(limit, offset)
	now := time.Now()
	items := make([]BanItem, 0, len(bans))
	for _, b := range bans {
		items = append(items, BanItem{
			Kind:      b.Kind,
			Reason:    b.Reason,
			Remaining: secondsUntil(b.Until, now),
			Since:     rfc3339(b.Since),
			Source:    b.Source,
		})
	}
	writeJSON(w, BansResponse{Items: items, Total: total, Limit: limit, Offset: offset, BanAddsRejected: rejected})
}

func (s *Server) handleOffenders(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.Offenders != nil) {
		return
	}
	limit, _, ok := pageParams(w, r)
	if !ok {
		return
	}
	top, total := s.deps.Offenders(limit)
	now := time.Now()
	items := make([]map[string]any, 0, len(top))
	for _, o := range top {
		item := map[string]any{
			"source":         o.Source,
			"reason":         o.Reason,
			"strikes":        o.Strikes,
			"remaining":      secondsUntil(o.Until, now),
			"long_strikes":   o.LongStrikes,
			"long_remaining": secondsUntil(o.LongUntil, now),
		}
		// A closed window has no start: the key is omitted.
		if since := rfc3339(o.Since); since != nil {
			item["since"] = since
		}
		if since := rfc3339(o.LongSince); since != nil {
			item["long_since"] = since
		}
		items = append(items, item)
	}
	writeJSON(w, map[string]any{"items": items, "total": total, "limit": limit})
}

// SwitchNodeItem is one entry of /api/switch-nodes. The fields of this and
// the carrier types are in the order of their names, which is the order the
// routes have always written them in.
type SwitchNodeItem struct {
	Address           string  `json:"address"`
	CooldownRemaining int     `json:"cooldown_remaining"`
	Draining          bool    `json:"draining"`
	LastFailure       *string `json:"last_failure"`
	Retiring          bool    `json:"retiring"`
	State             string  `json:"state"`
}

// CarrierItem is one entry of /api/carriers. The times and the age are null
// for a literal or never-resolved carrier.
type CarrierItem struct {
	Addresses       []CarrierAddressItem `json:"addresses"`
	CacheAgeSeconds *int                 `json:"cache_age_seconds"`
	ExpiresAt       *string              `json:"expires_at"`
	Failing         bool                 `json:"failing"`
	Host            string               `json:"host"`
	LastError       string               `json:"last_error"`
	Mode            string               `json:"mode"`
	Name            string               `json:"name"`
	ResolvedAt      *string              `json:"resolved_at"`
	Transport       string               `json:"transport"`
}

// CarrierAddressItem is one resolved destination of a CarrierItem.
type CarrierAddressItem struct {
	Address string `json:"address"`
	InUse   bool   `json:"in_use"`
}

func (s *Server) handleSwitchNodes(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.SwitchNodes != nil) {
		return
	}
	out := []SwitchNodeItem{}
	for _, n := range s.deps.SwitchNodes() {
		out = append(out, SwitchNodeItem{
			Address:           n.Address,
			State:             n.State,
			CooldownRemaining: int(n.CooldownRemaining.Seconds()),
			LastFailure:       rfc3339(n.LastFailure),
			Draining:          n.Draining,
			Retiring:          n.Retiring,
		})
	}
	writeJSON(w, out)
}

func (s *Server) handleCarriers(w http.ResponseWriter, r *http.Request) {
	if !stateGET(w, r, s.deps.Carriers != nil) {
		return
	}
	now := time.Now()
	out := []CarrierItem{}
	for _, c := range s.deps.Carriers() {
		addrs := make([]CarrierAddressItem, 0, len(c.Addresses))
		for _, a := range c.Addresses {
			addrs = append(addrs, CarrierAddressItem{Address: a.Address, InUse: a.InUse})
		}
		var age *int
		if !c.ResolvedAt.IsZero() {
			v := max(int(now.Sub(c.ResolvedAt).Seconds()), 0)
			age = &v
		}
		out = append(out, CarrierItem{
			Name:            c.Name,
			Host:            c.Host,
			Transport:       c.Transport,
			Mode:            c.Mode,
			Addresses:       addrs,
			ResolvedAt:      rfc3339(c.ResolvedAt),
			ExpiresAt:       rfc3339(c.ExpiresAt),
			CacheAgeSeconds: age,
			Failing:         c.Failing,
			LastError:       c.LastError,
		})
	}
	writeJSON(w, out)
}
