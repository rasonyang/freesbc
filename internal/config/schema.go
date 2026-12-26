package config

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
)

// PrivateSIPPort is the port of the private SIP socket in the two-address
// layout. It is not configurable. See Config.PrivateAddr for the single-IP
// layout.
const PrivateSIPPort = 5060

const DefaultCarrierPort = 5060

// CarrierUnknown is the name stamped on a request from a carrier source that
// matches no edge.carriers entry. It is reserved.
const CarrierUnknown = "unknown"

// Config is the root of freesbc.yaml. docs/config.md owns the keys.
//
// Parse is the only supported entry point. Snapshots are immutable once
// published: never mutate a *Config after handing it to a Store. Compiled
// fields (Edge.switches, Edge.carrierNets, ...) are populated by validate and
// are only valid on a *Config that has been through Parse. Address fields stay
// strings so they can carry ${VAR}.
type Config struct {
	Public  PublicConfig  `yaml:"public"`
	Private PrivateConfig `yaml:"private"`
	RTP     PortRange     `yaml:"rtp"`
	TLS     *TLSConfig    `yaml:"tls"`
	Edge    EdgeConfig    `yaml:"edge"`
	Shield  ShieldConfig  `yaml:"shield"`
	Admin   *AdminConfig  `yaml:"admin"`
	HEP     *HEPConfig    `yaml:"hep"`

	// envRedact is what ${VAR} expansion substituted, so validate can keep
	// expanded values out of its error messages.
	envRedact envRedaction
}

// PublicConfig is the side facing phones, browsers and carriers.
type PublicConfig struct {
	IP   string `yaml:"ip"`
	Bind string `yaml:"bind"`
}

// PrivateConfig is the side facing the switch.
type PrivateConfig struct {
	IP string `yaml:"ip"`
}

type TLSConfig struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// ListenPorts are the edge's public ports on public.bind; 0 = not enabled.
type ListenPorts struct {
	UDP int `yaml:"udp"`
	TCP int `yaml:"tcp"`
	TLS int `yaml:"tls"`
	WS  int `yaml:"ws"`
	WSS int `yaml:"wss"`
}

// Transports are the edge.listen (and edge.advertise) keys, in the order
// listeners are opened and listed.
var Transports = [...]string{"udp", "tcp", "tls", "ws", "wss"}

// Port is 0 when the transport is not set or unknown.
func (l ListenPorts) Port(transport string) int {
	switch transport {
	case "udp":
		return l.UDP
	case "tcp":
		return l.TCP
	case "tls":
		return l.TLS
	case "ws":
		return l.WS
	case "wss":
		return l.WSS
	}
	return 0
}

// EdgeConfig is the SIP/RTP/WebRTC edge proxy.
type EdgeConfig struct {
	Switch                    []string    `yaml:"switch"`
	SwitchDrain               []string    `yaml:"switch_drain"`
	SwitchCarrierPort         int         `yaml:"switch_carrier_port"`
	Listen                    ListenPorts `yaml:"listen"`
	Advertise                 ListenPorts `yaml:"advertise"`
	Carriers                  CarrierMap  `yaml:"carriers"`
	CarrierSources            []string    `yaml:"carrier_sources"`
	SRTP                      string      `yaml:"srtp"`
	AllowInsecureSDES         bool        `yaml:"allow_insecure_sdes"`
	AllowRegisterAuthMismatch bool        `yaml:"allow_register_auth_mismatch"`

	// Compiled by validate.
	switches    []netip.AddrPort
	drained     []netip.AddrPort
	carrierNets []netip.Prefix // carrier_sources only
	carriers    []Carrier      // sorted by name
}

// SDES-SRTP policies (edge.srtp and edge.carriers.<name>.srtp).
const (
	SRTPOff      = "off"
	SRTPOptional = "optional"
	SRTPRequired = "required"
)

const (
	CarrierUDP = "udp"
	CarrierTCP = "tcp"
	CarrierTLS = "tls"
)

const DefaultCarrierTLSPort = 5061

// CarrierConfig is one edge.carriers value as written: the string form
// "host[:port]" (UDP), or a mapping. UnmarshalYAML accepts both.
type CarrierConfig struct {
	Host       string `yaml:"host"`
	Transport  string `yaml:"transport"`
	CAFile     string `yaml:"ca_file"`
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
	SRTP       string `yaml:"srtp"`
}

const carrierShapeHint = `want "host[:port]" or a mapping of host, transport, ca_file, client_cert, client_key, srtp`

// CarrierMap is the edge.carriers mapping. It decodes through the outer YAML
// decoder so entry errors keep the file's own line numbers and name the entry.
type CarrierMap map[string]CarrierConfig

func (m *CarrierMap) UnmarshalYAML(unmarshal func(any) error) error {
	var raw map[string]CarrierConfig
	err := unmarshal(&raw)
	if err == nil {
		*m = raw
		return nil
	}
	var ce *carrierError
	if errors.As(err, &ce) && ce.carrier == "" && ce.node != nil {
		ce.carrier = findCarrierName(unmarshal, ce.node)
	}
	return err
}

// UnmarshalYAML accepts a scalar (the host) or a strict mapping. It decodes
// through the outer YAML decoder rather than re-parsing the entry's own bytes,
// so decode errors keep positions in the config file.
func (c *CarrierConfig) UnmarshalYAML(unmarshal func(any) error) error {
	var node ast.Node
	_ = unmarshal(&node)
	switch node.(type) {
	case *ast.MappingNode, *ast.MappingValueNode, *ast.SequenceNode:
	default:
		var host string
		if err := unmarshal(&host); err == nil {
			*c = CarrierConfig{Host: strings.TrimSpace(host)}
			return nil
		}
	}
	type plain CarrierConfig
	var p plain
	if err := unmarshal(&p); err != nil {
		return newCarrierError(err, node)
	}
	*c = CarrierConfig(p)
	return nil
}

func newCarrierError(err error, node ast.Node) *carrierError {
	ce := &carrierError{
		line: yamlErrorLine(err, node),
		node: node,
	}
	var ufe *yaml.UnknownFieldError
	var te *yaml.TypeError
	var unte *yaml.UnexpectedNodeTypeError
	var yerr yaml.Error
	switch {
	case errors.As(err, &ufe):
		ce.msg = carrierShapeHint + ": " + ufe.GetMessage()
	case errors.As(err, &te):
		if te.StructFieldName != nil {
			ce.field = carrierFieldYAMLName(*te.StructFieldName)
		}
		if ce.field != "" && te.DstType != nil && te.DstType.Kind() == reflect.String {
			ce.msg = "want a string"
		} else {
			ce.msg = te.GetMessage()
		}
	case errors.As(err, &unte):
		if _, isMap := node.(ast.MapNode); !isMap {
			ce.msg = carrierShapeHint
		} else {
			ce.msg = unte.GetMessage()
		}
	case errors.As(err, &yerr):
		ce.msg = yerr.GetMessage()
	default:
		ce.msg = err.Error()
	}
	return ce
}

func yamlErrorLine(err error, fallback ast.Node) int {
	var yerr yaml.Error
	if errors.As(err, &yerr) {
		if tk := yerr.GetToken(); tk != nil && tk.Position != nil {
			return tk.Position.Line
		}
	}
	if fallback != nil {
		if tk := fallback.GetToken(); tk != nil && tk.Position != nil {
			return tk.Position.Line
		}
	}
	return 0
}

func carrierFieldYAMLName(structField string) string {
	_, goName, ok := strings.Cut(structField, ".")
	if !ok {
		goName = structField
	}
	if sf, ok := reflect.TypeFor[CarrierConfig]().FieldByName(goName); ok {
		return fieldLabel(sf)
	}
	return ""
}

func findCarrierName(unmarshal func(any) error, target ast.Node) string {
	var root ast.Node
	if unmarshal(&root) == nil {
		if mn, ok := unwrapAnchor(root).(ast.MapNode); ok {
			iter := mn.MapRange()
			for iter.Next() {
				if unwrapAnchor(iter.Value()) == target {
					if s, ok := iter.Key().(*ast.StringNode); ok {
						return s.Value
					}
				}
			}
		}
	}
	var nodes map[string]ast.Node
	if unmarshal(&nodes) == nil {
		for _, k := range sortedKeys(nodes) {
			if unwrapAnchor(nodes[k]) == target {
				return k
			}
		}
	}
	return ""
}

func unwrapAnchor(n ast.Node) ast.Node {
	for a, ok := n.(*ast.AnchorNode); ok; a, ok = n.(*ast.AnchorNode) {
		n = a.Value
	}
	return n
}

// Plain reports whether the entry is the bare UDP "host[:port]" form.
func (c CarrierConfig) Plain() bool {
	return (c.Transport == "" || c.Transport == CarrierUDP) && c.CAFile == "" && c.ClientCert == "" && c.ClientKey == "" &&
		(c.SRTP == "" || c.SRTP == SRTPOff)
}

// Carrier is one validated edge.carriers entry.
type Carrier struct {
	Name string
	// Host is the lower-cased host as written: a DNS name (no trailing
	// dot) or the canonical literal IP.
	Host string
	Port int
	// ExplicitPort is true when the entry wrote a port. A DNS-name entry
	// without one is resolved through SRV; with one, through A/AAAA only
	// (RFC 3263 §4.2).
	ExplicitPort bool
	// Addr is the literal IP when Host is one, else the zero Addr.
	Addr                          netip.Addr
	Transport                     string
	CAFile, ClientCert, ClientKey string
	SRTP                          string
}

// DialPort is the port the carrier is dialed on when SRV gives none: the
// written port, else 5061 for tls and 5060 otherwise. Port itself stays the
// port a switch Request-URI is matched by (5060 when none is written).
func (c Carrier) DialPort() int {
	if !c.ExplicitPort && c.Transport == CarrierTLS {
		return DefaultCarrierTLSPort
	}
	return c.Port
}

func (c Carrier) Literal() bool { return c.Addr.IsValid() }

type ShieldConfig struct {
	RateLimit          string   `yaml:"rate_limit"`
	CarrierRateLimit   string   `yaml:"carrier_rate_limit"`
	Ban                Duration `yaml:"ban"`
	MaxSessions        int      `yaml:"max_sessions"`
	InviteRateLimit    string   `yaml:"invite_rate_limit"`
	RegisterBan        string   `yaml:"register_ban"`
	RegisterBanAOR     string   `yaml:"register_ban_aor"`
	AdmissionBan       string   `yaml:"admission_ban"`
	RegisterBanLong    string   `yaml:"register_ban_long"`
	RegisterBanAORLong string   `yaml:"register_ban_aor_long"`
	AdmissionBanLong   string   `yaml:"admission_ban_long"`
}

type AdminConfig struct {
	Listen       string   `yaml:"listen"`
	PasswordHash string   `yaml:"password_hash"`
	AllowRemote  bool     `yaml:"allow_remote"`
	AllowedHosts []string `yaml:"allowed_hosts"`
	Pprof        bool     `yaml:"pprof"`
}

const (
	HEPUDP = "udp"
	HEPTCP = "tcp"
	HEPTLS = "tls"
)

type HEPConfig struct {
	Address   string        `yaml:"address"`
	Transport string        `yaml:"transport"`
	TLS       *HEPTLSConfig `yaml:"tls"`
	CaptureID uint32        `yaml:"capture_id"`
	NodeName  string        `yaml:"node_name"`
	// Nil means the default, true.
	RedactAuth *bool `yaml:"redact_auth"`
}

type HEPTLSConfig struct {
	CA   string `yaml:"ca"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

const AdminUser = "admin"

// MinBcryptCost is the lowest bcrypt cost admin.password_hash may carry, and
// the cost `freesbc hash-password` generates.
const MinBcryptCost = 10

var DefaultRTP = PortRange{Min: 20000, Max: 29999}

func withDefaults(c *Config) {
	if c.Public.Bind == "" {
		c.Public.Bind = c.Public.IP
	}
	if c.RTP == (PortRange{}) {
		c.RTP = DefaultRTP
	}
	if c.Edge.SRTP == "" {
		c.Edge.SRTP = SRTPOff
	}
	if c.Shield.MaxSessions == 0 {
		c.Shield.MaxSessions = c.SessionPairs()
	}
	if c.Shield.RateLimit == "" {
		c.Shield.RateLimit = "20/s per_ip"
	}
	if c.Shield.CarrierRateLimit == "" {
		c.Shield.CarrierRateLimit = "200/s per_ip"
	}
	if c.Shield.Ban == 0 {
		c.Shield.Ban = Duration(time.Hour)
	}
	if c.Shield.RegisterBan == "" {
		c.Shield.RegisterBan = DefaultRegisterBan
	}
	if c.Shield.RegisterBanAOR == "" {
		c.Shield.RegisterBanAOR = DefaultRegisterBanAOR
	}
	if c.Shield.AdmissionBan == "" {
		c.Shield.AdmissionBan = DefaultAdmissionBan
	}
	if c.Shield.RegisterBanLong == "" {
		c.Shield.RegisterBanLong = DefaultRegisterBanLong
	}
	if c.Shield.RegisterBanAORLong == "" {
		c.Shield.RegisterBanAORLong = DefaultRegisterBanAORLong
	}
	if c.Shield.AdmissionBanLong == "" {
		c.Shield.AdmissionBanLong = DefaultAdmissionBanLong
	}
	if h := c.HEP; h != nil {
		if h.Transport == "" {
			h.Transport = HEPUDP
		}
		if h.RedactAuth == nil {
			on := true
			h.RedactAuth = &on
		}
	}
}

func (c *Config) HEPRedact() bool {
	return c.HEP == nil || c.HEP.RedactAuth == nil || *c.HEP.RedactAuth
}

// PublicIP is the address advertised to public peers. Only meaningful on a
// validated Config.
func (c *Config) PublicIP() netip.Addr { return mustAddr(c.Public.IP) }

// PublicBind is the local address every public socket binds.
func (c *Config) PublicBind() netip.Addr { return mustAddr(c.Public.Bind) }

// AdvertisedPort is the public port FreeSBC advertises for a listener:
// edge.advertise.<transport> when set, else edge.listen.<transport>. It is 0
// when the transport has no listener.
func (c *Config) AdvertisedPort(transport string) int {
	listen := c.Edge.Listen.Port(transport)
	if listen == 0 {
		return 0
	}
	if adv := c.Edge.Advertise.Port(transport); adv != 0 {
		return adv
	}
	return listen
}

// PortTranslated reports whether any listener advertises a port other than the
// one it binds.
func (c *Config) PortTranslated() bool {
	for _, tr := range Transports {
		if c.AdvertisedPort(tr) != c.Edge.Listen.Port(tr) {
			return true
		}
	}
	return false
}

// SharedSocket reports whether private.ip and public.bind are one address, so
// a single UDP socket serves both sides (the single-IP layout behind 1:1 NAT).
// On a validated Config it implies every other condition of that layout
// (validateSharedSocket). It reads the two address strings, so it is usable
// while a Config is still being defaulted or validated.
func (c *Config) SharedSocket() bool {
	bind, err1 := netip.ParseAddr(c.Public.Bind)
	priv, err2 := netip.ParseAddr(c.Private.IP)
	return err1 == nil && err2 == nil && !bind.IsUnspecified() && bind.Unmap() == priv.Unmap()
}

// PrivateIP is both the bind and the advertised address.
func (c *Config) PrivateIP() netip.Addr { return mustAddr(c.Private.IP) }

// PrivateAddr is the private SIP socket: private.ip:5060 (PrivateSIPPort),
// except in the single-IP layout (SharedSocket), where it is the public udp
// listener, private.ip:<edge.listen.udp>. It is the one place the private
// socket's port is decided.
func (c *Config) PrivateAddr() netip.AddrPort {
	port := PrivateSIPPort
	if c.SharedSocket() && c.Edge.Listen.UDP != 0 {
		port = c.Edge.Listen.UDP
	}
	return netip.AddrPortFrom(c.PrivateIP(), uint16(port))
}

// PublicPairs is how many RTP/RTCP pairs the public plane can hand out: the
// rtp range less the pair holding the public udp listener (edge.listen.udp),
// which binds the same address.
func (c *Config) PublicPairs() int { return c.RTP.PairsExcluding(c.Edge.Listen.UDP) }

// SessionPairs is how many calls the rtp range can anchor: a call takes one
// pair per plane, so it is the smaller of the two planes' counts, and in
// the single-IP layout (one address, one range for both planes, two pairs per
// call) half the pairs left once the one SIP socket's pair is out.
func (c *Config) SessionPairs() int {
	return SessionPairs(c.RTP, c.Edge.Listen.UDP, int(c.PrivateAddr().Port()), c.SharedSocket())
}

// SessionPairs is Config.SessionPairs for explicit inputs (publicUDP is 0 when
// there is no public udp listener). The edge passes its actual private socket's
// port, which a test seam can move.
func SessionPairs(r PortRange, publicUDP, privatePort int, shared bool) int {
	if shared {
		return r.PairsExcluding(publicUDP, privatePort) / 2
	}
	return min(r.PairsExcluding(publicUDP), r.PairsExcluding(privatePort))
}

// Switches returns the edge.switch nodes in file order.
func (c *Config) Switches() []netip.AddrPort { return c.Edge.switches }

// DrainedSwitches returns the edge.switch_drain nodes in file order.
func (c *Config) DrainedSwitches() []netip.AddrPort { return c.Edge.drained }

// CarrierSourceNets returns edge.carrier_sources alone: the extra inbound
// carrier addresses that match on any public transport.
func (c *Config) CarrierSourceNets() []netip.Prefix {
	return append([]netip.Prefix(nil), c.Edge.carrierNets...)
}

// CarrierList returns the edge.carriers entries sorted by name.
func (c *Config) CarrierList() []Carrier { return c.Edge.carriers }

// WebRTC reports whether the edge serves WebSocket clients (any of
// edge.listen.ws/wss is set), which enables WebRTC.
func (c *Config) WebRTC() bool { return c.Edge.Listen.WS != 0 || c.Edge.Listen.WSS != 0 }

func mustAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a.Unmap()
}
