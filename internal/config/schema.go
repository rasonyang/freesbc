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
// layout, private.ip:5060. It is not configurable. In the single-IP layout
// the socket is the public udp listener and its port is edge.listen.udp
// (Config.PrivateAddr).
const PrivateSIPPort = 5060

// DefaultCarrierPort is the port assumed for an edge.carriers entry that
// names none.
const DefaultCarrierPort = 5060

// CarrierUnknown is the name stamped on a request from a carrier source that
// matches no edge.carriers entry. It is reserved and cannot be used as a
// carrier name.
const CarrierUnknown = "unknown"

// Config is the root of freesbc.yaml (schema v2).
//
// Lifecycle: Parse (the only supported entry point) unmarshals the file
// strictly, expands ${ENV_VAR} references, applies defaults, and validates
// — then the resulting *Config is published via a Store. Snapshots are
// immutable once published: never mutate a *Config after handing it to a
// Store. Compiled fields (Edge.switches, Edge.carrierNets, ...) are
// populated by validate and are only valid on a *Config that has been
// through Parse. Address fields stay strings so they can carry ${VAR}.
type Config struct {
	Public  PublicConfig  `yaml:"public"`
	Private PrivateConfig `yaml:"private"`
	RTP     PortRange     `yaml:"rtp"`
	TLS     *TLSConfig    `yaml:"tls"`
	Edge    EdgeConfig    `yaml:"edge"`
	Shield  ShieldConfig  `yaml:"shield"`
	Admin   *AdminConfig  `yaml:"admin"`
	// HEP mirrors the edge's SIP signaling to a HOMER collector. Nil (the
	// section is absent) means off.
	HEP *HEPConfig `yaml:"hep"`

	// envRedact is set by expandEnv: what ${VAR} expansion substituted, so
	// validate can keep expanded values out of its error messages.
	envRedact envRedaction
}

// PublicConfig is the side facing phones, browsers and carriers.
type PublicConfig struct {
	// IP is advertised in Contact/Via/Record-Route/SDP.
	IP string `yaml:"ip"`
	// Bind is the local address every public socket binds. Empty means IP;
	// it differs only behind 1:1 NAT, where IP is not a local address.
	Bind string `yaml:"bind"`
}

// PrivateConfig is the side facing the switch.
type PrivateConfig struct {
	// IP is both the bind and the advertised address.
	IP string `yaml:"ip"`
}

// TLSConfig is the PEM identity used by edge.listen.tls, edge.listen.wss and a
// remote admin.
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

// Port is the port set for transport ("udp", "tcp", "tls", "ws" or "wss"); 0
// when it is not set or the transport is unknown.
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
	// Switch lists the switch nodes as literal "IP:port" (UDP). One entry
	// is a single upstream; more is a hash-user pool.
	Switch []string `yaml:"switch"`
	// SwitchCarrierPort is the port on each switch node that receives
	// carrier traffic; 0 (the default) means the node's own switch port.
	SwitchCarrierPort int         `yaml:"switch_carrier_port"`
	Listen            ListenPorts `yaml:"listen"`
	// Advertise is the public port FreeSBC names in Via, Contact and
	// Record-Route for each listener, when a NAT in front translates the
	// port (external 16060 to the listen port 5060). A transport left at 0
	// advertises its listen port. Signaling only: the rtp range is never
	// offset.
	Advertise ListenPorts `yaml:"advertise"`
	// Carriers maps a carrier name to its destination: "host[:port]", or a
	// mapping that adds the transport and its TLS settings (CarrierConfig).
	Carriers CarrierMap `yaml:"carriers"`
	// CarrierSources are extra inbound carrier IPs/CIDRs.
	CarrierSources []string `yaml:"carrier_sources"`
	// SRTP is the SDES-SRTP policy for registered clients: off (the
	// default), optional or required. Carriers have their own (CarrierConfig.SRTP).
	SRTP string `yaml:"srtp"`
	// AllowInsecureSDES lets SDES be used on a public leg whose signaling
	// is not TLS or WSS, where the keys travel in the clear.
	AllowInsecureSDES bool `yaml:"allow_insecure_sdes"`
	// AllowRegisterAuthMismatch lets a 2xx to a REGISTER whose digest
	// username differs from the To user record a binding. Off by default: a
	// binding then needs a credential for the AoR it names (or the refresh
	// of a binding that already has one).
	AllowRegisterAuthMismatch bool `yaml:"allow_register_auth_mismatch"`

	// Compiled by validate.
	switches    []netip.AddrPort
	carrierNets []netip.Prefix // carrier_sources only
	carriers    []Carrier      // sorted by name
}

// SDES-SRTP policies (edge.srtp and edge.carriers.<name>.srtp).
const (
	SRTPOff      = "off"
	SRTPOptional = "optional"
	SRTPRequired = "required"
)

// Carrier transports. udp is the default.
const (
	CarrierUDP = "udp"
	CarrierTCP = "tcp"
	CarrierTLS = "tls"
)

// DefaultCarrierTLSPort is the port a tls carrier without an explicit port
// and without an SRV record is dialed on.
const DefaultCarrierTLSPort = 5061

// CarrierConfig is one edge.carriers value as written: the string form
// "host[:port]" (UDP), or a mapping. UnmarshalYAML accepts both.
type CarrierConfig struct {
	Host string `yaml:"host"`
	// Transport is udp (the default), tcp or tls.
	Transport string `yaml:"transport"`
	// CAFile replaces the system roots for this carrier's TLS server
	// certificate. tls only.
	CAFile string `yaml:"ca_file"`
	// ClientCert and ClientKey are the PEM pair presented for mutual TLS:
	// both or neither. tls only.
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
	// SRTP is the SDES-SRTP policy toward this carrier: off (the default),
	// optional or required. Anything but off needs transport: tls unless
	// edge.allow_insecure_sdes is set.
	SRTP string `yaml:"srtp"`
}

const carrierShapeHint = `want "host[:port]" or a mapping of host, transport, ca_file, client_cert, client_key, srtp`

// CarrierMap is the edge.carriers mapping. It decodes through the outer YAML
// decoder so entry errors keep the file's own line numbers and name the entry.
type CarrierMap map[string]CarrierConfig

// UnmarshalYAML decodes edge.carriers through the outer YAML decoder and
// attaches the offending entry's name to any CarrierConfig decode error.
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
	Addr netip.Addr
	// Transport is udp, tcp or tls.
	Transport string
	// CAFile, ClientCert and ClientKey are the tls settings (paths; empty
	// when unset).
	CAFile, ClientCert, ClientKey string
	// SRTP is the SDES-SRTP policy: off, optional or required.
	SRTP string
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

// Literal reports whether the carrier host is an IP literal.
func (c Carrier) Literal() bool { return c.Addr.IsValid() }

type ShieldConfig struct {
	// RateLimit applies to every public source that is not a carrier.
	RateLimit string `yaml:"rate_limit"`
	// CarrierRateLimit applies to carrier sources.
	CarrierRateLimit string `yaml:"carrier_rate_limit"`
	// Ban is how long a source fingerprinted as a scanner stays banned
	// (in memory only).
	Ban Duration `yaml:"ban"`
	// MaxSessions caps concurrent calls holding a session slot (ringing or
	// up), counted from the first out-of-dialog INVITE. 0 = the number of
	// calls the rtp range can anchor. Hot.
	MaxSessions int `yaml:"max_sessions"`
	// InviteRateLimit is a global limit on new out-of-dialog INVITEs from
	// admitted peers ("<n>/<s|m|h>", no per_ip). Empty = off. Hot.
	InviteRateLimit string `yaml:"invite_rate_limit"`
	// RegisterBan bans a public source whose failed REGISTER credential
	// attempts pass a threshold ("<n>/<window>", e.g. "10/10m"), or "off".
	// Default "10/10m". Hot.
	RegisterBan string `yaml:"register_ban"`
	// RegisterBanAOR counts the same refused attempts per AoR across all
	// sources ("<n>/<window>", e.g. "10/10m"), or "off". Over it, REGISTERs
	// for that AoR from a source with no live binding of it are dropped
	// silently for shield.ban. Default "10/10m". Hot.
	RegisterBanAOR string `yaml:"register_ban_aor"`
	// AdmissionBan bans a public source whose requests admission keeps
	// dropping (out-of-dialog INVITE, SUBSCRIBE or MESSAGE from a source that
	// is neither a carrier nor registered) past a threshold ("<n>/<window>",
	// e.g. "50/5m"), or "off". Default "50/5m". Hot.
	AdmissionBan string `yaml:"admission_ban"`
	// RegisterBanLong, RegisterBanAORLong and AdmissionBanLong are a second,
	// long-window stage of the three thresholds above (same syntax, or
	// "off"), counted in the same entries and producing the same bans and
	// locks. They catch a source that stays under the short window's N for
	// as long as it likes. The short key stays the master switch of its
	// class: while it is "off" nothing is counted at either stage. Defaults
	// "20/1h", "20/1h" and "30/1h". Hot.
	RegisterBanLong    string `yaml:"register_ban_long"`
	RegisterBanAORLong string `yaml:"register_ban_aor_long"`
	AdmissionBanLong   string `yaml:"admission_ban_long"`
}

type AdminConfig struct {
	Listen string `yaml:"listen"`
	// PasswordHash is a bcrypt hash (cost >= 10); the user is always "admin".
	PasswordHash string `yaml:"password_hash"`
	// AllowRemote permits a non-loopback listen address, served over HTTPS
	// with the top-level tls identity.
	AllowRemote bool `yaml:"allow_remote"`
	// AllowedHosts are extra host names or IP literals (no port) the admin
	// server accepts in the Host header, besides listen and, on a loopback
	// listen, the loopback names. Optional.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// Pprof serves net/http/pprof under /debug/pprof/ behind the same auth
	// (Basic or a login session) as the rest of the API. Default false.
	Pprof bool `yaml:"pprof"`
}

// HEP transports.
const (
	HEPUDP = "udp"
	HEPTCP = "tcp"
	HEPTLS = "tls"
)

// HEPConfig is the hep section: where and how the edge ships a copy of every
// SIP message to HOMER over HEPv3. There is no password: HOMER 11 ignores the
// HEP auth key chunk.
type HEPConfig struct {
	// Address is the collector as a literal IP:port (HOMER 11: 9060 for
	// udp and tcp, 9061 for tls).
	Address string `yaml:"address"`
	// Transport is udp (the default), tcp or tls.
	Transport string `yaml:"transport"`
	// TLS holds the client settings; transport: tls only.
	TLS *HEPTLSConfig `yaml:"tls"`
	// CaptureID is the capture agent ID (HEP chunk 0x0c).
	CaptureID uint32 `yaml:"capture_id"`
	// NodeName is the capture node name (HEP chunk 0x13); optional.
	NodeName string `yaml:"node_name"`
	// RedactAuth masks the value of Authorization and Proxy-Authorization
	// in the mirrored copy. Nil means the default, true (see withDefaults).
	RedactAuth *bool `yaml:"redact_auth"`
}

// HEPTLSConfig is the TLS client side of the hep section.
type HEPTLSConfig struct {
	// CA replaces the system roots for the collector's certificate.
	CA string `yaml:"ca"`
	// Cert and Key are the PEM pair presented for HOMER's mutual TLS:
	// both or neither.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// AdminUser is the only admin user name.
const AdminUser = "admin"

// MinBcryptCost is the lowest bcrypt cost admin.password_hash may carry, and
// the cost `freesbc hash-password` generates.
const MinBcryptCost = 10

// DefaultRTP is the RTP range used when rtp is unset.
var DefaultRTP = PortRange{Min: 20000, Max: 29999}

// withDefaults fills spec-defined defaults on a freshly parsed Config.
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

// HEPRedact reports whether the hep mirror masks Authorization headers. True
// when hep is off, so a caller never has to special-case the default.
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

// PortTranslated reports whether any listener advertises a port other than
// the one it binds (edge.advertise).
func (c *Config) PortTranslated() bool {
	for _, tr := range Transports {
		if c.AdvertisedPort(tr) != c.Edge.Listen.Port(tr) {
			return true
		}
	}
	return false
}

// SharedSocket reports whether private.ip and public.bind are one address,
// so a single UDP socket, private.ip:<edge.listen.udp> and the public udp listener, serves
// both sides (the single-IP layout behind 1:1 NAT). On a validated Config it
// implies every other condition of that layout (validateSharedSocket). It
// reads the two address strings, so the answer does not depend on the order
// validation runs in, and it is usable while a Config is still being
// defaulted.
func (c *Config) SharedSocket() bool {
	bind, err1 := netip.ParseAddr(c.Public.Bind)
	priv, err2 := netip.ParseAddr(c.Private.IP)
	return err1 == nil && err2 == nil && !bind.IsUnspecified() && bind.Unmap() == priv.Unmap()
}

// PrivateIP is the private bind and advertised address.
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

// PrivatePairs is the same for the private plane: the rtp range less the pair
// holding the private SIP socket (PrivateAddr).
func (c *Config) PrivatePairs() int { return c.RTP.PairsExcluding(int(c.PrivateAddr().Port())) }

// SessionPairs is how many calls the rtp range can anchor: a call takes one
// pair per plane, so it is the smaller of PublicPairs and PrivatePairs, and in
// the single-IP layout (one address, one range for both planes, two pairs per
// call) half the pairs left once the one SIP socket's pair is out.
func (c *Config) SessionPairs() int {
	return SessionPairs(c.RTP, c.Edge.Listen.UDP, int(c.PrivateAddr().Port()), c.SharedSocket())
}

// SessionPairs is Config.SessionPairs for explicit inputs: the range, the
// public udp port (0 if none), the private SIP socket's port and whether both
// planes share one address. The edge calls it with its actual private socket
// so a test seam that moves that socket is honoured.
func SessionPairs(r PortRange, publicUDP, privatePort int, shared bool) int {
	if shared {
		return r.PairsExcluding(publicUDP, privatePort) / 2
	}
	return min(r.PairsExcluding(publicUDP), r.PairsExcluding(privatePort))
}

// Switches returns the edge.switch nodes in file order.
func (c *Config) Switches() []netip.AddrPort { return c.Edge.switches }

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
