# FreeSBC configuration reference

One YAML file configures the whole process (`freesbc run -c freesbc.yaml`). `freesbc init -c <file>` writes a minimal valid file (`public`, `private`, `edge.switch`, `edge.listen.udp`, optionally `rtp` and `admin`) from detected addresses, flags or `FREESBC_*` environment variables, and refuses to overwrite an existing file. The annotated starting point is `freesbc.example.yaml`; `freesbc check -c <file>` validates a file without binding a socket or opening a certificate (add `--deploy` to open the TLS files and `--local-addresses` to check the bind addresses). The code is the source of truth: the schema is `internal/config/schema.go`, the rules are `internal/config/validate.go`, and the reload classes are `internal/config/restart.go`.

Principles of the schema:

- Every fact is written once. Addresses live in `public` and `private`; the edge refers to them.
- Presence enables. There are no `enabled:` flags.
- A key with exactly one valid value does not exist.
- No wildcard binds. Each side binds one specific local address.
- Business routing belongs to the switch (FreeSWITCH or Asterisk). FreeSBC forwards, rewrites addresses, anchors media and enforces allowlists.
- Timers are code constants (see [Constants](#constants)).

## Loading rules

`config.Parse` runs these steps in order:

1. Strict YAML decode. An unknown key is an error with a line number, so any key not in this document is rejected. A decoder panic on malformed input becomes a parse error.
2. `${VAR}` expansion in string values. Only the exact form `${NAME}` (`[A-Za-z_][A-Za-z0-9_]*`) is expanded; `${VAR:-default}` and other malformed references are errors, as is an undefined variable. Expansion runs after the decode, so parse errors never echo a secret, a `${VAR}` in a comment is inert, and expanded values are never re-scanned or written back. Only string fields expand: `rtp`, `shield.ban` and the port numbers are decoded before expansion, so `rtp: ${R}` is a parse error.
3. Defaults.
4. Validation. All problems are collected and reported together. Messages never echo an expanded environment value.

`check` stops after step 4. It does not test whether an address is assigned to this host, does not open `tls` files and binds nothing; `run` does those. `check --deploy` opens the TLS files `run` opens (top-level `tls`, tls carriers, HEP TLS) and `--local-addresses` (with `--deploy`) checks `public.bind` and `private.ip`; neither binds a configured port or contacts a peer (an unaliased 127/8 address is probed with a bind on an ephemeral port, as `run` does).

Writing a first file with `freesbc init` (prompts, flags, `FREESBC_*` variables), the service layout (`/etc/freesbc`, `root:freesbc` mode 0640) and the `freesbc.env` file that supplies `${VAR}` values under systemd are in [install.md](install.md).

## Top-level keys

| Key | Required | Reload |
|---|---|---|
| `public` | yes | restart |
| `private` | yes | restart |
| `rtp` | no (default `20000-29999`) | restart |
| `tls` | when `edge.listen.tls` or `edge.listen.wss` is set, or `admin.allow_remote` is true | restart (paths only; file contents rotate every 10 minutes) |
| `edge` | yes | restart (every key except `switch`, `switch_carrier_port`, `carriers` and `carrier_sources`, which are hot) |
| `shield` | no | hot |
| `admin` | no | restart |
| `hep` | no (off when absent) | restart |

### `public`

The side facing phones, browsers and carriers.

| Key | Default | Rules |
|---|---|---|
| `ip` | required | A literal IP, not `0.0.0.0` / `::`. Advertised in Contact, Via, Record-Route and SDP. |
| `bind` | `ip` | A literal IP, not `0.0.0.0` / `::`. The local address every public socket binds. Set it only behind 1:1 NAT, where `ip` is not a local address. When `bind` differs from `ip` (NAT mode), FreeSBC advertises `ip` in Via, Contact, Record-Route and SDP but cannot tell whether the router forwards the ports to `bind`; see "1:1 NAT checklist" below. |

### `private`

The side facing the switch.

| Key | Default | Rules |
|---|---|---|
| `ip` | required | A literal IP, not `0.0.0.0` / `::`. Both the bind and the advertised address. It must differ from the effective `public.bind`, except in the single-IP layout: `private.ip` may equal `public.bind` when `public.ip` differs from `public.bind` (1:1 NAT), the shared address is private or CGNAT, `edge.listen.udp` is set (any port, it becomes the shared socket's port), `edge.advertise.udp` is unset or equal to it, every `edge.switch` address is private or CGNAT, and no static `edge.carriers` address or `edge.carrier_sources` entry covers an `edge.switch` address (a carrier named by DNS is not checked at startup; an answer that names a switch address is refused at run time, see [`edge.carriers`](#edgecarriers)). One UDP socket then serves both sides and the switch is identified by its source IP; see [Single-IP host behind a 1:1 NAT](edge.md#single-ip-host-behind-a-11-nat). A second address stays the stronger layout. |

The private SIP socket has no key of its own. In the two-address layout it is `private.ip:5060` (`config.PrivateSIPPort`) whatever `edge.listen.udp` is. With `private.ip` equal to `public.bind` it is the public udp listener itself (`Config.SharedSocket`), so its port is `edge.listen.udp` and the switch's outbound proxy is `private.ip:<edge.listen.udp>` (`Config.PrivateAddr`).

#### 1:1 NAT checklist

When `public.bind` differs from `public.ip`, or `edge.advertise` gives a listener a port other than its own (NAT mode either way), `freesbc check` prints, `freesbc init` prints after writing the file, and `freesbc run` logs at WARN (`NAT: the router must forward ...`) the advertised endpoint and the ports the router must forward to `public.bind`: every configured `edge.listen` port (`udp` over UDP; `tcp`, `tls`, `ws`, `wss` over TCP) and the whole `rtp` range over UDP. Each has the same number on both sides, except a listener with an `edge.advertise` port, which is shown `external->internal` (`udp/16060->5060`). The `rtp` range is never translated: it must be forwarded 1:1, with the same numbers. Nothing else binds `public.bind` (the admin API has its own `admin.listen`, the private socket is `private.ip`). Responses follow Via/rport and work without a forward, but in-dialog requests (the 2xx ACK, BYE) follow Contact and Record-Route to `public.ip:<port>`; a missing forward therefore shows as every call ending at 32 s with `reason=ack_timeout` and the WARN `2xx ACK never arrived` (see [Troubleshooting](troubleshooting.md#lost-ack-reasonack_timeout)). `check` exit codes are unchanged. The `edge proxy listening` line shows `advertised=[...]` and `bind=[...]` side by side, and `GET /api/status` gives each listener's `advertised` address in `listener_info`.

```
NAT mode: advertised public endpoint = 203.0.113.7 (udp/16060 tcp/16060 tcp/7443 (wss) udp/16800-16900 (rtp))
REQUIRED forwards -> 172.20.0.4 (same port numbers):
  udp/16060
  tcp/16060
  tcp/7443 (wss)
  udp/16800-16900 (rtp)
in-dialog requests (2xx ACK, BYE) use Contact/Record-Route, not Via:
these ports MUST be reachable from clients.
```

With `edge.listen: { udp: 5060, tcp: 5060, wss: 7443 }` and `edge.advertise: { udp: 16060, tcp: 16060 }` the same router needs:

```
NAT mode: advertised public endpoint = 203.0.113.7 (udp/16060->5060 tcp/16060->5060 tcp/7443 (wss) udp/16800-16900 (rtp))
REQUIRED forwards -> 172.20.0.4 (external->internal where shown, else the same port number; the rtp range is never translated):
  udp/16060->5060
  tcp/16060->5060
  tcp/7443 (wss)
  udp/16800-16900 (rtp)
in-dialog requests (2xx ACK, BYE) use Contact/Record-Route, not Via:
these ports MUST be reachable from clients.
```

A `ws` listener is listed too, with its own label, `tcp/7080 (ws, only a same-host TLS proxy: do not forward)`, and the closing line then reads "the other ports MUST be reachable from clients." FreeSBC cannot tell whether a proxy sits in front of a `ws` listener, so it labels the line instead of guessing: behind a same-host TLS proxy (see [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host)) the `ws` port stays closed to everything but the proxy, and the port clients use is the proxy's, which is not FreeSBC's to list. The `run` WARN carries the same label in its `ports` list.

With `private.ip` equal to `public.bind` (single-IP layout) the checklist ends with three more lines, and `run` logs a WARN in the same terms: that one UDP socket serves both sides, that the switch is identified by its source IP, and the forwards (`udp/<edge.listen.udp>` and the `rtp` range). Other configs print nothing extra.

At startup `run` fails if `public.bind` or `private.ip` is not assigned to a local interface (`CheckLocalAddr`, `internal/edge/edge.go`). An IPv4 loopback address counts when the kernel binds it: on Linux any 127/8 address works without an alias (for example `private.ip: 127.0.0.3` beside a switch on `127.0.0.2`), while on macOS a loopback address other than `127.0.0.1` needs `sudo ifconfig lo0 alias <ip> up`. `check` does not test this.

### `rtp`

`"<min>-<max>"`, a quoted or bare string such as `20000-29999` (default `20000-29999`).

- The YAML decoder requires `0 < min < max`, both at most 65535.
- `min` must be at least 1024.
- The range must hold at least one RTP/RTCP pair: RTP on an even port, RTCP on RTP+1.

- A SIP port may lie inside the range (for example `edge.listen.udp: 16060` with `rtp: 10000-19999`). The pair containing a UDP port FreeSBC's own SIP sockets hold on a plane's address (the public udp listener on `public.bind`; the private SIP socket on `private.ip`: `5060`, or `edge.listen.udp` in the single-IP layout), even or odd, is left out of that plane's allocation and the capacity drops by one pair. It is logged once at startup (`rtp pair left out of media allocation`). A range whose only pair is that one fails validation. Ports held by other processes are not excluded; the allocator skips them when the bind fails.

Capacity: each call anchors one RTP/RTCP pair on each plane, and the planes bind different IPs, so the range holds `(max - min + 1) / 2` calls (with `min` rounded up to even), or, if a SIP port lies in the range, the smaller of the two planes' usable pair counts (`Config.SessionPairs`). `shield.max_sessions` defaults to that number and may not exceed it. In the single-IP layout both planes bind the same address, so a call takes two pairs from the range and it holds half the usable pairs, rounded down; the default and the limit are halved, and the admin port-usage total is the range's usable pair count.

There is one range and two independent allocators over it, one bound to `public.bind` and one to `private.ip`, so a port number can be in use on both sides at once. When the two addresses are equal (single-IP layout) a port is in use once, and each allocator moves on past a port the other holds.

### `tls`

| Key | Rules |
|---|---|
| `cert` | PEM certificate file path. |
| `key` | PEM private key file path. |

Both must be set when `tls` is present. The section is required when `edge.listen.tls` is set, when `edge.listen.wss` is set (browsers refuse an untrusted WSS certificate) or `admin.allow_remote` is true (the admin API must not carry Basic credentials in the clear). The files are opened by `run`, not by plain `check`; `check --deploy` opens them and prints the leaf's subject, SANs, issuer and not-after (expired is an error, under 30 days a warning).

The leaf of the served pair (`Certificate[0]`, so a chain file works) is shown read-only: the WebUI's TLS certificate card on the Overview (with a banner when it expires in under 30 days, has expired, or a renewal on disk failed to load; the card is absent when no listener loaded the pair), `GET /api/tls` and the gauge `freesbc_tls_cert_expiry_timestamp_seconds{path}` (not-after as Unix seconds, `path` the `cert` file; updates on reload; absent when nothing is loaded). `GET /api/tls` returns `{"loaded": false}` when nothing is loaded, otherwise `subject`, `sans`, `issuer`, `not_before`, `not_after`, `key_type`, `key_size`, `key_curve`, `fingerprint_sha256`, `cert_file`, `key_file`, `loaded_at`, `listeners` (`tls`, `wss`, `admin`), `days_to_expiry` (whole days, truncated toward zero: 9.99 days left is 9, 3 days and 4 minutes past is -3, under a day past is 0 with `expired: true`), `expired`, `expiring_soon`, `disk_differs` and `disk_error`. The key and the PEM are never exposed.

The `tls.cert` and `tls.key` paths are restart-only, but the files at those paths are checked every 10 minutes (`tlsCheckInterval`, `internal/edge/tlsholder.go`) by the edge (even when `admin:` is off or admin is the only TLS user). When `edge.LoadTLSPair` succeeds and the full certificate chain differs from the served one, FreeSBC swaps the served certificate atomically without a restart: new TLS handshakes on `tls`, `wss` and remote admin HTTPS present the new chain (clients without SNI included), open connections are untouched, `/api/tls` and `freesbc_tls_cert_expiry_timestamp_seconds` update to the new leaf and load time, and the swap is logged at Info with subject and not-after. A broken pair at startup still fails `run`. On a failed reload (missing/unparsable file, or a mismatched cert/key pair written separately by an ACME tool), FreeSBC keeps serving the previous certificate, logs a Warn when the error changes, and caches the failure for the next check: `tls_cert_disk_error` is raised, and if the cert file holds a different valid certificate chain, `tls_cert_renewed` is also raised and `freesbc_tls_cert_disk_differs` becomes 1 (0 otherwise, including after a successful swap or when the cert file cannot be read or parsed; absent when nothing is loaded). While `tls_cert_renewed` is active, the `tls_cert_expiry` message notes that a renewed certificate on disk could not be loaded. Health, `/metrics` and `/api/tls` read only cached state and never read files themselves. Alert with `freesbc_tls_cert_expiry_timestamp_seconds - time() < 14 * 86400`, or `freesbc_tls_cert_disk_differs == 1` for a renewed certificate that failed to load.

The DTLS identity for WebRTC media is a per-process self-signed certificate generated at startup. It is independent of `tls`.

### `edge`

| Key | Default | Rules |
|---|---|---|
| `switch` | required | List of literal `IP:port` (UDP), at least one. |
| `switch_carrier_port` | `0` (the node's own `switch` port) | `0` or 1-65535. |
| `listen` | required | At least one of `udp`, `tcp`, `tls`, `ws`, `wss`. |
| `advertise` | none (each listener advertises its `listen` port) | Map of `udp`, `tcp`, `tls`, `ws`, `wss` to the port named in Via, Contact and Record-Route, 1-65535, only for a transport `listen` sets. |
| `carriers` | none | Map of name to `host[:port]`, or to a mapping `{host, transport, ca_file, client_cert, client_key, srtp}`. |
| `srtp` | `off` | SDES-SRTP policy for registered clients: `off`, `optional` or `required`. Applied per call by the transport the client registered over — `required` refuses every call from a `udp`/`tcp` client with 488 unless `edge.allow_insecure_sdes` is true — see [What the media plane can and cannot protect](edge.md#what-the-media-plane-can-and-cannot-protect). |
| `allow_insecure_sdes` | `false` | Allow SDES on a leg whose signaling is not TLS or WSS. |
| `allow_register_auth_mismatch` | `false` | Let a 2xx to a REGISTER whose digest username differs from the To user record a binding. |
| `carrier_sources` | none | List of IPs or CIDRs. |

#### `edge.switch`

The switch nodes, as literal `IP:port` over UDP (no DNS: a host name is a validation error). Rules: each entry is a valid IP with port 1-65535, not unspecified, not repeated, and not FreeSBC's own private socket (`Config.PrivateAddr`: `private.ip:5060`, or the shared socket). In the single-IP layout every entry must also be a private or CGNAT address, because the switch is trusted by its source IP there.

One entry is a single upstream. More than one is a pool: a request picks a node by rendezvous hashing (highest random weight) of the lower-cased user part and each node's `IP:port`, so a node change or cooldown moves only the users of that node. A node that answered nothing is skipped for 30 s (passive cooldown), and after 3 unanswered REGISTERs in a row it is not dialed for REGISTER at all (30 s, 1 m, then 5 m; constants, see `docs/edge.md`). The nodes must share a registration store. A node is named by its `IP:port` in logs and in `GET /api/switch-nodes`.

A carrier registration, and the calls delivered to it, stay on the node that registered while that node is in `edge.switch`.

`edge.switch` and `edge.switch_carrier_port` are hot. A reload that changes either is checked, with the carrier keys, against the settings the process started with (`config.ValidateReload`, `internal/config/restart.go`): no node may be the private socket the process runs, and in the single-IP layout the rules above apply to the shared address the process has. The switch nodes cannot change while a move of the private socket waits for a restart (`private.ip`, and in the single-IP layout `public.bind` or `edge.listen.udp`, saved with them or earlier; `config.ValidateSwitchSocket`): change the switch nodes first, or restart to apply both. A failure fails the reload as a whole, as for [`edge.carriers`](#edgecarriers). A reload that passes applies at once to every new out-of-dialog request:

- New requests hash over the new node list. With rendezvous hashing only the users of a removed or added node move (to the next-ranked node, or onto the added node), so a node that stays keeps its users; a user who moves still costs a re-registration, one more reason the nodes must share a registration store. A node that stays keeps its cooldown and REGISTER breaker state.
- A call or subscription keeps the node it was set up with and never moves. A subscription on a removed node is not extended: a refresh from either end is answered 481, so the subscriber subscribes afresh over the live nodes, and an unsubscribe or a NOTIFY never moves its expiry later.
- A removed node is no longer hashed to and starts nothing new: a new INVITE, SUBSCRIBE or MESSAGE from it is answered 503, so it can no longer place new calls, transfer or forward through FreeSBC. Drain a node on the switch before you remove it from `edge.switch`. Its carrier registrations pin nothing from the reload on: a carrier call to one is hashed over the live nodes like any other. A carrier REGISTER from it is answered 503, except an un-REGISTER (`Expires: 0`, or the wildcard), which passes and removes the binding, so the carrier stops sending to its Contact. It stays trusted on the private socket, masked toward public parties and refused as a carrier address for at least 5 minutes after the reload (`switchRetireGrace`, `internal/edge/switchreload.go`) and until no call or subscription has used it for 32 s (`cancelLinger`, `internal/edge/invite_leg.go`), checked every 30 s; `GET /api/switch-nodes` lists it meanwhile with `retiring: true`. It is then dropped with its cooldown and breaker state; in the single-IP layout its address is an ordinary public source from then on. In the single-IP layout a reload whose literal `edge.carriers` address or `edge.carrier_sources` entry covers its IP fails, as for a live node, until `/api/switch-nodes` no longer lists it.
- An added node is trusted from the reload. In the two-address layout its traffic must still arrive on the interface that owns `private.ip` (see [The private socket's ingress rule](edge.md#the-private-sockets-ingress-rule)). A cached DNS answer of a carrier that holds an added node's IP is refused at once.
- A changed `edge.switch_carrier_port` applies to new carrier calls; a call in progress keeps the address it has.

#### `edge.switch_carrier_port`

The port on each `edge.switch` node that receives carrier traffic (carrier to switch). Default: that node's own `edge.switch` port. FreeSBC sends only requests admitted from a carrier source there, and never client traffic, so the switch can run an unauthenticated carrier profile on it (FreeSWITCH: the `external` profile, 5080, `auth-calls=false`) while clients reach the authenticated port in `edge.switch` (FreeSWITCH: the `internal` profile, 5060, `auth-calls=true`). Hot, with the reload rules of [`edge.switch`](#edgeswitch).

#### `edge.listen`

Ports on `public.bind`; `0` or absent means not enabled; each present value is 1-65535.

| Key | Transport |
|---|---|
| `udp` | SIP over UDP. Required by a `udp` carrier. |
| `tcp` | SIP over TCP, for registered clients and `tcp` carriers. |
| `tls` | SIP over TLS, for registered clients and `tls` carriers; needs `tls`. Min TLS 1.2. |
| `ws` | Plaintext WebSocket: for a TLS-terminating reverse proxy on the same host (see [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host)), or for development. Do not make this port reachable from outside the host. |
| `wss` | WebSocket over TLS; needs `tls`. |

`tcp`, `tls`, `ws` and `wss` are all TCP sockets on `public.bind`, so no two may share a port. `udp` is a separate port space and may share a number with `tcp` (the usual `5060` for both). Setting `ws` or `wss` enables WebRTC (ICE-Lite, DTLS-SRTP, rtcp-mux) for WebSocket clients; `tcp` and `tls` clients get plain RTP like UDP phones.

A client on a stream transport is reachable only through the connection it opened: FreeSBC never dials a client (RFC 5626 flow semantics), and the binding goes when the connection does. FreeSBC answers the RFC 5626 double-CRLF keep-alive ping with a single CRLF. A carrier on `tcp` or `tls` is the one exception: FreeSBC opens (and reopens) the connection to it, because its address is configured.

Every stream transport (`tcp`, `tls`, `ws`, `wss`) is bounded by constants, not keys (design.md §15.2): at most 256 open connections per source IP (an IPv6 source by its /64) and 10000 in all (connections to and from carriers have their own 1024 pool), a 10 s TLS handshake and WebSocket upgrade, a 15 s bound on one message once its first byte has arrived, a 60 s idle timeout (CRLF keep-alives and WebSocket ping/pong frames do not defer it), and 24 KiB per SIP message. The idle timeout does not apply to a connection with a live registration binding, a dialog or a carrier source. A `ws` or `wss` connection is also pinged every 30 s and closed, with its registration bindings, when no pong arrives within 10 s, whatever it carries. Each new connection costs the source one `shield.rate_limit` token, and a failed TLS handshake or WebSocket upgrade is a `shield.admission_ban` strike (see `admission_ban` below). A `ws` or `wss` connection whose source is a local address (loopback, or an address of an interface of this host) is a reverse proxy on the same host: its `X-Forwarded-For` is read from the upgrade request, and the per-source cap, the ban check, the connection token and every other per-source protection below count the client address the header gives (the rightmost entry that is not itself local) instead of the proxy's. Until the upgrade is read such a connection is bound only by the global cap and the 10 s timeout. With no usable header, or from a non-local source (where the header is ignored), the socket address is counted as before. A proxy on another host shares its one source address among all its clients for every per-source limit. No key configures this; see [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host). Open connections and refusals are in `freesbc_edge_stream_connections{transport}`, `freesbc_edge_stream_refused_total{reason}` and `freesbc_edge_stream_closed_total{reason}`. Each connection takes a file descriptor, so raise the process limit (`LimitNOFILE`) above the 10000 cap plus the media ports.

#### `edge.advertise`

The public port FreeSBC names for a listener, when a NAT in front of it translates the port: the router forwards external `16060` to the `5060` FreeSBC binds, so peers must be told `16060`. Keys are the `edge.listen` keys; a transport left out (or `0`) advertises its `listen` port.

```yaml
edge:
  listen:
    udp: 5060
    tls: 5061
  advertise:
    udp: 16060
    tls: 16061
```

- Each value is 1-65535, and only a transport set in `edge.listen` may have one.
- `tcp`, `tls`, `ws` and `wss` are TCP ports on `public.ip` once advertised, so no two of them may advertise the same port (counting a transport left out at its `listen` port). `udp` may share a number with `tcp`.
- Signaling only. The advertised port is what goes into Via sent-by, Contact (including the rewritten Contact of a carrier REGISTER) and Record-Route toward public parties, and what `/api/status` `listener_info` and the `edge proxy listening` line show as `advertised`; the socket still binds `public.bind` with the `listen` port. The `rtp` range gets no offset: SDP names the real media ports, so the router must forward the whole range 1:1 with the same numbers.
- FreeSBC recognises its own Route, Record-Route, Via and Request-URI on the public side by `public.ip` and the advertised port only, since that is the only pair it ever writes. `public.ip` with the `listen` port is not taken as FreeSBC's (behind the NAT it is the router's), and a carrier may be configured there unless `public.bind` equals `public.ip`.
- A `tcp` or `tls` carrier with no matching listener still names the transport's default port (`edge.advertise` needs a listener).
- `check` prints the forwards with the translation (see "1:1 NAT checklist").

#### `edge.carriers`

An allowlist of the destinations the switch may send carrier traffic to. Each key is a name; each value is `host[:port]` (a UDP carrier) or a mapping:

```yaml
carriers:
  plain: sip.carrier-a.com:5060          # string form: UDP
  secure:
    host: sip.carrier-b.com              # same grammar as the string form
    transport: tls                       # udp (default) | tcp | tls
    ca_file: /etc/freesbc/carrier-b-ca.pem   # tls only, optional
    client_cert: /etc/freesbc/client.pem     # tls only; both or neither
    client_key: /etc/freesbc/client.key
    srtp: required                       # off (default) | optional | required; needs tls
```

An unknown key in the mapping is an error. `host` is required. Rules for the mapping and the keys it adds:

- The name matches `[A-Za-z0-9._-]+`. It appears in logs and metrics and is stamped on inbound requests as `X-FreeSBC-Carrier`. `unknown` is reserved for a carrier source that matches no entry (see [`edge.carrier_sources`](#edgecarrier_sources)).
- `host` is a literal IP or a DNS name (labels of letters, digits and interior hyphens; at most 253 characters). A trailing dot is ignored and the host is lower-cased. An unspecified address is rejected.
- The port written in `host` is the port the switch's Request-URI must carry and the port FreeSBC dials. Without one, the Request-URI port is taken as 5060 and the dial port is 5060 (5061 for `tls`) unless SRV says otherwise. An IPv6 literal with a port needs brackets: `[2001:db8::1]:5060`.
- A DNS name without a port is resolved through SRV (`_sip._udp`, `_sip._tcp` or `_sips._tcp` for `transport` udp, tcp, tls), then A/AAAA. A DNS name with a port is resolved through A/AAAA only (RFC 3263 §4.2). Resolution happens on the public side only and is cached for 300 s.
- A DNS-name carrier is trusted as far as its answer goes: every address it resolves to is both where FreeSBC sends that carrier's requests and a carrier source (admitted, rate-limited as a carrier, never banned), and there is no DNSSEC. So every address of the answer, A/AAAA and SRV targets alike, is refused when it is unspecified (with `0.0.0.0/8`), loopback, link-local, multicast or the IPv4 broadcast, one of FreeSBC's own addresses (`public.ip`, `public.bind`, `private.ip`) or an `edge.switch` IP, and also when it is RFC 1918, IPv6 ULA or CGNAT (`100.64.0.0/10`) unless `public.ip` is itself private or CGNAT (the condition the public media plane uses). Loopback is accepted only when `public.ip` or `public.bind` is itself loopback (a single-host lab). A refused address is dropped before the first address is chosen, so it is neither a destination nor a source, and logged at WARN with the carrier, the address and its class; an answer with nothing left is a failed lookup (the last good set is kept and `last_error` in `/api/carriers` and the `carrier_dns:<name>` health condition name the refused addresses). There is no key to lift this. A literal-IP entry is never subject to it, so a carrier on a private network is written as a literal IP; a private `tls` carrier then needs a certificate with that IP in its SANs, with `ca_file` when a private CA signs it.
- No two entries may share the same `host:port` (default port applied).
- A literal-IP entry must not be FreeSBC's own public socket of the same transport (`public.bind` with that `edge.listen` port, or `public.ip` with its advertised port, `edge.advertise` or else the `edge.listen` port), nor an `edge.switch` node.
- `transport` is `udp` (default), `tcp` or `tls`. A `udp` carrier requires `edge.listen.udp`. A `tcp` or `tls` carrier needs no listener to be called, because FreeSBC opens the connection; its own requests to FreeSBC (inbound calls, in-dialog requests) need the matching `edge.listen.tcp` or `edge.listen.tls`, or they can only use the connection FreeSBC opened. A `tls` carrier does not need the top-level `tls`, which is FreeSBC's server identity.
- `srtp` is `off` (default), `optional` or `required`, the SDES-SRTP policy toward that carrier. The string form means `off`. A non-`off` value needs `transport: tls`, unless `edge.allow_insecure_sdes` is `true`; `check` fails otherwise. Unlike a client, a carrier's transport is fixed, so the rule is checked at load.
- `ca_file`, `client_cert` and `client_key` are valid only with `transport: tls`, and `client_cert` and `client_key` come together. `ca_file` replaces the system roots for that carrier (it does not add to them); a file holding only the carrier's own certificate therefore pins that leaf exactly. The pin breaks at the carrier's next certificate renewal; the carrier then stays unreachable until a new file is loaded, and updating the file alone loads nothing (see the reload rules below). Pin the carrier's issuing CA instead when the carrier rotates leaves. The server certificate is verified against `host` and fails closed; there is no option to skip verification, and no revocation check — Go consults no CRL or OCSP, and there is no key for one. Plain `check` does not open these files; `check --deploy` does, with the code `run` uses, and names the key and path of each failure. Startup (`run`) loads them and stops with a message naming the carrier if one is missing or malformed; a reload that cannot load them fails (below).

An entry must equal the `host[:port]` the switch puts in the Request-URI (FreeSWITCH gateway `proxy`, Asterisk aor `contact`). That equality is what makes a request a carrier request.

`edge.carriers` and `edge.carrier_sources` are hot. When a reload changes either, the edge checks the new entries against the settings the process started with, not the ones the file now writes (a `udp` carrier needs the udp listener the process has; `config.ValidateReload`, `internal/config/restart.go`), and loads the files of every `tls` carrier again. If either step fails the reload fails as a whole, a `shield` edit in the same save with it: the previous config stays active and `config_reload_failed` is raised. A file that adds a listener together with a carrier that needs it is therefore a failed reload; a restart applies it. Plain `freesbc check` does not make this check (a restart reads the whole file); `POST /api/config/validate` does. A reload that passes applies at once to every new out-of-dialog request:

- A new carrier is admitted and reachable at once; a DNS-named one is resolved at once, and until that lookup returns a switch request to it gets 503, as at startup. A switch request to a URI no entry names any more (a removed carrier's, a moved carrier's old `host`) gets 404.
- A changed `host`, `transport` or `srtp` applies to new calls. A changed file set applies to the next connection FreeSBC dials to that carrier; an open one is kept. An unchanged DNS-named carrier keeps its cached addresses.
- Nothing live is torn down. A call through a removed or changed carrier keeps the route, carrier name and SRTP policy it was set up with until it ends. A removed or moved carrier's `tcp` or `tls` connection is not dialed again and closes once idle, and its carrier registrations expire on their own.
- An address the file no longer makes a carrier source (a removed or moved carrier's, a removed `carrier_sources` entry) is an ordinary public source at once: `shield.rate_limit`, strikes, bans and admission apply to it, so its new INVITEs are dropped as `invite_not_admitted`. Each such drop is an admission strike against the address (`admissionStrike`, `internal/edge/admission.go`), so a removed carrier that keeps sending new requests is banned once it passes `shield.admission_ban`, for `shield.ban`: on UDP only for strikes over UDP, on every transport for strikes over `tcp` or `tls`. The read filter drops every read from a banned address before parsing (`Shield.DropBanned`, `internal/shield/shield.go`), so the signaling of its calls still up (a BYE, a re-INVITE, its responses to the switch) is lost too, and a stream connection from it is closed. Stop the carrier's traffic, or let its calls drain, before removing it. An address a reload adds is a carrier source at once, and an existing IP ban no longer applies to it.
- Editing a PEM file, or saving the file with these two keys unchanged, loads nothing. To apply a renewed `ca_file` or client pair without a restart, write it under a new path and point the key at it.

#### `edge.srtp`

The SDES-SRTP policy (RFC 4568) for the public leg of a call with a registered client: `off` (default), `optional` or `required`. `off` ignores `a=crypto` and keeps the leg plain RTP. The switch leg is always plain RTP. SDES is used on a client leg only when the client's signaling is TLS or WSS, decided per call by the transport the client registered over, unless `edge.allow_insecure_sdes` is set. A WebRTC leg (a client registered over `ws` or `wss`) is always DTLS-SRTP and ignores this key. Any other value is a validation error. Restart-only. Semantics: [SDES-SRTP on public legs](edge.md#sdes-srtp-on-public-legs); what that buys and what it does not: [What the media plane can and cannot protect](edge.md#what-the-media-plane-can-and-cannot-protect).

#### `edge.allow_insecure_sdes`

Default `false`. SDES keys travel in the SDP, so with this off a leg whose signaling is not encrypted never uses SDES: `srtp: optional` then behaves as `off`, and `srtp: required` refuses every offer and answer with 488. Set it `true` only on a network where the signaling path is already protected (a VPN, a private link). It also lets a carrier with `transport: udp` or `tcp` have a non-`off` `srtp`. Restart-only.

#### `edge.allow_register_auth_mismatch`

Default `false`. A 2xx from the switch to a public REGISTER only creates a registration binding (the state that admits the source's INVITEs) when the request proved what it claims: it had a Contact, and it either carried an `Authorization` or `Proxy-Authorization` whose digest `username` equals the To user (case-insensitive), or it refreshes a live binding of the same AoR and Call-ID from the same source. Otherwise the switch's answer is still relayed to the client unchanged, but FreeSBC records no binding and clears no strikes, counts it in `freesbc_edge_register_binding_rejected_total{reason}` (`no_contact`, `no_auth`, `auth_aor_mismatch`) and logs a WARN with the AoR, source and reason (Debug for `no_contact`, a query that never asked for a binding). The binding also stores the digest username that proved it (kept across a refresh that carries no credential), and an out-of-dialog INVITE, MESSAGE or SUBSCRIBE from that source may carry an `Authorization` or `Proxy-Authorization` only for such a stored username: any other is answered `403` by FreeSBC without forwarding it, counted in `freesbc_edge_credential_mismatch_total{method}` (`INVITE`, `MESSAGE`, `SUBSCRIBE`) and, for an INVITE, `freesbc_edge_invite_rejects_total{reason="credential_mismatch"}`, with one WARN a minute. With this key the stored username is the digest username, not the To user. A request with no credential is unchanged, and a carrier-only source is not checked.

Set it `true` only for a switch that intentionally maps an auth user to a different AoR (a registrar with `inbound-reg-force-matching-username` off, aliases). Any credentialed REGISTER may then bind, whatever its username; the Contact and credential requirements still apply. **Upgrade note:** a deployment whose authentication user differs from the To user stops getting bindings (and so stops admitting calls from those clients) after the upgrade until it sets this key; the metric above shows `auth_aor_mismatch` counting when that is the cause. Restart-only.

#### `edge.carrier_sources`

Extra inbound carrier IPs or CIDRs, on top of the resolved addresses of `carriers`, which are sources implicitly. A `carriers` address is a source only on its carrier's transport (a `tls` carrier over UDP is not); a `carrier_sources` address matches on any public transport. A bare IP is a single-host prefix. Rules:

- Valid CIDR or IP.
- No wider than /8 (IPv4) or /32 (IPv6).
- An IPv4-mapped IPv6 entry (`::ffff:a.b.c.d/n`, n at least 96) is normalised to the IPv4 prefix; one that mixes mapped and native IPv6 space is rejected.
- Entries are stored in masked form.

A request from a `carrier_sources` address that matches no `carriers` entry gets `X-FreeSBC-Carrier: unknown`. Hot, with the reload rules of [`edge.carriers`](#edgecarriers).

### `shield`

Per-source means per client address: for a ws or wss connection from a reverse proxy on the same host, the client the proxy reports in `X-Forwarded-For` (see `edge.listen` and [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host)); otherwise the socket's source address. That covers the rate buckets, the bans and strikes below (`register_ban`, `register_ban_aor`'s source exemption, `admission_ban`, the scanner verdict), the REGISTER enumeration limit and the cap on calls ringing out per source. The per-socket bucket of a registered client stays on its connection. A proxy on another host is one source for all of them.

| Key | Default | Rules |
|---|---|---|
| `rate_limit` | `20/s per_ip` | Applies to every public source that is not a carrier. One token per UDP datagram, WS/WSS frame, TCP/TLS message started, and new stream connection, charged before parsing: malformed datagrams, responses and keepalives count too. It bounds burst rate; it is not a brute-force or scanner detector (a slow source stays under it). Slow sources are caught by `register_ban`, `admission_ban` (each with its long stage) and `invite_rate_limit`. With `per_ip` the bucket is per source IP and per transport class (udp datagrams, and tcp/tls/ws/wss together), so a forged datagram flood cannot drain a connection's bucket; a socket with a live registration binding also has its own bucket of the same size, used once the IP bucket is empty. |
| `carrier_rate_limit` | `200/s per_ip` | Applies to carrier sources (resolved `carriers` addresses and `carrier_sources`), charged the same way, with the same classes; the per-socket bucket applies to the exact resolved `carriers` addresses on their own transport, not to `carrier_sources`. |
| `ban` | `1h` | Duration, greater than 0. How long a source fingerprinted as a scanner, over `register_ban` or `admission_ban` (either stage), stays banned (in memory only). An IPv6 source is banned by its /64, as it is counted (a /64 is normally one subscriber LAN): every other host in that /64, a registered client included, is blocked too. Carrier sources are never banned, even inside a banned /64. |
| `max_sessions` | the calls `rtp` can anchor | Integer, 0 or more. Global cap on calls holding a session slot: from the first out-of-dialog INVITE (ringing calls hold one) until the call is torn down by any path. 0 means the default, the `rtp` capacity (see `rtp`; half of it in the single-IP layout); an explicit value above that capacity is an error (`exceeds the N calls rtp a-b can anchor`). Counted across all four directions (client, carrier, switch to client, switch to carrier). Hot: applies to the next INVITE, running calls are never torn down, and lowering it below the running count refuses new calls until it drains. |
| `invite_rate_limit` | off | `<n>/<s|m|h>`, no `per_ip`: one global token bucket (burst `n`) charged once per new out-of-dialog INVITE that passed the session cap. Re-INVITEs and retransmissions are not charged. Empty is off. Hot. |
| `register_ban` | `10/10m` | `<n>/<window>` (`n` 1 to 100000, `window` a duration from `1s` to `24h`) or `off`. A public source (an IPv6 source by its /64) with more than `n` failed REGISTER credential attempts within `window` is banned for `ban` (reason `register`; for IPv6 the whole /64; the long stage `register_ban_long` bans the same way), so its REGISTERs are no longer forwarded. A failed attempt is a REGISTER carrying `Authorization` (or `Proxy-Authorization`), with a nonce FreeSBC relayed to that source in a challenge, that the registrar answers 401, 403, 404 or 407 (not a 401/407 marked `stale=true`); a credential retry that reuses the challenged Via branch over UDP, which sipgo answers from its transaction, counts too. Never counted: the credential-less first REGISTER of a registration, a refresh of a live binding (same AoR and Call-ID from the same source), an exchange the registrar never answered, and carrier sources. A 2xx registration from the source whose request carried a credential for the AoR clears its count (a credential-less, mismatched or Contact-less 2xx clears nothing, see `edge.allow_register_auth_mismatch`). Hot. |
| `register_ban_long` | `20/1h` | Same syntax as `register_ban`, or `off`. A second, long-window stage of `register_ban`, counted from the same failed attempts in the same entry (so the 16384 cap is unchanged): more than `n` within `window` bans the source for `ban` exactly like the short stage (reason `register`). Each stage is a fixed window from its own first strike and resets on its own; a 2xx that clears the count clears both. It catches a source that stays under `register_ban`: **floor**, the default is about one failure per 3 minutes, and anything slower is still never banned. Lowering the floor means a longer window, up to `24h` (for example `30/6h`), at the price of the false positives below and of the entry living that long in the shared 16384-entry LRU. **False positives:** a phone with a stale password that retries more often than about every 3 minutes bans its source IP (every phone behind that NAT, an IPv6 source: its /64) for `ban`. `off` keeps the old single stage. `register_ban` is the master switch: with it `off`, nothing is counted at either stage. No relation between the two values is checked (`register_ban: 10/1h` still loads, beside the default long stage). The WARN `shield banned source for repeated failures` names the `stage` (`short` or `long`). Hot. |
| `register_ban_aor` | `10/10m` | Same syntax as `register_ban`, or `off` (the master switch for `register_ban_aor_long` too). The same failed credential attempts counted per AoR (`user@host` of the To header, lower case) across all sources, which catches a distributed low-and-slow brute force that spreads one account's guesses over many IPs, each under `register_ban`. Over `n` within `window` (or over `register_ban_aor_long`'s), the AoR's limit opens for `ban`: a REGISTER for that AoR from a public source that holds no live binding of it is dropped silently (no 401, nothing sent to the switch; counted in `freesbc_edge_admission_drops_total{reason="register_aor_locked"}`, and not itself a strike). Never limited: a source holding a live binding of the AoR (any port), and carrier sources. A 2xx registration of the AoR whose request carried a credential for it clears both counts and lifts an open limit; a lock is not extended by further strikes, and its end resets both stages. The counted AoRs show in `GET /api/shield/offenders` with reason `register_aor`. **Lockout trade-off:** an attacker can lock a legitimate AoR by failing on purpose from many IPs; a new device, or a re-register after the binding expired, is then blocked until the limit ends (`ban`). Set `off` if this bites. Hot: `off` stops both counting and dropping at once. |
| `register_ban_aor_long` | `20/1h` | Same syntax as `register_ban`, or `off`. The long-window stage of `register_ban_aor`, counted in the same per-AoR entry from the same strikes; over `n` within `window` locks the AoR for `ban` just like the short stage. **Floor:** the default is about one failure per 3 minutes across all sources; slower guessing against one account is never locked, and a longer window (up to `24h`, for example `30/6h`) lowers the floor at the price of the false positives below and a longer-lived entry in the shared 16384-entry LRU. **False positives:** a device with a stale password retrying more often than about every 3 minutes locks its own AoR, so a new device of that AoR cannot register until the lock ends (`ban`); its live bindings refresh normally. `off` keeps the old single stage; `register_ban_aor` is the master switch (with it `off` nothing is counted or dropped). Hot. |
| `admission_ban` | `50/5m` | `<n>/<window>` (same syntax as `register_ban`) or `off`. A public source (an IPv6 source by its /64) with more than `n` requests dropped by admission within `window` is banned for `ban` (reason `admission`, or `malformed` or `connection` when a malformed datagram or a failed connection makes the last strike), so a low-and-slow scanner that stays under `rate_limit` and rotates its source port is eventually cut off before parsing. **Blind spot:** a source that stays under both this stage and `admission_ban_long` (by default fewer than 31 strikes in any hour, about one drop per 2 minutes) is never banned; a longer `admission_ban_long` window lowers that floor. The ban scope follows the transport of the dropped requests: strikes from UDP ban the IP (an IPv6 source: its /64) on UDP only (kind `udp_ip`), because a datagram source address can be forged; strikes from tcp, tls, ws or wss, whose source survived a handshake, ban the IP on every transport (kind `ip`). The two counts are kept apart (offender reasons `admission_udp` and `admission`), so UDP strikes never add up to an all-transport ban. Counted: the drops of an out-of-dialog INVITE, SUBSCRIBE or MESSAGE, of a public OPTIONS or unhandled method (such as PUBLISH) from an unadmitted source (`options_not_admitted`, `method_not_admitted`), and of a BYE or INFO naming no dialog (answered 481), from a source that is neither a carrier nor a registration (`invite_not_admitted`, `subscribe_not_admitted`, `message_not_admitted`, `dialogless_not_admitted`); the REGISTER enumeration drops (`register_enumeration`: the enumeration window ends and the source starts again, and `register_ban` never sees bare REGISTERs); and, in the same budget, each public UDP datagram or WS/WSS frame that is certain to fail sipgo's parser (no CRLFCRLF ending the headers, a start line that is neither a request line nor a status line, a header with no colon; offender reasons `malformed_udp` and `malformed`), so a source alternating dropped requests and malformed datagrams hits one limit while `/api/shield/offenders` lists the two kinds apart. A keep-alive is not malformed, and a tcp or tls read, a chunk of a byte stream, is never scanned, but a parsed message on any transport over a structural cap (more than 100 header fields, 20 Via, Route or Record-Route entries, or 8 KiB in one header, [edge.md](edge.md#admission-and-abuse-controls)) counts as a malformed one. Also in the same budget, each public tls, ws or wss connection that fails before it carries SIP (offender reason `connection`; a stream strike, so its ban is kind `ip`): a TLS handshake that fails after the client sent something, an untrusted or expired certificate included (see [Known limitations](edge.md#known-limitations)), and a WebSocket upgrade request that ends early, stalls past the 10 s handshake bound, exceeds 8 KiB, or that the upgrade refuses (any HTTP request that is not a WebSocket upgrade; it still gets its HTTP error). A connection on which the client sent nothing (a TCP health check, a port scan) never counts, and behind a reverse proxy on the same host the strike goes to the client named in `X-Forwarded-For`, never to the proxy (with no usable header, nobody is struck). Never counted: `register_aor_locked` drops (the locked AoR may be a real user whose phone keeps retrying; counting would widen the lockout from one AoR to that user's whole IP), carrier sources, and any IP that holds a registration binding on any port or transport (a phone that re-registers from a new port recovers), and a 2xx REGISTER from the source carrying a credential for its AoR clears both counts. Counting is per window, never one datagram. A flood of forged datagrams naming an unregistered, non-carrier address can therefore silence that address (an IPv6 address: its /64) on UDP for `ban` (with the default long stage 31 datagrams spread over an hour are enough), but never its TCP, TLS, WS or WSS (a WebRTC agent on WSS is unaffected). The offender table is capped at 16384 sources. The sources being counted are in `GET /api/shield/offenders`, bans in `/api/shield/bans`. Hot. |
| `admission_ban_long` | `30/1h` | Same syntax as `register_ban`, or `off`. The long-window stage of `admission_ban`: the same strikes, budget (admission, malformed and connection together), exemptions, scopes (`udp_ip` for UDP strikes, `ip` for stream strikes) and reasons, counted in the same entry; over `n` within `window` bans for `ban`. **Floor:** at the default, a source slower than about one drop per 2 minutes (31 an hour) is never banned; a longer window (up to `24h`, for example `50/6h`) lowers it at the price of the false positives below and of the entry living that long in the shared 16384-entry LRU. **False positives:** a UDP phone that has lost its binding (bindings are in memory, so after a FreeSBC restart) and sends SIP OPTIONS keep-alives more often than about every 2 minutes is struck by `options_not_admitted` and banned on UDP (kind `udp_ip`), which then also drops its REGISTER until the ban lapses (CRLF keep-alives are not counted). **Forgery:** a forged UDP flood now needs only 31 datagrams spread over an hour to give an unregistered, non-carrier address a UDP-only ban (never its stream transports). `off` keeps the old single stage; `admission_ban` is the master switch (with it `off` nothing is counted at either stage). Hot. |

Rate limit syntax: `<n>/<s|m|h>` with an optional ` per_ip`; `n` is a positive integer. With `per_ip` each source (an IPv6 source by its /64) has its own token bucket; without it all sources share one bucket. Burst equals `n`.

An admitted peer (a registered client, a carrier or the switch) whose new INVITE is over `max_sessions` or `invite_rate_limit` gets `503 Service Unavailable` with `Retry-After` and costs no media port: `5` seconds for the session cap, `max(1, ceil(interval / n))` for the rate limit. They are counted in `freesbc_edge_invite_rejects_total{reason="session_cap"|"invite_rate"}`, and `freesbc_edge_sessions` is the current count. The reject is logged at WARN at most once per 10 s per reason. An unknown public source keeps the silent drop of INVITE admission. Per-carrier, per-user and per-source concurrency or rate, and a maximum call duration, stay on the switch (FreeSWITCH `limit` and `sched_hangup`, Asterisk `GROUP_COUNT()` and `TIMEOUT(absolute)`).

A UDP scanner verdict bans only the exact source socket for at most one minute, because a datagram source address can be forged; stream transports get the IP ban for `ban` (an IPv6 source: its /64).

### `admin`

Optional. The section being present enables the HTTP API, `/metrics` and the WebUI. Without this section, the local control socket still serves the read-only views (`/api/status`, `/api/health`, `/api/tls`, `/metrics`, live state tables and redacted `/api/config`) and `/api/drain` in every run (`docs/design.md` §13.8).

| Key | Default | Rules |
|---|---|---|
| `listen` | required | Literal `IP:port`. Loopback unless `allow_remote`. |
| `password_hash` | required | bcrypt hash, cost at least 10. The user name is always `admin`. |
| `allow_remote` | `false` | Permits a non-loopback `listen`; requires top-level `tls` (served over HTTPS). Read the [security model](design.md#14-security-model) before setting it. |
| `allowed_hosts` | none | Extra host names or IP literals, no port, scheme or wildcard, no duplicates, that the `Host` header may carry (with the `listen` port). |
| `pprof` | `false` | Serves Go `net/http/pprof` under `/debug/pprof/` on the admin listener, behind the same auth (session or Basic; no extra listener, no unauthenticated path). Off, the path answers 404. It exposes stacks and heap contents, so keep `listen` private. |

Web security (restart-only like the rest of `admin`):

- Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (except `/healthz`). The WebUI also carries a `Content-Security-Policy`.
- Host check: every route except `/healthz` answers `421` unless `Host` is the `listen` IP with the listen port, on a loopback `listen` also `localhost`, `127.0.0.1` or `[::1]` with that port, or an `allowed_hosts` entry with that port (case-insensitive, trailing dot ignored). A bare host with no port is accepted only when the listen port is the scheme default (443 with TLS, 80 without). With a wildcard `listen` (`0.0.0.0`, `[::]`) any IP-literal `Host` with the listen port is accepted, since an IP literal cannot be DNS-rebound. Behind a reverse proxy or a DNS name, add the name to `allowed_hosts`. The check runs before authentication.
- Origin check: `POST /api/config/validate`, `POST /api/drain`, `DELETE /api/drain`, `POST /api/login` and `POST /api/logout` (any method but GET, HEAD, OPTIONS) needs an `Origin` equal to `<scheme>://<Host>`, or no `Origin` and `Sec-Fetch-Site: same-origin`; otherwise `403`. The WebUI satisfies this by itself. A script must send the header:

  ```sh
  curl -u admin:PASSWORD -X POST -H 'Origin: http://127.0.0.1:8080' \
       --data-binary @freesbc.yaml http://127.0.0.1:8080/api/config/validate
  ```

- Auth model: the WebUI signs in with a login form at `/login` (`POST /api/login`, the password only; the user is always `admin`) and keeps a cookie session (`freesbc_session`, `HttpOnly`, `SameSite=Strict`, `Secure` when admin serves TLS). A session ends after 30 minutes without a request, 12 hours after login, on `POST /api/logout` (the WebUI's Log out button), or on restart; at most 8 are live and a new login past that evicts the oldest. These are constants, not keys. An open dashboard polls, so the 12-hour bound is what ends it. Basic Auth stays for `/metrics`, `/api/*` and `/debug/pprof`: Prometheus and curl keep sending it, and the server remembers credentials it has verified for 1 hour after their last use (`verifiedCredsTTL`). A request with no credentials gets a redirect to `/login` from a browser navigation, a bare 401 from other browser requests, and `WWW-Authenticate: Basic` from clients that send no `Sec-Fetch-Mode` (curl, Prometheus). Form and Basic failures share one limiter. A browser still holding cached Basic credentials keeps working, and Log out cannot make it forget them. `/metrics` is scraped with Basic Auth as before. The shield series are `freesbc_shield_drops_total{reason}`, `freesbc_shield_bans{kind}` (live bans in each of the three ban tables, `kind` `ip`, `udp_ip` or `udp_socket`) and `freesbc_shield_ban_adds_rejected_total{kind}` (bans refused at the table's cap); each table holds at most 65536 entries, so a fill alert is `freesbc_shield_bans > 0.8 * 65536`. `/metrics` also carries the Go runtime series and the Prometheus process series (`process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_open_fds`, ...; Linux only, except `process_start_time_seconds`). `freesbc_rtp_{packets,bytes}_{rx,tx}_total` count finished and live media sessions, and only what FreeSBC read: a datagram the kernel drops on a full socket receive buffer never reaches them, so rx/tx 1.0 does not exclude loss. On Linux `freesbc_udp_receive_buffer_errors_total` (`RcvbufErrors`) and `freesbc_udp_in_errors_total` (`InErrors`, which includes the first) expose the kernel's own count, read from `/proc/net/snmp` and `/proc/net/snmp6` (IPv4 + IPv6 summed) at scrape time. They are per network namespace, so they cover every UDP socket in it, not only FreeSBC's; they are absent on other OSes or when `/proc/net/snmp` is unreadable. To tell which socket drops, `freesbc_udp_socket_drops_total{socket}` counts the kernel's drops on FreeSBC's own UDP SIP sockets (`socket="public"`: the `edge.listen.udp` listener on `public.bind`; `socket="private"`: `private.ip:5060`; `socket="shared"`: the one socket of the single-IP layout, which is both) and `freesbc_udp_socket_rx_queue_bytes{socket}` is the bytes waiting in each receive queue at scrape time; both come from the `drops` and `rx_queue` columns of `/proc/self/net/udp` and `udp6`, Linux only, and a socket that is not bound (no `edge.listen.udp`) has no series.

`admin.listen` must not collide with `edge.listen.tcp` / `tls` / `ws` / `wss` on `public.bind` (the same TCP address and port). Generate a hash with `freesbc hash-password` (it prompts twice without echo; in a script, `printf '%s' "$PW" | freesbc hash-password` reads one line from stdin). It never takes the password as an argument.

#### Endpoints

Every route is served on `admin.listen`. "Session or Basic" means a `freesbc_session` cookie from `/login` or Basic credentials for `admin`; either works on every such route (see Auth model above). Every route that declares a method answers a wrong one with `405` and an `Allow` header; `/healthz`, `/api/status`, `/api/calls`, `/metrics` and the WebUI catch-all accept any method. The full method column and response shapes are in [`design.md` §13.3](design.md#133-admin-http-api).

| Method | Path | Purpose | Auth |
|---|---|---|---|
| GET | `/` | The WebUI: Overview (status, calls, drain, health, TLS card), State, Config, Health and Audit tabs. | session or Basic |
| GET | `/login` | The sign-in page. | none |
| POST | `/api/login` | Sign in: JSON `{"password"}`; `204` with the session cookie, `401` wrong password, `429` over the failure limit. | none |
| POST | `/api/logout` | End the session the cookie names and clear the cookie; always `204`. | none |
| GET | `/assets/<file>` | WebUI static files. | none for the login page's files, session or Basic for `app.js` |
| GET | `/healthz` | Liveness probe, always `{"status":"ok"}`; exempt from the Host check. | none |
| GET | `/metrics` | Prometheus metrics (`basic_auth` in the scrape config). | session or Basic |
| GET | `/debug/pprof/` | Go pprof when `admin.pprof` is true, else `404`. | session or Basic |
| GET | `/api/status` | Version, start time, readiness (`ready`: every SIP socket is bound and served), uptime, active calls, RTP port use, listeners (`listener_info`: bound and advertised address) and the `reload` object (see [Reload classes](#reload-classes)). | session or Basic |
| GET | `/api/calls` | Confirmed calls: `id`, `call_id`, `from`, `to`, `started`, `duration_seconds`. | session or Basic |
| GET | `/api/registrations` | Client registration bindings, searchable and paged (below). | session or Basic |
| GET | `/api/carrier-registrations` | The switch's registrations at carriers (below). | session or Basic |
| GET | `/api/shield/bans` | Banned sources, paged (below). | session or Basic |
| GET | `/api/shield/offenders` | Sources and AoRs with strikes in an open window (below). | session or Basic |
| GET | `/api/switch-nodes` | Each `edge.switch` node, and each node a reload removed until it is dropped: healthy or cooling down (below). | session or Basic |
| GET | `/api/carriers` | Each carrier's resolved addresses and DNS state (below). | session or Basic |
| GET, POST, DELETE | `/api/drain` | Report, enter or leave drain mode (below). | session or Basic |
| GET | `/api/health` | Overall status and the active conditions (below). | session or Basic |
| GET | `/api/health/history` | The last 200 condition raise, clear and change events. | session or Basic |
| GET | `/api/audit` | The last 256 admin events (below). | session or Basic |
| GET | `/api/tls` | The loaded TLS certificate, its expiry and whether the file on disk differs (see [`tls`](#tls)). | session or Basic |
| GET | `/api/config` | The running config, `admin.password_hash` masked. | session or Basic |
| GET | `/api/config/raw` | The file on disk, unredacted. | session or Basic |
| POST | `/api/config/validate` | Check a candidate file, write nothing (below). | session or Basic |

Read-only live state (all `GET`, session or Basic, in memory, also shown in the WebUI's State tab): `/api/registrations?user=&limit=&offset=` (client bindings: `aor`, `user`, `transport`, `source`, `client` (only for a ws/wss connection from a same-host proxy that reported one), `expires_in`; `user` is a case-insensitive substring; `limit` default 100, at most 1000; bad or negative values are `400`; the reply wraps `items` with `total`, `limit`, `offset`), `/api/carrier-registrations` (`carrier`, `user`, `token`, `node`, `expires_in`), `/api/shield/bans?limit=&offset=` (`source` an IPv4 address, an IPv6 /64 or, for `udp_socket`, IP:port, `kind` `ip` (every transport), `udp_ip` (the IP or /64, UDP only) or `udp_socket`, `reason` `scanner`, `register`, `admission`, `malformed` or `connection`, `since`, `remaining`, with `total` and `ban_adds_rejected`), `/api/shield/offenders?limit=` (sources with strikes in an open window, most first: `source` an IPv4 address or IPv6 /64, `reason` `register`, `register_aor`, `admission` (stream strikes), `admission_udp`, `malformed` (ws/wss frames), `malformed_udp` or `connection` (failed tls, ws or wss connections), one row per reason for a source in several (`strikes` being that reason's own count while `admission_ban` compares their sum), `strikes`, `since`, `remaining` seconds of the short stage's window (or of the lock for a locked AoR), and the long stage's `long_strikes`, `long_since`, `long_remaining`; `since` and `long_since` (RFC 3339) are omitted while that stage's window is closed, a row stays listed while either window is open, sorted by `strikes` then `long_strikes`, with `total` and `limit`; at most 1000), `/api/switch-nodes` (`address`, `state` `healthy` or `cooling_down`, `cooldown_remaining`, `last_failure`, `retiring`, true for a node a reload removed that is not dropped yet (see [`edge.switch`](#edgeswitch)), listed after the configured nodes) and `/api/carriers` (`name`, `host`, `transport`, `mode`, `addresses` with `in_use`, `resolved_at`, `expires_at`, `cache_age_seconds`, `failing`, `last_error`). The lists are arrays, never `null`; see `docs/design.md` §13.3 for each shape.

`GET /api/drain` reports `{"draining", "since", "active_calls"}`; `POST` enters and `DELETE` leaves drain mode (idempotent, runtime state only, not a config key). While draining, new carrier calls (carrier to switch, switch to carrier) get `503` with `Retry-After: 30` and are counted in `freesbc_edge_invite_rejects_total{reason="draining"}`; see `docs/edge.md` and, for a planned switchover to a standby node, `docs/two-node.md`.

- Health: `GET /api/health` returns `{"status": "ok"|"degraded"|"critical", "conditions": [{"id", "severity", "message", "since", "detail"?}]}` (status is the worst active severity) and `GET /api/health/history` returns `{"events": [...]}` of raise, clear and severity-change events, newest first, the last 200 in memory. Conditions: `switch_cooldown:<ip:port>`, `carrier_dns:<name>`, `config_reload_failed`, `config_restart_required` (from the same reload state as `/api/status`' `reload` object), `rtp_ports` (90 % of pairs degraded, clears below 80 %; 100 % critical, back to degraded below 95 %), `shield_ban_cap` (clears after 60 s without a new refused ban), `ack_missed:public` / `ack_missed:private` (3 or more 2xx ACKs missing from that side within 10 min), `admin_plain_remote`, `tls_cert_expiry` (degraded under 30 days, critical once expired), `tls_cert_renewed` and `tls_cert_disk_error` (see [`tls`](#tls)). The WebUI shows the status as a header badge and both lists in its Health tab. The thresholds are fixed, not config keys, and alerting stays in Prometheus: the gauge `freesbc_admin_health_status` is 0, 1 or 2. See `docs/design.md` §13.6.
- Audit log: admin events (drain changes `drain_on` and `drain_off`, one per actual change, and sign-ins: `login_ok` on the first verification of a credential or each form login, `login_failed`, `login_limited`, and `logout` when a live session is dropped; the first three come from Basic and from `/api/login`, recorded once per lockout window per source rather than once per 429) go to the log as `admin audit` lines and into a 256-entry in-memory ring served by `GET /api/audit` and the WebUI's Audit tab; failures also count in `freesbc_admin_auth_failures_total{reason}`, where `rate_limited` counts every 429. A request with no credentials is not an event. Only the source IP is recorded (never the user, password, header or hash), and it is the connecting address: behind a reverse proxy that is the proxy's address, since `X-Forwarded-For` is not trusted.

`GET /api/config/raw` returns the file unredacted on purpose; `GET /api/config` masks `admin.password_hash`.

The config API is read-only. There is no write endpoint: edit the file, run `freesbc check -c freesbc.yaml`, and the watcher reloads it (see Reload classes). Any method other than GET on `/api/config` or `/api/config/raw` is `405` with an `Allow` header.

`POST /api/config/validate` checks a candidate without writing anything. The body is the candidate YAML file (at most 1 MiB, else `413`); it runs the same `config.Parse` as `freesbc check`, so an expanded `${VAR}` value never appears in an error, and then checks `edge.switch`, `edge.switch_carrier_port`, `edge.carriers` and `edge.carrier_sources` against the config the process started with, and new switch nodes against a move of the private socket, as a reload does (the check of a carrier at a removed node's IP is the reload's alone; see [`edge.switch`](#edgeswitch) and [`edge.carriers`](#edgecarriers)). The response is always `200` JSON:

```json
{"valid": true, "errors": [], "restart_required": ["edge.listen"]}
```

`errors` lists the problems (`[]` when valid). `restart_required` lists the restart-only keys the candidate changes compared with the config the process started with (`[]` for none, and for an invalid candidate); see Reload classes. Any method other than POST is `405` with `Allow: POST`.

The WebUI's Config tab shows the running file read-only, a candidate editor whose **Validate** button calls `POST /api/config/validate` (the errors, or the restart-only keys the candidate changes), and a line diff of the running file against the candidate. It also has a **Download config** button that fetches `/api/config/raw` fresh (never the candidate text) and saves the exact bytes as `freesbc-<host>-<UTC timestamp>.yaml`, for example `freesbc-127.0.0.1-8080-20261006T120000Z.yaml`. The file is not redacted: it contains `admin.password_hash` and any secret written as a literal, so store it like a credential. `${VAR}` references are saved as references, not values. Keep secrets as `${VAR}` references so a downloaded copy does not leak them.

#### Alerting

[`examples/prometheus/alerts.yml`](../examples/prometheus/alerts.yml) is a Prometheus rule group covering the common cases, loadable with `rule_files`: a failed scrape, no scrape target at all, the aggregate `freesbc_admin_health_status` gauge at degraded and at critical, calls ended for a lost ACK or RTP silence, repeated outbound carrier-call failures, media the latch refuses, kernel socket drops (Linux only), a ban table above 80% of its cap and one refusing bans, a failed reload, and certificate expiry and renewal-pending. The thresholds are starting points, and each rule's `description` names the doc section that explains the cause. A rule whose series is absent stays silent: the TLS rules fire only when a `tls` pair is loaded, and `freesbc_udp_socket_drops_total` exists on Linux alone.

Two rules select on the scrape job name: `FreeSBCDown` and `FreeSBCScrapeAbsent` assume it is `freesbc` (`up{job="freesbc"}`); rename it in the scrape config and in those exprs together. `FreeSBCScrapeAbsent` is the `absent()` counterpart: a target removed from the scrape config produces no `up` series at all, so `FreeSBCDown` alone cannot see it.

`freesbc_admin_health_status` is the worst active health severity: 0 when no condition is active, 1 when only degraded conditions are active, 2 when any critical condition is active (`docs/design.md` §13.6). `FreeSBCHealthDegraded` therefore uses `== 1` and stays warning-only; `FreeSBCHealthCritical` uses `>= 2`. Only `shield_ban_cap`, `config_reload_failed`, `tls_cert_expiry` and `tls_cert_renewed` overlap rules shipped in the same file. `config_restart_required`, `rtp_ports` and `ack_missed:<plane>` have series of their own but no shipped rule; `switch_cooldown:<ip:port>`, `carrier_dns:<name>`, `tls_cert_disk_error` and `admin_plain_remote` have no dedicated series. The health catch-alls exist so those conditions still alert.

`FreeSBCAckTimeout` and `FreeSBCRTPSilence` use `> 2` in 15 minutes (at least three calls) because one is routine: a lost ACK from a single client behind a SIP ALG (`reason=ack_timeout`: the callee gave up or FreeSBC's 32 s backstop fired), or one call whose BYE was lost and the silence watchdog reclaimed after 5 minutes (`reason=rtp_silence`). A burst points at a NAT, ALG or path problem.

`FreeSBCBanTableNearFull` (warning, `for: 5m`) fires above 80% of a ban table's cap; `FreeSBCBanTableFull` (critical) fires when `freesbc_shield_ban_adds_rejected_total` grew in 10 minutes, that is, bans are being refused. The cap `65536` in the near-full expr is `banCap` in `internal/shield/banlist.go`; `TestAlertRulesMetricNames` fails when they differ.

`FreeSBCCarrierInviteFailure` uses a count threshold (`> 5` in 15 minutes) because a single 5xx or timeout is routine on a busy trunk. The underlying counter also includes edge-generated rejections on the carrier leg — drain, session and invite-rate caps through `rejectBusy`, no target or public side through `rejectInvite` (both `internal/edge/invite.go`), and media-capacity failures — so the alert means repeated outbound carrier-call setup failures, not necessarily carrier-side 5xx answers.

Gaps no rule can cover yet, for want of a series:

- A carrier keepalive's outcome is unknown: `freesbc_edge_carrier_requests_total{carrier,direction,method}` counts requests only, and a carrier keepalive is the switch's own OPTIONS, so there is no per-carrier answer class. The health view has `carrier_dns:<name>` as a condition, but there is no gauge for it.
- `freesbc_edge_invite_failures_total{leg,direction,class}` splits invite failures by leg and class, and the shipped `FreeSBCCarrierInviteFailure` rule uses `leg="carrier"` with `class=~"5xx|timeout"` and a count threshold, but the counter has no carrier label: the alert cannot name the carrier — the name is only a field of the `invite failed` log line.
- A switch node down is `switch_cooldown:<ip:port>`, a health condition only, not a series (`/api/switch-nodes`, `docs/design.md` §13.6).
- `shield.max_sessions` is not exported as a gauge, so a sessions-near-cap rule has to guess the limit from `freesbc_media_ports_total` and the layout.

### `hep`

Optional, off when absent. Mirrors every SIP message the edge receives or sends, on every socket, to a HOMER collector over HEPv3. What is mirrored, the HOMER ports and the security notes are in [`homer.md`](homer.md).

```yaml
hep:
  address: 10.77.0.50:9060
  transport: udp
  capture_id: 2001
  node_name: freesbc-edge1
```

| Key | Default | Rules |
|---|---|---|
| `address` | required | Literal `IP:port` of the collector (HOMER 11: 9060 for `udp` and `tcp`, 9061 for `tls`). No DNS, no wildcard. |
| `transport` | `udp` | `udp`, `tcp` or `tls`. |
| `tls` | none | Only with `transport: tls`; without it the system roots are used. Keys: `ca` (replaces the system roots), `cert` and `key` (client pair for HOMER's mutual TLS, both or neither). The server certificate is verified against the host of `address`, so for a literal IP it must carry that IP as a SAN; there is no option to skip verification. Plain `check` does not open these files; `check --deploy` does, and `run` fails at startup on a missing or malformed one. |
| `capture_id` | `0` | Capture agent ID (HEP chunk `0x0c`), an unsigned 32-bit integer. |
| `node_name` | empty | Capture node name (HEP chunk `0x13`), at most 255 bytes. |
| `redact_auth` | `true` | Masks the value of `Authorization` and `Proxy-Authorization` in the mirrored copy; the forwarded message is unchanged. |

There is no password key: HOMER 11 ignores the HEP auth key. The sender dials on the first packet, so a collector that is down at startup does not stop FreeSBC; copies are dropped, never queued without bound (`freesbc_hep_packets_dropped_total`, `freesbc_hep_errors_total`). Every `hep` key is restart-only.

## Reload classes

`config.Watch` watches the file's parent directory (200 ms debounce, symlink-aware) and publishes each valid file as an immutable snapshot. An invalid file, or one whose switch nodes or carriers the running edge cannot take (see [`edge.switch`](#edgeswitch) and [`edge.carriers`](#edgecarriers)), is logged and the previous snapshot stays. The running process never writes the file. `freesbc config` edits it as an editor would, validated and atomically ([cli.md](cli.md#editing-the-config-file)), or the operator edits it by hand (run `freesbc check` first), and the watcher does the reload.

| Setting | Class |
|---|---|
| `shield.rate_limit`, `shield.carrier_rate_limit`, `shield.ban`, `shield.max_sessions`, `shield.invite_rate_limit`, `shield.register_ban`, `shield.register_ban_aor`, `shield.admission_ban`, `shield.register_ban_long`, `shield.register_ban_aor_long`, `shield.admission_ban_long` | hot |
| `edge.switch`, `edge.switch_carrier_port` | hot, for new requests (see [`edge.switch`](#edgeswitch)) |
| `edge.carriers` (including each carrier's `srtp` and TLS files), `edge.carrier_sources` | hot, for new requests (see [`edge.carriers`](#edgecarriers)) |
| `public`, `private`, `rtp`, `tls` (file paths only; contents at the configured `tls` paths rotate every 10 minutes) | restart-only (moving between the separate and the single-IP layout edits `private.ip` or `public.bind`, so it needs a restart) |
| `edge.listen`, `edge.advertise`, `edge.srtp`, `edge.allow_insecure_sdes`, `edge.allow_register_auth_mismatch` | restart-only |
| `admin` (every key, including `allowed_hosts` and `pprof`, and whether the section exists) | restart-only |
| `hep` (every key, and whether the section exists) | restart-only |

A reload that edits a restart-only setting is still published, so its hot settings apply, and logs a warning listing the changed keys (`config.RestartOnlyChanges`). The running process keeps its startup values for the restart-only settings until it restarts. The table in `restartOnly` (`internal/config/restart.go`) and `docs/design.md` §4.4 are the same list.

The watcher keeps its last outcome in memory (lost on restart) and the admin surface shows it, so the running process and the file on disk can be compared without reading logs. `GET /api/status` has a `reload` object: `last_ok` (RFC 3339 UTC time of the last published reload, null before the first), `restart_required` (the restart-only keys the file changes compared with the startup values, `[]` for none; edit a key back and it leaves the list), `sha256` (the SHA-256, in hex, of the file behind the running config, set at startup too), `watching` (false: no edit is loaded until a restart) and `last_error` with `last_error_at` (the last reload that failed to load or validate, or whose switch nodes or carriers the edge refused, null otherwise; the previous config stays active and `restart_required` is unchanged, and the next successful reload clears them). A failed reload also sets `failed_sha256`, the hash of the file it read (left out when it could not read it), and `problems`, one `{code, key, message, line}` per finding (`[]` otherwise; `line` is given for a decode error). Neither `problems` nor `last_error` carries lines of the file or a password hash. The process has loaded the file on disk when `sha256` is that file's hash and `failed_sha256` is not: a reload published but not fully applied sets both. The reload log lines carry `sha256` too. The web UI shows "Restart required: <keys>" and "Reload failed, previous config still active: <error>" banners on every tab, and `/metrics` exports `freesbc_config_restart_required` (count of pending keys) and `freesbc_config_reload_failed` (0 or 1).

## Constants

Not configurable. They live in code until there is a concrete need to tune one.

| Value | Constant | Where |
|---|---|---|
| Private SIP port | 5060 | `config.PrivateSIPPort` |
| Default carrier port | 5060 (5061 for a `tls` carrier) | `config.DefaultCarrierPort`, `config.DefaultCarrierTLSPort` |
| Retry-After of a session-cap 503 | 5 s | `sessionCapRetryAfter`, `internal/edge/invite.go` |
| Session-cap and invite-rate WARN spacing | 10 s per reason | `capWarnEvery`, `internal/edge/invite.go` |
| RTP silence teardown | 5 min | `rtpSilenceTimeout`, `internal/edge/edge.go` |
| Switch node cooldown | 30 s | `switchCooldown`, `internal/edge/edge.go` |
| Switch node REGISTER breaker | 3 unanswered, then 30 s / 1 m / 5 m | `registerBreakerThreshold`, `registerBreakerBackoff`, `internal/edge/cooldown.go` |
| Carrier DNS cache | 300 s (10 s for a failed or empty lookup) | `carrierDNSTTL`, `carrierDNSNegTTL`, `internal/edge/carrierdns.go` |
| Carrier DNS lookup timeout | 3 s | `carrierLookupTimeout`, `internal/edge/carrierdns.go` |
| Admin user name | `admin` | `config.AdminUser` |

`docs/design.md` §15.2 lists every other timeout.
