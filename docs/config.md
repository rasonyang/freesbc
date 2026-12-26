# FreeSBC configuration reference

One YAML file configures the whole process (`freesbc run -c freesbc.yaml`). `freesbc init` writes a minimal valid file ([install.md](install.md#freesbc-init)), `freesbc.example.yaml` is the annotated starting point, and `freesbc check` validates a file ([cli.md](cli.md#freesbc-check)). The schema is `internal/config/schema.go`, the rules are `internal/config/validate.go`, and the reload classes are `internal/config/restart.go`.

Principles of the schema:

- Every fact is written once. Addresses live in `public` and `private`; the edge refers to them.
- Presence enables. There are no `enabled:` flags.
- A key with exactly one valid value does not exist.
- No wildcard binds. Each side binds one specific local address.
- Business routing belongs to the switch (FreeSWITCH or Asterisk). FreeSBC forwards, rewrites addresses, anchors media and enforces allowlists.

## Loading rules

`config.Parse` runs these steps in order:

1. Strict YAML decode. An unknown key is an error with a line number, so any key not in this document is rejected. A decoder panic on malformed input becomes a parse error.
2. `${VAR}` expansion in string values. Only the exact form `${NAME}` (`[A-Za-z_][A-Za-z0-9_]*`) is expanded; `${VAR:-default}` and other malformed references are errors, as is an undefined variable. Expansion runs after the decode, so parse errors never echo a secret, a `${VAR}` in a comment is inert, and expanded values are never re-scanned or written back. Only string fields expand: `rtp`, `shield.ban` and the port numbers are decoded before expansion, so `rtp: ${R}` is a parse error.
3. Defaults.
4. Validation. All problems are collected and reported together. Messages never echo an expanded environment value.

`check` stops after step 4: it opens no `tls` file, binds nothing and does not test whether an address is assigned to this host. `check --deploy --local-addresses` tests those too, and warns about an `edge.switch` node that is not reached from `private.ip` ([cli.md](cli.md#freesbc-check)).

Under systemd, `${VAR}` values come from an [environment file](install.md#environment-file).

## Top-level keys

| Key | Required | Reload |
|---|---|---|
| `public` | yes | restart |
| `private` | yes | restart |
| `rtp` | no (default `20000-29999`) | restart |
| `tls` | when `edge.listen.tls` or `edge.listen.wss` is set, or `admin.allow_remote` is true | restart (paths only; file contents rotate every 10 minutes) |
| `edge` | yes | restart (every key except `switch`, `switch_drain`, `switch_carrier_port`, `carriers` and `carrier_sources`, which are hot) |
| `shield` | no | hot |
| `admin` | no | restart |
| `hep` | no (off when absent) | restart |

### `public`

The side facing phones, browsers and carriers.

| Key | Default | Rules |
|---|---|---|
| `ip` | required | A literal IP, not `0.0.0.0` / `::`. Advertised in Contact, Via, Record-Route and SDP. |
| `bind` | `ip` | A literal IP, not `0.0.0.0` / `::`. The local address every public socket binds. Set it only behind 1:1 NAT, where `ip` is not a local address. See the [1:1 NAT checklist](#11-nat-checklist). |

### `private`

The side facing the switch.

| Key | Default | Rules |
|---|---|---|
| `ip` | required | A literal IP, not `0.0.0.0` / `::`. Both the bind and the advertised address. It must differ from the effective `public.bind`, except in the single-IP layout behind a 1:1 NAT, whose rules are in [Single-IP host behind a 1:1 NAT](edge.md#single-ip-host-behind-a-11-nat). |

The private SIP socket has no key of its own. In the two-address layout it is `private.ip:5060` whatever `edge.listen.udp` is. With `private.ip` equal to `public.bind` it is the public udp listener itself, so its port is `edge.listen.udp` and the switch's outbound proxy is `private.ip:<edge.listen.udp>`.

#### 1:1 NAT checklist

When `public.bind` differs from `public.ip`, or `edge.advertise` gives a listener a port other than its own (NAT mode either way), `freesbc check` prints, `freesbc init` prints after writing the file, and `freesbc run` logs at WARN (`NAT: the router must forward ...`) the advertised endpoint and the ports the router must forward to `public.bind`: every configured `edge.listen` port (`udp` over UDP; `tcp`, `tls`, `ws`, `wss` over TCP) and the whole `rtp` range over UDP. Each has the same number on both sides, except a listener with an `edge.advertise` port, which is shown `external->internal` (`udp/16060->5060`). The `rtp` range is never translated: it must be forwarded 1:1, with the same numbers. Nothing else binds `public.bind` (the admin API has its own `admin.listen`, the private socket is `private.ip`). Responses follow Via/rport and work without a forward, but in-dialog requests (the 2xx ACK, BYE) follow Contact and Record-Route to `public.ip:<port>`; a missing forward therefore shows as every call ending at 32 s with `reason=ack_timeout` (see [Troubleshooting](troubleshooting.md#lost-ack-reasonack_timeout)).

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

A `ws` listener is listed as `tcp/7080 (ws, only a same-host TLS proxy: do not forward)`: it stays closed to everything but the proxy, and the port clients use is the proxy's, which is not FreeSBC's to list (see [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host)).

In the single-IP layout the checklist also states that one UDP socket serves both sides and that the switch is identified by its source IP.

At startup `run` fails if `public.bind` or `private.ip` is not assigned to a local interface. An IPv4 loopback address counts when the kernel binds it: on Linux any 127/8 address works without an alias (for example `private.ip: 127.0.0.3` beside a switch on `127.0.0.2`), while on macOS a loopback address other than `127.0.0.1` needs `sudo ifconfig lo0 alias <ip> up`.

### `rtp`

`"<min>-<max>"`, a quoted or bare string such as `20000-29999` (default `20000-29999`).

- The YAML decoder requires `0 < min < max`, both at most 65535.
- `min` must be at least 1024.
- The range must hold at least one RTP/RTCP pair: RTP on an even port, RTCP on RTP+1.

- A SIP port may lie inside the range (for example `edge.listen.udp: 16060` with `rtp: 10000-19999`). The pair containing a UDP port FreeSBC's own SIP sockets hold on a plane's address (the public udp listener on `public.bind`; the private SIP socket on `private.ip`: `5060`, or `edge.listen.udp` in the single-IP layout), even or odd, is left out of that plane's allocation and the capacity drops by one pair. It is logged once at startup (`rtp pair left out of media allocation`). A range whose only pair is that one fails validation. Ports held by other processes are not excluded; the allocator skips them when the bind fails.

Capacity: each call anchors one RTP/RTCP pair on each plane, and the planes bind different IPs, so the range holds `(max - min + 1) / 2` calls (with `min` rounded up to even), or, if a SIP port lies in the range, the smaller of the two planes' usable pair counts. `shield.max_sessions` defaults to that number and may not exceed it. In the single-IP layout a call takes two pairs from the range, so both are half the usable pairs, rounded down.

There is one range and two independent allocators over it, one bound to `public.bind` and one to `private.ip`, so with two addresses a port number can be in use on both sides at once.

### `tls`

| Key | Rules |
|---|---|
| `cert` | PEM certificate file path. |
| `key` | PEM private key file path. |

Both must be set when `tls` is present. The section is required when `edge.listen.tls` is set, when `edge.listen.wss` is set (browsers refuse an untrusted WSS certificate) or `admin.allow_remote` is true (the admin API must not carry Basic credentials in the clear). An unreadable or mismatched pair at startup fails `run`; an expired certificate is accepted, and browsers then fail until it is replaced. `check --deploy` finds both.

The served leaf is shown on the WebUI's Overview, in `GET /api/tls` ([fields](design.md#133-admin-http-api)) and as the gauge `freesbc_tls_cert_expiry_timestamp_seconds{path}` (Unix seconds; absent when nothing is loaded).

The paths are restart-only, but the files at those paths are checked every 10 minutes. When they hold a valid pair whose certificate chain differs from the served one, FreeSBC swaps it in without a restart: new handshakes on `tls`, `wss` and remote admin HTTPS present the new chain, open connections are untouched, and the swap is logged at Info. When the files cannot be loaded (missing, malformed, or a cert and key written separately by an ACME tool), FreeSBC keeps serving the previous certificate, logs a Warn when the error changes, raises the health condition `tls_cert_disk_error` and tries again at the next check. If the cert file holds a different valid chain, `tls_cert_renewed` is also raised and `freesbc_tls_cert_disk_differs` is 1.

The DTLS identity for WebRTC media is a per-process self-signed certificate generated at startup. It is independent of `tls`.

### `edge`

| Key | Default | Rules |
|---|---|---|
| `switch` | required | List of literal `IP:port` (UDP), at least one. |
| `switch_carrier_port` | `0` (the node's own `switch` port) | `0` or 1-65535. |
| `listen` | required | At least one of `udp`, `tcp`, `tls`, `ws`, `wss`. |
| `advertise` | none (each listener advertises its `listen` port) | Map of `udp`, `tcp`, `tls`, `ws`, `wss` to the port named in Via, Contact and Record-Route, 1-65535, only for a transport `listen` sets. |
| `carriers` | none | Map of name to `host[:port]`, or to a mapping `{host, transport, ca_file, client_cert, client_key, srtp}`. |
| `srtp` | `off` | SDES-SRTP policy for registered clients: `off`, `optional` or `required`. See [`edge.srtp`](#edgesrtp). |
| `allow_insecure_sdes` | `false` | Allow SDES on a leg whose signaling is not TLS or WSS. |
| `allow_register_auth_mismatch` | `false` | Let a 2xx to a REGISTER whose digest username differs from the To user record a binding. |
| `carrier_sources` | none | List of IPs or CIDRs. |

#### `edge.switch`

The switch nodes, as literal `IP:port` over UDP (no DNS: a host name is a validation error). Rules: each entry is a valid IP with port 1-65535, not unspecified, not repeated, and not FreeSBC's own private socket. In the single-IP layout every entry must also be a private or CGNAT address, because the switch is trusted by its source IP there.

One entry is a single upstream. More than one is a pool, hashed per user, whose nodes must share a registration store: see [Multiple switches](edge.md#multiple-switches-edgeswitch). A node is named by its `IP:port` in logs and in `GET /api/switch-nodes`. Change the pool with [`freesbc switch`](cli.md#freesbc-switch), which refuses a node whose address is not private, CGNAT or loopback unless the risk `switch_public_address` is confirmed; validation alone accepts one outside the single-IP layout.

`edge.switch`, [`edge.switch_drain`](#edgeswitch_drain) and `edge.switch_carrier_port` are hot. A reload that changes one is checked, with the carrier keys, against the settings the process started with (`config.ValidateReload`, `internal/config/restart.go`): no node may be the private socket the process runs, and in the single-IP layout the rules above apply to the shared address the process has. The switch nodes cannot change while a move of the private socket waits for a restart (`private.ip`, and in the single-IP layout `public.bind` or `edge.listen.udp`, saved with them or earlier; `config.ValidateSwitchSocket`): change the switch nodes first, or restart to apply both. A failure fails the reload as a whole, as for [`edge.carriers`](#edgecarriers). A reload that passes applies at once to every new out-of-dialog request:

- New requests hash over the new node list. With rendezvous hashing only the users of a removed or added node move (to the next-ranked node, or onto the added node), so a node that stays keeps its users, and a user who moves costs a re-registration. A node that stays keeps its cooldown and REGISTER breaker state.
- A call or subscription keeps the node it was set up with and never moves. A subscription on a removed node is not extended: a refresh from either end is answered 481, so the subscriber subscribes afresh over the live nodes, and an unsubscribe or a NOTIFY never moves its expiry later.
- A removed node is no longer hashed to and starts nothing new: a new INVITE, SUBSCRIBE or MESSAGE from it is answered 503, so it can no longer place new calls, transfer or forward through FreeSBC. [Drain a node](#edgeswitch_drain) before you remove it from `edge.switch`. Its carrier registrations pin nothing from the reload on: a carrier call to one is hashed over the live nodes like any other. A carrier REGISTER from it is answered 503, except an un-REGISTER (`Expires: 0`, or the wildcard), which passes and removes the binding, so the carrier stops sending to its Contact. It stays trusted on the private socket, masked toward public parties and refused as a carrier address for at least 5 minutes after the reload and until no call or subscription has used it for 32 s; `GET /api/switch-nodes` lists it meanwhile with `retiring: true`. It is then dropped with its cooldown and breaker state; in the single-IP layout its address is an ordinary public source from then on. In the single-IP layout a reload whose literal `edge.carriers` address or `edge.carrier_sources` entry covers its IP fails, as for a live node, until `/api/switch-nodes` no longer lists it. One save cannot remove the node and add that entry: that reload fails too and the node stays live, so save the removal first.
- An added node is trusted from the reload. In the two-address layout its traffic must still arrive on the interface that owns `private.ip` (see [The private socket's ingress rule](edge.md#the-private-sockets-ingress-rule)). A cached DNS answer of a carrier that holds an added node's IP is refused at once.
- A changed `edge.switch_carrier_port` applies to new carrier calls; a call in progress keeps the address it has.

#### `edge.switch_drain`

The nodes of `edge.switch` that are out of service for maintenance; default none.

```yaml
edge:
  switch: [10.77.0.10:5060, 10.77.0.11:5060]
  switch_drain: [10.77.0.11:5060]
```

The entries follow the rules of `edge.switch` and are compared by address. Each must name an `edge.switch` node, and at least one node must stay undrained. An empty list is the same as no key.

- A drained node comes after every undrained node in the dial order, also after one that is cooling down: a new request from a client or carrier goes to the other nodes first. Of two drained nodes, one that is not cooling comes first. A drained node stays in the order, so a drain is not a block: to stop a node from getting anything, stop the switch on it.
- The cost: when every undrained node is dead and silent, a drained node that is up gets little. An INVITE reaches it only after every node before it has failed: at once on a transport error, after 32 s for each silent node. A SUBSCRIBE or MESSAGE does not reach it. A REGISTER reaches it once the REGISTER breakers of the undrained nodes are open. The health status is `critical` then; `freesbc switch undrain` brings the node back at once.
- Everything else stays as on any node. Its calls and subscriptions go on, and it can start new ones, so transfers complete. It keeps its carrier registrations: their refreshes pass, and a carrier call to one still goes to it. For an empty node, unregister its trunks on the switch.
- The key is hot, and a change of it alone also applies while a move of the private socket waits for a restart. Its users come back with the first request after the entry is gone.

Use [`freesbc switch drain` and `undrain`](cli.md#freesbc-switch); the maintenance sequence is in [Multiple switches](edge.md#multiple-switches-edgeswitch).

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

Every stream transport (`tcp`, `tls`, `ws`, `wss`) is bounded by constants, not keys: at most 256 open connections per source IP (an IPv6 source by its /64) and 10000 in all (connections to and from carriers have their own 1024 pool), a 10 s TLS handshake and WebSocket upgrade, a 15 s bound on one message once its first byte has arrived, a 60 s idle timeout (CRLF keep-alives and WebSocket ping/pong frames do not defer it), and 24 KiB per SIP message. The idle timeout does not apply to a connection with a live registration binding, a dialog or a carrier source. A `ws` or `wss` connection is also pinged every 30 s and closed, with its registration bindings, when no pong arrives within 10 s, whatever it carries. Each new connection costs the source one `shield.rate_limit` token, and a failed TLS handshake or WebSocket upgrade is a `shield.admission_ban` strike. Behind a reverse proxy on the same host the per-source limits count the client the proxy names: see [Behind a reverse proxy on the same host](edge.md#behind-a-reverse-proxy-on-the-same-host). Open connections and refusals are in `freesbc_edge_stream_connections{transport}`, `freesbc_edge_stream_refused_total{reason}` and `freesbc_edge_stream_closed_total{reason}`. Each connection takes a file descriptor, so raise the process limit (`LimitNOFILE`) above the 10000 cap plus the media ports.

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

Change the carriers with [`freesbc carrier`](cli.md#freesbc-carrier). Like every edit of the file through the CLI it refuses, unless the risk is confirmed, a literal address that is one of FreeSBC's or a switch node's (`carrier_own_address`), or of a class a DNS answer may not name, below (`carrier_non_public_address`). Validation alone accepts those, except as the rules below say.

An unknown key in the mapping is an error. `host` is required. Rules for the mapping and the keys it adds:

- The name matches `[A-Za-z0-9._-]+`. It appears in logs and metrics and is stamped on inbound requests as `X-FreeSBC-Carrier`. `unknown` is reserved for a carrier source that matches no entry (see [`edge.carrier_sources`](#edgecarrier_sources)).
- `host` is a literal IP or a DNS name (labels of letters, digits and interior hyphens; at most 253 characters). A trailing dot is ignored and the host is lower-cased. An unspecified address is rejected.
- The port written in `host` is the port the switch's Request-URI must carry and the port FreeSBC dials. Without one, the Request-URI port is taken as 5060 and the dial port is 5060 (5061 for `tls`) unless SRV says otherwise. An IPv6 literal with a port needs brackets: `[2001:db8::1]:5060`.
- A DNS name without a port is resolved through SRV (`_sip._udp`, `_sip._tcp` or `_sips._tcp` for `transport` udp, tcp, tls), then A/AAAA. A DNS name with a port is resolved through A/AAAA only (RFC 3263 §4.2). Resolution happens on the public side only and is cached for 300 s.
- A DNS-name carrier is trusted as far as its answer goes: every address it resolves to is both where FreeSBC sends that carrier's requests and a carrier source (admitted, rate-limited as a carrier, never banned), and there is no DNSSEC. So every address of the answer, A/AAAA and SRV targets alike, is refused when it is unspecified (with `0.0.0.0/8`), loopback, link-local, multicast or the IPv4 broadcast, one of FreeSBC's own addresses (`public.ip`, `public.bind`, `private.ip`) or an `edge.switch` IP, and also when it is RFC 1918, IPv6 ULA or CGNAT (`100.64.0.0/10`) unless `public.ip` is itself private or CGNAT. Loopback is accepted only when `public.ip` or `public.bind` is itself loopback (a single-host lab). A refused address is dropped before the first address is chosen, so it is neither a destination nor a source, and logged at WARN with the carrier, the address and its class; an answer with nothing left is a failed lookup (the last good set is kept and `last_error` in `/api/carriers` and the `carrier_dns:<name>` health condition name the refused addresses). There is no key to lift this. A literal-IP entry is never subject to it, so a carrier on a private network is written as a literal IP; a private `tls` carrier then needs a certificate with that IP in its SANs, with `ca_file` when a private CA signs it.
- No two entries may share the same `host:port` (default port applied).
- A literal-IP entry must not be FreeSBC's own public socket of the same transport (`public.bind` with that `edge.listen` port, or `public.ip` with its advertised port, `edge.advertise` or else the `edge.listen` port), nor an `edge.switch` node.
- `transport` is `udp` (default), `tcp` or `tls`. A `udp` carrier requires `edge.listen.udp`. A `tcp` or `tls` carrier needs no listener to be called, because FreeSBC opens the connection; its own requests to FreeSBC (inbound calls, in-dialog requests) need the matching `edge.listen.tcp` or `edge.listen.tls`, or they can only use the connection FreeSBC opened. A `tls` carrier does not need the top-level `tls`, which is FreeSBC's server identity.
- `srtp` is `off` (default), `optional` or `required`, the SDES-SRTP policy toward that carrier. The string form means `off`. A non-`off` value needs `transport: tls`, unless `edge.allow_insecure_sdes` is `true`; `check` fails otherwise. Unlike a client, a carrier's transport is fixed, so the rule is checked at load.
- `ca_file`, `client_cert` and `client_key` are valid only with `transport: tls`, and `client_cert` and `client_key` come together. `ca_file` replaces the system roots for that carrier (it does not add to them); a file holding only the carrier's own certificate therefore pins that leaf exactly. The pin breaks at the carrier's next certificate renewal; the carrier then stays unreachable until a new file is loaded, and updating the file alone loads nothing (see the reload rules below). Pin the carrier's issuing CA instead when the carrier rotates leaves. The server certificate is verified against `host` and fails closed; there is no option to skip verification, and no revocation check (CRL or OCSP). `check --deploy` opens these files; `run` stops if one is missing or malformed, and a reload that cannot load them fails (below).

An entry must equal the `host[:port]` the switch puts in the Request-URI (FreeSWITCH gateway `proxy`, Asterisk aor `contact`). That equality is what makes a request a carrier request.

`edge.carriers` and `edge.carrier_sources` are hot. When a reload changes either, the edge checks the new entries against the settings the process started with, not the ones the file now writes (a `udp` carrier needs the udp listener the process has), and loads the files of every `tls` carrier again. If either step fails the reload fails as a whole, a `shield` edit in the same save with it: the previous config stays active and `config_reload_failed` is raised. A file that adds a listener together with a carrier that needs it is therefore a failed reload; a restart applies it. Plain `freesbc check` does not make this check (a restart reads the whole file); `POST /api/config/validate` does. A reload that passes applies at once to every new out-of-dialog request:

- A new carrier is admitted and reachable at once; a DNS-named one is resolved at once, and until that lookup returns a switch request to it gets 503, as at startup. A switch request to a URI no entry names any more (a removed carrier's, a moved carrier's old `host`) gets 404.
- A changed `host`, `transport` or `srtp` applies to new calls. A changed file set applies to the next connection FreeSBC dials to that carrier; an open one is kept. An unchanged DNS-named carrier keeps its cached addresses.
- Nothing live is torn down. A call through a removed or changed carrier keeps the route, carrier name and SRTP policy it was set up with until it ends. A removed or moved carrier's `tcp` or `tls` connection is not dialed again and closes once idle, and its carrier registrations expire on their own.
- An address the file no longer makes a carrier source (a removed or moved carrier's, a removed `carrier_sources` entry) is an ordinary public source at once: `shield.rate_limit`, strikes, bans and admission apply to it, so its new INVITEs are dropped as `invite_not_admitted`. Each such drop is an admission strike, so a removed carrier that keeps sending new requests is banned once it passes `shield.admission_ban`. Every read from a banned address is dropped before parsing, so the signaling of its calls still up (a BYE, a re-INVITE, its responses to the switch) is lost too, and a stream connection from it is closed. Stop the carrier's traffic, or let its calls drain, before removing it. An address a reload adds is a carrier source at once, and an existing IP ban no longer applies to it.
- FreeSBC watches no certificate file, and saving the config with these two keys unchanged reads none. After replacing a `ca_file` or a client pair, or putting a missing one in place, run [`freesbc reload`](cli.md#freesbc-reload): it loads the files of every `tls` carrier again, so one bad file refuses the whole reload, with a message naming its carrier. The next connection FreeSBC dials uses the new files; an open one is kept.

#### `edge.srtp`

The SDES-SRTP policy (RFC 4568) for the public leg of a call with a registered client: `off` (default), `optional` or `required`. SDES is used only when the client registered over TLS or WSS, unless `edge.allow_insecure_sdes` is set; `required` therefore refuses every call of a `udp` or `tcp` client with 488. A WebRTC leg is always DTLS-SRTP and ignores this key. Semantics: [SDES-SRTP on public legs](edge.md#sdes-srtp-on-public-legs); what that buys and what it does not: [What the media plane can and cannot protect](edge.md#what-the-media-plane-can-and-cannot-protect).

#### `edge.allow_insecure_sdes`

Default `false`. SDES keys travel in the SDP, so with this off a leg whose signaling is not encrypted never uses SDES: `srtp: optional` then behaves as `off`, and `srtp: required` refuses every offer and answer with 488. Set it `true` only on a network where the signaling path is already protected (a VPN, a private link). It also lets a carrier with `transport: udp` or `tcp` have a non-`off` `srtp`.

#### `edge.allow_register_auth_mismatch`

Default `false`. A 2xx from the switch to a public REGISTER creates a registration binding (the state that admits the source's INVITEs) only when its digest `username` equals the To user (case-insensitive), or it refreshes a live binding: see "A 2xx is not proof of a registration" in [Admission and abuse controls](edge.md#admission-and-abuse-controls). The binding stores the digest username that proved it, and an out-of-dialog INVITE, MESSAGE or SUBSCRIBE from that source may carry an `Authorization` or `Proxy-Authorization` only for a stored username; any other is answered `403` by FreeSBC, counted in `freesbc_edge_credential_mismatch_total{method}`. A request with no credential is not affected, and a carrier-only source is not checked.

Set it `true` only for a switch that intentionally maps an auth user to a different AoR (a registrar with `inbound-reg-force-matching-username` off, aliases). Any credentialed REGISTER may then bind, whatever its username; the Contact and credential requirements still apply. A deployment that needs this key and does not set it shows `freesbc_edge_register_binding_rejected_total{reason="auth_aor_mismatch"}` counting, and its clients' calls are not admitted.

#### `edge.carrier_sources`

Extra inbound carrier IPs or CIDRs, on top of the resolved addresses of `carriers`, which are sources implicitly. A `carriers` address is a source only on its carrier's transport (a `tls` carrier over UDP is not); a `carrier_sources` address matches on any public transport. A bare IP is a single-host prefix. Rules:

- Valid CIDR or IP.
- No wider than /8 (IPv4) or /32 (IPv6).
- An IPv4-mapped IPv6 entry (`::ffff:a.b.c.d/n`, n at least 96) is normalised to the IPv4 prefix; one that mixes mapped and native IPv6 space is rejected.
- Entries are stored in masked form.

Change the list with [`freesbc carrier source`](cli.md#freesbc-carrier). A carrier source is never banned and gets `shield.carrier_rate_limit`, so a CLI edit refuses, unless the risk is confirmed, an entry wider than /24 (IPv4) or /48 (IPv6) (`carrier_source_wide`), and one that covers `public.ip`, `public.bind`, `private.ip`, a switch node, or loopback while the public plane is not on it (`carrier_source_own_address`). An edit that stops an address from being a carrier source warns `carrier_source_dropped`.

A request from a `carrier_sources` address that matches no `carriers` entry gets `X-FreeSBC-Carrier: unknown`. Hot, with the reload rules of [`edge.carriers`](#edgecarriers).

### `shield`

Every key is hot. "Per source" means per IPv4 address or IPv6 /64 (normally one subscriber LAN, so a ban blocks every host in it, a registered client included). Behind a reverse proxy on the same host it is the client the proxy reports ([edge.md](edge.md#behind-a-reverse-proxy-on-the-same-host)). What each protection counts, exempts and does not catch is in [Admission and abuse controls](edge.md#admission-and-abuse-controls) and [Known limitations](edge.md#known-limitations).

| Key | Default | Rules |
|---|---|---|
| `rate_limit` | `20/s per_ip` | Applies to every public source that is not a carrier. One token per UDP datagram, WS/WSS frame, TCP/TLS message started, and new stream connection, charged before parsing: malformed datagrams, responses and keepalives count too. It bounds burst rate; slow sources are caught by `register_ban` and `admission_ban`. With `per_ip` the bucket is per source and per transport class (udp datagrams, and tcp/tls/ws/wss together), so a forged datagram flood cannot drain a connection's bucket; a socket with a live registration binding also has its own bucket of the same size, used once the IP bucket is empty. |
| `carrier_rate_limit` | `200/s per_ip` | Applies to carrier sources (resolved `carriers` addresses and `carrier_sources`), charged the same way; the per-socket bucket applies to the exact resolved `carriers` addresses on their own transport, not to `carrier_sources`. |
| `ban` | `1h` | Duration, greater than 0. How long a banned source, or a locked AoR, stays so (in memory only; each ban table holds 65536 entries and refuses more). Carrier sources are never banned, even inside a banned /64. |
| `max_sessions` | the calls `rtp` can anchor | Integer, 0 or more. Global cap, across all directions, on calls holding a session slot: from the first out-of-dialog INVITE (ringing calls hold one) until the call is torn down. 0 means the default, the [`rtp`](#rtp) capacity; an explicit value above that is an error. Running calls are never torn down: lowering it below the running count refuses new calls until it drains. |
| `invite_rate_limit` | off | `<n>/<s\|m\|h>`, no `per_ip`: one global token bucket (burst `n`) charged once per new out-of-dialog INVITE that passed the session cap. Re-INVITEs and retransmissions are not charged. |
| `register_ban` | `10/10m` | More than `n` failed REGISTER credential attempts of one source within `window` ban it for `ban` (reason `register`). |
| `register_ban_long` | `20/1h` | The long stage of `register_ban`. |
| `register_ban_aor` | `10/10m` | The same failed attempts counted per AoR across all sources; over `n`, the AoR is locked for `ban`: a REGISTER for it from a source with no live binding of it is dropped silently. An attacker can lock a legitimate AoR this way ([Known limitations](edge.md#known-limitations)). |
| `register_ban_aor_long` | `20/1h` | The long stage of `register_ban_aor`. |
| `admission_ban` | `50/5m` | More than `n` admission drops, malformed messages and failed connections of one source within `window`, taken together, ban it for `ban`: on UDP only for strikes over UDP, on every transport for strikes over a stream. |
| `admission_ban_long` | `30/1h` | The long stage of `admission_ban`. |

The `*_ban*` keys take `<n>/<window>` (`n` 1 to 100000, `window` a duration from `1s` to `24h`) or `off`. The short and long stages count the same strikes in fixed windows, each opening at its own first strike; crossing either bans, and a success that clears the count clears both. The short key is the master switch: with it `off` nothing is counted at either stage. The WARN `shield banned source for repeated failures` names the `stage`.

- **Floor.** A source slower than the long stage is never banned: by default about one failed REGISTER per 3 minutes, or one admission drop per 2 minutes. A longer window (up to `24h`, for example `30/6h`) lowers the floor, at the price of more false positives and of entries that live longer in the table of 16384 counted sources.
- **False positives.** A phone with a stale password that retries faster than the floor bans its source IP, with every phone behind that NAT, and locks its own AoR against a new device. A UDP phone that lost its binding (bindings are in memory, so after a restart) and sends OPTIONS keep-alives faster than the floor is banned on UDP, which also drops its REGISTER until the ban lapses; CRLF keep-alives are not counted.
- **Forgery.** With the default long stage, 31 forged UDP datagrams spread over an hour give an unregistered, non-carrier address a UDP-only ban, never one on its stream transports.

Rate limit syntax: `<n>/<s|m|h>` with an optional ` per_ip`; `n` is a positive integer. With `per_ip` each source has its own token bucket; without it all sources share one bucket. Burst equals `n`.

An admitted peer (a registered client, a carrier or the switch) whose new INVITE is over `max_sessions` or `invite_rate_limit` gets `503 Service Unavailable` with `Retry-After` and costs no media port: `5` seconds for the session cap, `max(1, ceil(interval / n))` for the rate limit. They are counted in `freesbc_edge_invite_rejects_total{reason="session_cap"|"invite_rate"}`, and `freesbc_edge_sessions` is the current count. The reject is logged at WARN at most once per 10 s per reason.

A UDP scanner verdict bans only the exact source socket for at most one minute, because a datagram source address can be forged; stream transports get the IP ban for `ban`.

### `admin`

Optional. The section being present enables the HTTP API, `/metrics` and the WebUI. Without it the local control socket still serves the read-only views, `/api/drain` and `/api/reload`, which is on that socket alone ([`design.md` §13.8](design.md#138-control-socket)).

| Key | Default | Rules |
|---|---|---|
| `listen` | required | Literal `IP:port`. Loopback unless `allow_remote`. |
| `password_hash` | required | bcrypt hash, cost at least 10. The user name is always `admin`. |
| `allow_remote` | `false` | Permits a non-loopback `listen`; requires top-level `tls` (served over HTTPS). Read the [security model](design.md#14-security-model) before setting it. |
| `allowed_hosts` | none | Extra host names or IP literals, no port, scheme or wildcard, no duplicates, that the `Host` header may carry (with the `listen` port). |
| `pprof` | `false` | Serves Go `net/http/pprof` under `/debug/pprof/` on the admin listener, behind the same auth (session or Basic; no extra listener, no unauthenticated path). Off, the path answers 404. It exposes stacks and heap contents, so keep `listen` private. |

Web security:

- Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (except `/healthz`). The WebUI also carries a `Content-Security-Policy`.
- Host check: every route except `/healthz` answers `421` unless `Host` is the `listen` IP with the listen port, on a loopback `listen` also `localhost`, `127.0.0.1` or `[::1]` with that port, or an `allowed_hosts` entry with that port (case-insensitive, trailing dot ignored). A bare host with no port is accepted only when the listen port is the scheme default (443 with TLS, 80 without). With a wildcard `listen` (`0.0.0.0`, `[::]`) any IP-literal `Host` with the listen port is accepted, since an IP literal cannot be DNS-rebound. Behind a reverse proxy or a DNS name, add the name to `allowed_hosts`. The check runs before authentication.
- Origin check: `POST /api/config/validate`, `POST /api/drain`, `DELETE /api/drain`, `POST /api/login` and `POST /api/logout` (any method but GET, HEAD, OPTIONS) needs an `Origin` equal to `<scheme>://<Host>`, or no `Origin` and `Sec-Fetch-Site: same-origin`; otherwise `403`. The WebUI satisfies this by itself. A script must send the header:

  ```sh
  curl -u admin:PASSWORD -X POST -H 'Origin: http://127.0.0.1:8080' \
       --data-binary @freesbc.yaml http://127.0.0.1:8080/api/config/validate
  ```

- Auth model: the WebUI signs in at `/login` (the password only; the user is always `admin`) and keeps a cookie session. A session ends after 30 minutes without a request, 12 hours after login, on `POST /api/logout`, or on restart; at most 8 are live and a new login past that evicts the oldest. `/metrics`, `/api/*` and `/debug/pprof` also take Basic Auth, for Prometheus and curl. Form and Basic failures share one limiter: 10 failures a minute per source, then `429`. A browser still holding cached Basic credentials keeps working, and Log out cannot make it forget them.

Reading `/metrics` ([every series](design.md#131-prometheus-metrics)):

- `freesbc_rtp_{packets,bytes}_{rx,tx}_total` count only what FreeSBC read: a datagram the kernel drops on a full socket receive buffer never reaches them, so rx/tx 1.0 does not exclude loss.
- On Linux `freesbc_udp_receive_buffer_errors_total` and `freesbc_udp_in_errors_total` (which includes the first) are the kernel's own counts for the whole network namespace, so they cover every UDP socket in it, not only FreeSBC's. `freesbc_udp_socket_drops_total{socket}` and `freesbc_udp_socket_rx_queue_bytes{socket}` are per FreeSBC SIP socket: `public`, `private`, or `shared` in the single-IP layout.

`admin.listen` must not collide with `edge.listen.tcp` / `tls` / `ws` / `wss` on `public.bind` (the same TCP address and port). Generate a hash with `freesbc hash-password` ([cli.md](cli.md#freesbc-hash-password)).

#### Endpoints

Every route is served on `admin.listen`. "Session or Basic" means a `freesbc_session` cookie from `/login` or Basic credentials for `admin`; either works on every such route. The response shapes and query parameters are in [`design.md` §13.3](design.md#133-admin-http-api).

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
| GET | `/api/calls` | Confirmed calls: `id`, `call_id`, `from`, `to`, `started`, `duration_seconds`, and for each side where its RTP is sent now (`rtp_public_target`, `rtp_private_target`; empty while nothing is sent) and from which local port (`rtp_public_port`, `rtp_private_port`). | session or Basic |
| GET | `/api/registrations` | Client registration bindings, searchable (`?user=`) and paged (`?limit=&offset=`). | session or Basic |
| GET | `/api/carrier-registrations` | The switch's registrations at carriers. | session or Basic |
| GET | `/api/shield/bans` | Banned sources, paged. `kind` is `ip` (every transport), `udp_ip` (UDP only) or `udp_socket`. | session or Basic |
| GET | `/api/shield/offenders` | Sources and AoRs with strikes in an open window, most first, one row per reason. | session or Basic |
| GET | `/api/switch-nodes` | Each `edge.switch` node, and each node a reload removed until it is dropped: healthy or cooling down, and whether it is `draining` or `retiring`. | session or Basic |
| GET | `/api/carriers` | Each carrier's resolved addresses and DNS state. | session or Basic |
| GET, POST, DELETE | `/api/drain` | Report, enter or leave [drain mode](edge.md#admission-and-abuse-controls). | session or Basic |
| GET | `/api/health` | Overall status and the active conditions (below). | session or Basic |
| GET | `/api/health/history` | The last 200 condition raise, clear and change events. | session or Basic |
| GET | `/api/audit` | The last 256 admin events. | session or Basic |
| GET | `/api/tls` | The loaded TLS certificate, its expiry and whether the file on disk differs (see [`tls`](#tls)). | session or Basic |
| GET | `/api/config` | The running config, `admin.password_hash` masked. Read-only: edit the file and the watcher reloads it. | session or Basic |
| GET | `/api/config/raw` | The file on disk, unredacted on purpose. | session or Basic |
| POST | `/api/config/validate` | Check a candidate file, write nothing (below). | session or Basic |

- Health: a condition is `degraded` or `critical`, and the overall status is the worst active one. Conditions: `switch_cooldown:<ip:port>` (not for a drained node; critical when every undrained node is cooling), `carrier_dns:<name>`, `config_reload_failed`, `config_restart_required`, `rtp_ports` (90 % of pairs degraded, clears below 80 %; 100 % critical, back to degraded below 95 %), `shield_ban_cap` (clears after 60 s without a new refused ban), `ack_missed:public` / `ack_missed:private` (3 or more 2xx ACKs missing from that side within 10 min), `admin_plain_remote`, `tls_cert_expiry` (degraded under 30 days, critical once expired), `tls_cert_renewed` and `tls_cert_disk_error` (see [`tls`](#tls)). The thresholds are fixed, not config keys.
- Audit log: drain changes and sign-ins go to the log as `admin audit` lines and into the ring behind `GET /api/audit`; failures also count in `freesbc_admin_auth_failures_total{reason}`. Only the connecting IP is recorded, never the user, password, header or hash; behind a reverse proxy that is the proxy's address, since `X-Forwarded-For` is not trusted here.

`POST /api/config/validate` checks a candidate without writing anything. The body is the candidate YAML file (at most 1 MiB); it is checked as `freesbc check` does and then, unlike `check`, against the config the process started with, as a reload is (only the check of a carrier at a removed node's IP is the reload's alone). The response is always `200` JSON:

```json
{"valid": true, "errors": [], "restart_required": ["edge.listen"]}
```

`errors` lists the problems (`[]` when valid). `restart_required` lists the restart-only keys the candidate changes compared with the config the process started with (`[]` for none, and for an invalid candidate).

The WebUI's Config tab does the same check. Its **Download config** button saves `/api/config/raw`: the file is not redacted (it contains `admin.password_hash` and any secret written as a literal), so store it like a credential, and keep secrets as `${VAR}` references, which are saved as references.

#### Alerting

[`examples/prometheus/alerts.yml`](../examples/prometheus/alerts.yml) is a Prometheus rule group covering the common cases, loadable with `rule_files`. The thresholds are starting points, and each rule's `description` names the doc section that explains the cause. A rule whose series is absent stays silent: the TLS rules fire only when a `tls` pair is loaded, and `freesbc_udp_socket_drops_total` exists on Linux alone.

Two rules select on the scrape job name: `FreeSBCDown` and `FreeSBCScrapeAbsent` assume it is `freesbc` (`up{job="freesbc"}`); rename it in the scrape config and in those exprs together. `FreeSBCScrapeAbsent` is the `absent()` counterpart: a target removed from the scrape config produces no `up` series at all, so `FreeSBCDown` alone cannot see it.

`freesbc_admin_health_status` is the worst active health severity: 0 when no condition is active, 1 when only degraded conditions are active, 2 when any critical condition is active. Only `shield_ban_cap`, `config_reload_failed`, `tls_cert_expiry` and `tls_cert_renewed` overlap rules shipped in the same file. `config_restart_required`, `rtp_ports` and `ack_missed:<plane>` have series of their own but no shipped rule; `switch_cooldown:<ip:port>`, `carrier_dns:<name>`, `tls_cert_disk_error` and `admin_plain_remote` have no dedicated series. The health catch-alls exist so those conditions still alert.

`FreeSBCAckTimeout` and `FreeSBCRTPSilence` use `> 2` in 15 minutes (at least three calls) because one is routine: a lost ACK from a single client behind a SIP ALG (`reason=ack_timeout`: the callee gave up or FreeSBC's 32 s backstop fired), or one call whose BYE was lost and the silence watchdog reclaimed after 5 minutes (`reason=rtp_silence`). A burst points at a NAT, ALG or path problem.

`FreeSBCBanTableNearFull` (warning, `for: 5m`) fires above 80% of a ban table's cap; `FreeSBCBanTableFull` (critical) fires when `freesbc_shield_ban_adds_rejected_total` grew in 10 minutes, that is, bans are being refused.

`FreeSBCCarrierInviteFailure` uses a count threshold (`> 5` in 15 minutes) because a single 5xx or timeout is routine on a busy trunk. The underlying counter also includes edge-generated rejections on the carrier leg — drain, session and invite-rate caps, no target or public side, and media-capacity failures — so the alert means repeated outbound carrier-call setup failures, not necessarily carrier-side 5xx answers.

Gaps no rule can cover yet, for want of a series:

- A carrier keepalive's outcome is unknown: `freesbc_edge_carrier_requests_total{carrier,direction,method}` counts requests only, and a carrier keepalive is the switch's own OPTIONS, so there is no per-carrier answer class. The health view has `carrier_dns:<name>` as a condition, but there is no gauge for it.
- `freesbc_edge_invite_failures_total{leg,direction,class}` has no carrier label, so `FreeSBCCarrierInviteFailure` cannot name the carrier: the name is only a field of the `invite failed` log line.
- A switch node down is `switch_cooldown:<ip:port>`, a health condition only, not a series.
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

`config.Watch` watches the file's parent directory (200 ms debounce, symlink-aware) and publishes each valid file as an immutable snapshot. An invalid file, or one whose switch nodes or carriers the running edge cannot take (see [`edge.switch`](#edgeswitch) and [`edge.carriers`](#edgecarriers)), is logged and the previous snapshot stays. The running process never writes the file. Edit it with `freesbc config`, `freesbc carrier` and `freesbc switch` ([cli.md](cli.md#editing-the-config-file)) or by hand (run `freesbc check` first), and the watcher does the reload. `freesbc reload` asks for one without an edit.

| Setting | Class |
|---|---|
| `shield` (every key) | hot |
| `edge.switch`, `edge.switch_drain`, `edge.switch_carrier_port` | hot, for new requests (see [`edge.switch`](#edgeswitch)) |
| `edge.carriers` (including each carrier's `srtp` and TLS files), `edge.carrier_sources` | hot, for new requests (see [`edge.carriers`](#edgecarriers)) |
| `public`, `private`, `rtp`, `tls` (file paths only; contents at the configured `tls` paths rotate every 10 minutes) | restart-only (moving between the separate and the single-IP layout edits `private.ip` or `public.bind`, so it needs a restart) |
| `edge.listen`, `edge.advertise`, `edge.srtp`, `edge.allow_insecure_sdes`, `edge.allow_register_auth_mismatch` | restart-only |
| `admin` (every key, including `allowed_hosts` and `pprof`, and whether the section exists) | restart-only |
| `hep` (every key, and whether the section exists) | restart-only |

A reload that edits a restart-only setting is still published, so its hot settings apply, and logs a warning listing the changed keys. The running process keeps its startup values for the restart-only settings until it restarts.

To change a hot key and know that it is live, add `--apply`: `freesbc config set shield.ban=2h --apply` exits 0 only when the running process has loaded the change, and refuses a restart-only key before it writes anything ([cli.md](cli.md#--apply-is-the-change-live)). `freesbc reload` makes the process load the file again, carrier certificates included, and says how that went ([cli.md](cli.md#freesbc-reload)); `freesbc status` asks without loading. The same state is the `reload` object of `GET /api/status` ([fields](design.md#133-admin-http-api)), banners on every WebUI tab, the health conditions `config_reload_failed` and `config_restart_required`, and the metrics `freesbc_config_reload_failed` (0 or 1) and `freesbc_config_restart_required` (count of pending keys).

## Constants

Not configurable. They live in code until there is a concrete need to tune one.

| Constant | Value | Where |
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

`docs/design.md` §15.2 lists every other timeout.
