# Edge proxy (SIP / RTP / WebRTC)

FreeSBC is a stateful SIP and media edge proxy in front of a SIP switch (FreeSWITCH or Asterisk). Every config key is in [config.md](config.md); the implementation is described in the [design doc](design.md).

```text
   Phones, browsers                    Carriers
   SIP/UDP, TCP, TLS, WS(S) + WebRTC   SIP/UDP, TCP, TLS
              \                         /
               \                       /
                public.ip / public.bind
                        FreeSBC
                      private.ip:5060
                           |   Private LAN / VPN
                           |   SIP/UDP + RTP
                      Switch (FreeSWITCH / Asterisk)
```

- **Public side**: SIP over UDP, TCP, TLS, WS and WSS on `public.bind`; RTP, optionally SDES-SRTP; WebRTC (ICE-Lite + DTLS-SRTP). Everything FreeSBC advertises there uses `public.ip`. Behind a 1:1 NAT (`public.bind` != `public.ip`) the router must forward the listen ports and the `rtp` range: see the [1:1 NAT checklist](config.md#11-nat-checklist).
- **Private side**: one UDP socket, `private.ip:5060` (in the single-IP layout, `private.ip:<edge.listen.udp>`), for all SIP to and from the switch, plus plain RTP/RTCP.
- **All signaling and media stay anchored through FreeSBC.** The switch is never given a public client's address in SDP, Contact or the Request-URI, and a public party is never given the switch's, there or in the headers (see [Topology hiding](#topology-hiding-on-public-legs)). The switch does see a client's address in the Via FreeSBC annotates with `received=`.

It is a **proxy, not a B2BUA**: Call-ID, From/To tags and CSeq pass through, and FreeSBC stays on the path via Record-Route: the RFC 5658 pair toward the switch, FreeSBC's public entry alone toward a client or carrier. The switch is the authoritative registrar and owns all call logic. REGISTER and its digest challenge are forwarded verbatim, and FreeSBC never holds a credential, for clients or for carriers. Carrier accounts, line selection and failover live on the switch; FreeSBC is its outbound proxy.

## What it does

| Area | Behaviour |
|---|---|
| Transports | Public UDP / TCP / TLS / WS / WSS; private UDP. TCP, TLS, WS and WSS to UDP is real interworking, with the connection bound to the registration: a request to such a client always uses the connection it registered on and is never dialed. |
| Methods | REGISTER, INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, INFO, NOTIFY, SUBSCRIBE, REFER, MESSAGE. OPTIONS from the public side is answered locally rather than multiplied onto the switch. The switch's OPTIONS to a udp, tcp or tls client goes to the client and its answer comes back, or `408` after 10 s, so a phone that never answers OPTIONS counts as unreachable for a switch that pings its phones, as it would without FreeSBC; one to a ws or wss client is answered `200` by FreeSBC, which pings that connection itself. SUBSCRIBE/NOTIFY (MWI, BLF), REFER (call transfer) and MESSAGE have the limits under [Known limitations](#known-limitations). PUBLISH and any other unhandled method is answered 405. Public sources must be admitted first (see [Admission and abuse controls](#admission-and-abuse-controls)). |
| REGISTER | Proxied verbatim, digest and all. The Contact is rewritten toward the switch (so inbound calls route back through FreeSBC, carrying an `fsbc=` token) and restored on the way back (so sip.js accepts the registration). The lifetime the client asked for, on its Contact or in `Expires`, goes up as the `Expires` header, so a `Contact: <...>;expires=0` un-REGISTER reaches the switch as `Expires: 0`. The binding expiry follows the registrar's grant for this device's own Contact, not the client's request. A `Contact: *` un-REGISTER is forwarded as `*` and removes every binding of the AoR. |
| SDP | Bodies are **constructed**, never derived from the other leg: no received SDP text is edited or copied, which is what makes the address-leak guarantees structural. |
| Codecs | PCMU, PCMA, Opus and RFC 4733 telephone-event, passed through with the offerer's payload numbers. **No transcoding**: no common codec means a clean 488. |
| Media | Every stream anchored on an SBC port pair, on both sides. Symmetric RTP: the destination is seeded from SDP so audio flows immediately, then corrected by the first accepted packet. A destination is never an unspecified, multicast, broadcast or link-local address, nor a loopback one unless the SBC's own media plane is on loopback. The public leg latches loosely (a hard-NAT phone may signal an unroutable address), but ranks sources: the exact SDP address beats the SDP or SIP source IP, which beats anything else, and a better-ranked source takes the latch back (a vouched source also takes it once the latched one has been silent for 1 s). A datagram that is not RTP (RTCP on the RTCP port) never latches, and a source neither the SDP nor the SIP vouches for latches only after 3 RTP packets in a row of one stream (its RTCP only from the IP its RTP latched to; on an SDES leg, one authenticated packet is enough). An off-path source therefore gets nothing from a stray packet, and with a full run holds the call's audio only until the phone's first packet; when the SDP address is the phone's SIP address, audio is not redirected to another port for 3 s. The private leg latches strictly on the switch's signalled IP. Media ports are drawn from a random pair of the `rtp` range for each call. |
| WebRTC | ICE-Lite, DTLS, SRTP/SRTCP with RTCP-mux. The DTLS identity is a per-process self-signed certificate. The peer certificate is checked against the signalled `a=fingerprint` inside the DTLS handshake, so a mismatched peer never gets SRTP keys and no media is relayed for it. Both call directions: a browser's own offer is answered, and a call the switch places to a client registered over ws or wss gets FreeSBC's own DTLS-SRTP offer (`a=setup:actpass`), whose leg starts when the browser answers. Enabled by `edge.listen.ws` or `wss`. Manual real-browser test: [`docs/smoke/webrtc-dtls.md`](smoke/webrtc-dtls.md). |
| DTMF | RFC 4733 telephone-event traverses the relay untouched; SIP INFO is proxied as signaling. |
| re-INVITE | Hold, unhold, session-timer refresh and codec changes are renegotiated with the anchor intact: the body is rebuilt for the far side on the ports the session already holds, and a WebRTC leg keeps its ICE credentials, fingerprint and DTLS role, so media is never interrupted. A re-INVITE that moves either side's media address re-points the anchor to it once the 2xx completes the exchange; one whose 2xx cannot be anchored is ACKed and the call is ended on both sides. |
| Dialogs | Identified by Call-ID and both tags (RFC 3261 §12): only a BYE that names the dialog's tags, and that its far end accepts, ends it. The dialog is on record before its 2xx is relayed, so an immediate ACK always finds it; 2xx retransmissions are relayed until Timer M. When a registered client registers again from a new connection or address during a call, what the switch sends into the call (BYE, `hold` and `talk`, re-INVITE) goes there, and its plain RTP or SDES audio follows it ([design §8.4](design.md)). A 2xx whose ACK never arrives within 32 s ends the call: see [Calls that end for a missing ACK](#calls-that-end-for-a-missing-ack). |
| Lifecycle | Media is released deterministically on BYE (from either side), CANCEL, a failed final response, dialog teardown, media silence (5 minutes), an established browser leg's ICE Failed (about 35 seconds) and shutdown. A 2xx whose SDP cannot be anchored, one from a second fork, or one that races a CANCEL is ACKed and BYEd rather than left as a zombie dialog. When media silence from either end, an established browser leg's ICE Failed, or a DTLS fingerprint or establishment failure ends a call, both endpoints are sent a BYE, and so are both ends of every confirmed call at a graceful shutdown (SIGINT/SIGTERM; FreeSBC waits at most 2 s for the answers before it closes its sockets). A CANCEL is relayed without holding up the caller's 487, and an INVITE that outlives its 5-minute backstop is CANCELled and answered 408. |

## Admission and abuse controls

A public request that opens a dialog, or names no dialog on record, is admitted by its source alone: the exact transport address (transport + IP:port) of a live registration, or a carrier source. A source that is both counts as the registration.

| Request | Admitted from | Anyone else |
|---|---|---|
| INVITE | registration, carrier | silence, `invite_not_admitted` |
| SUBSCRIBE, MESSAGE | registration (a carrier source gets 405) | silence, `subscribe_not_admitted`, `message_not_admitted` |
| OPTIONS (answered 200 + `Allow` by FreeSBC) | registration, carrier, or a To tag naming a live dialog | silence, `options_not_admitted` |
| PUBLISH and unknown methods (answered 405 + `Allow`) | as OPTIONS | silence, `method_not_admitted` |
| BYE, INFO naming no dialog | registration, carrier (forwarded to the hashed switch) | 481, `dialogless_not_admitted` |

Each refusal is counted in `freesbc_edge_admission_drops_total{reason}` under the reason shown, is logged at WARN once per source IP and then at debug, never reaches the switch, and is a strike for `shield.admission_ban`. Requests from the switch on the private socket are not subject to any of this.

- **Keep the switch honest about dialog-less requests.** It must answer 481 to a BYE or INFO it holds no dialog for, because a registered client can still send one. FreeSWITCH and Asterisk do so by default; test it with a dialog-less INFO from a registered phone.
- **OPTIONS keep-alives need a binding.** A phone whose binding has lapsed gets silence until it registers again, and a client that sends OPTIONS before its first REGISTER never gets an answer. This is accepted, with no config switch.
- **Carrier sources** are the resolved addresses of every `edge.carriers` entry plus `edge.carrier_sources`. Carriers are limited by `shield.carrier_rate_limit` instead of `shield.rate_limit`, are never banned as scanners, and are exempt from the per-source cap on calls ringing out.
- **The switch is trusted by the local socket it reaches** (the private socket), never by its source address. A datagram from the switch's own address that reaches a public listener is an ordinary public datagram, shielded and subject to admission. The one exception is the single-IP layout (`private.ip` equal to `public.bind`, see [Single-IP host behind a 1:1 NAT](#single-ip-host-behind-a-11-nat)), where one socket serves both sides and the switch is identified by its source IP.
- **REGISTER enumeration.** A source (an IPv6 source by its /64) whose REGISTERs the switch has rejected 403/404 for 10 distinct AoRs within 10 minutes has its further REGISTERs dropped silently until that window ends (`register_enumeration`; challenges 401/407 do not count). Each such drop is also an `admission_ban` strike: a NAT whose devices all hold stale accounts risks that ban, while one registered device behind the IP exempts it.
- **REGISTER brute force.** A public source with more than `shield.register_ban` (or the long-window `shield.register_ban_long`) failed REGISTER credential attempts is banned for `shield.ban`. A failed attempt is a REGISTER with `Authorization` or `Proxy-Authorization`, using a nonce FreeSBC relayed to that source, that the switch answers 401, 403, 404 or 407 (not a 401/407 marked `stale=true`); over UDP a retry that reuses the challenged Via branch counts too. Never counted: the credential-less first REGISTER of a registration, a refresh of a live binding (same AoR and Call-ID from the same source), an exchange the switch never answered, and carrier sources. A 2xx from the source whose request carried a credential for the AoR clears its count, so a NAT site whose registrations succeed is not banned. Strikes count in `freesbc_edge_register_auth_failures_total`; bans show in `/api/shield/bans` with reason `register`, the sources being counted in `/api/shield/offenders`.
- **Distributed REGISTER brute force.** The same failed attempts are also counted per AoR (`user@host` of the To header) across all sources (`shield.register_ban_aor` and `shield.register_ban_aor_long`). Over the threshold the AoR is locked for `shield.ban`: a REGISTER for it from a public source that holds no live binding of it is dropped silently (`register_aor_locked`; not a strike, since the AoR may be a real user whose phone keeps retrying). A source with a live binding of the AoR (any port) and carrier sources are exempt. A 2xx to a request carrying a credential for the AoR clears the count and lifts the lock; further strikes do not extend it. Locked and counted AoRs show in `/api/shield/offenders` with reason `register_aor`.
- **A 2xx is not proof of a registration.** The registration binding admits its source's INVITEs, so FreeSBC records or refreshes one only when the REGISTER had a Contact and either carried an `Authorization` or `Proxy-Authorization` whose digest username equals the To user, or refreshes a live binding of the same AoR and Call-ID from the same source. A switch that answers 200 to a query, to a blind registration (`accept-blind-reg`) or to an auth user other than the AoR therefore cannot make FreeSBC admit the source: the client gets the same answer as otherwise, no binding is recorded, no strikes are cleared, `freesbc_edge_register_binding_rejected_total{reason="no_contact"|"no_auth"|"auth_aor_mismatch"}` counts it and a WARN names the AoR, source and reason (Debug for `no_contact`, a query that never asked for a binding). A switch that intentionally maps an auth user to another AoR needs `edge.allow_register_auth_mismatch: true`; the binding then stores the digest username, and the call-path credential check (see Known limitations) compares against it. FreeSBC cannot see the switch's own checks, so the switch should still refuse blind registrations and force matching usernames (`inbound-reg-force-matching-username`).
- **Low-and-slow scanners.** `shield.admission_ban` and its long stage `shield.admission_ban_long` ban a public source for `shield.ban`, however many source ports it rotates through. One budget counts:
  - admission drops: every reason in the table above, and `register_enumeration`;
  - malformed messages: a UDP datagram or WS/WSS frame that is certain to fail the parser (keep-alives are not malformed; a tcp or tls read, a chunk of a byte stream, is not scanned), and a message over a structural cap (below);
  - failed connections: a TLS handshake on `tls` or `wss` that fails after the client sent something, or a WebSocket upgrade request that is incomplete, stalls past 10 s, exceeds 8 KiB or is refused, such as any plain HTTP request. A connection that sends nothing, like a TCP health check, never counts.

  The ban's reason (`admission`, `malformed` or `connection`) is the kind of the last strike. Strikes over UDP are counted apart and ban the IP on UDP only (kind `udp_ip`), because a datagram source can be forged; strikes over a stream transport ban it on every transport (kind `ip`). Carrier sources and any IP holding a registration binding are never counted, and a 2xx REGISTER carrying a credential for its AoR clears the count. A forged UDP flood can therefore silence an unregistered, non-carrier address on UDP, never on its stream transports. A once-a-minute WARN (`admission drops: N in 1m0s (...) from K sources, top=IP (...)`) summarises the strikes by kind.
- **Structural caps.** A public message on any transport may carry at most 100 header fields and 20 Via, 20 Route and 20 Record-Route entries (each entry of a comma-separated list counts as one), and no header longer than 8 KiB. These are constants, far above real traffic: a browser INVITE carries about 15 headers, a carrier INVITE fewer than 50, and the longest real headers stay near 1 KiB. A request over a cap is dropped silently; a response over one is not relayed, so the switch's transaction times out. Each drop is a malformed strike and is counted in `freesbc_edge_structure_drops_total{limit}`, with one WARN a minute. The switch's own messages are not checked.
- **Shield.** A source the shield has banned gets no response at all: it is dropped before parsing, and its stream connections are closed (the one that triggered the ban at once; the others on their next read, so an idle one stays open until it sends again). A scanner over UDP, whose source address can be forged, has only its source socket banned, for a minute.
- **Ringing cap.** One public IP may have at most 64 calls ringing out (media anchored, no answer yet) at once; one more is refused 503 before any port is allocated, since media is anchored before the switch has authenticated the caller. Carrier sources are exempt. An account registered from several addresses is bounded by the switch's per-user limit, not by this cap (FreeSWITCH example: `examples/switch/freeswitch/dialplan/default-early/00_freesbc_user_limit.xml`; Asterisk example: `[from-clients]` in `examples/switch/asterisk/extensions.conf`).
- **Global call admission control.** `shield.max_sessions` caps the calls holding a session slot and `shield.invite_rate_limit` is a global rate on new out-of-dialog INVITEs. An admitted peer over a limit gets `503` with `Retry-After` (5 s for the cap, the seconds until a token is free for the rate) and no media port is taken. A peer or switch trunk that honours RFC 3261 §21.5.4 may hold off all new traffic to FreeSBC for the whole `Retry-After`, so keep `max_sessions` below the real media capacity with headroom. Per-carrier, per-user and per-source limits and maximum call duration are the switch's job (see [Scope rule](#scope-rule)).
- **Drain mode (maintenance).** `freesbc drain on` (or `POST /api/drain`; `DELETE` leaves it) makes the edge refuse every new **carrier** call with `503 Service Unavailable` and `Retry-After: 30`, before any session slot, rate token or media port is taken, so a carrier fails over to another trunk and the switch tries another gateway:

  | Direction | While draining |
  |---|---|
  | carrier to switch | 503 |
  | switch to carrier | 503 |
  | registered client to switch | admitted |
  | switch to registered client | admitted |

  A transfer leg or callback toward a client still works; one through a carrier fails until drain ends. An out-of-dialog `OPTIONS` reports drain too: `503` + `Retry-After: 30` to a carrier source, from the switch to FreeSBC itself, and from the switch to a carrier host (answered locally, not proxied). Everything else is unchanged while draining: calls in place, media, REGISTER, client OPTIONS, SUBSCRIBE, NOTIFY, MESSAGE and REFER. Refusals count in `freesbc_edge_invite_rejects_total{reason="draining"}`, and the gauge `freesbc_edge_draining` is 1.

  Drain is runtime state only: a reload does not touch it and a restart starts not draining. Nothing exits the process when the calls reach zero. To restart gracefully ([cli.md](cli.md#freesbc-drain), [install.md](install.md#restart-and-upgrade-on-one-node)):

  ```sh
  C=/etc/freesbc/freesbc.yaml
  freesbc drain on -c $C --wait 5m && systemctl restart freesbc && freesbc status -c $C --wait 60s
  ```

  At the deadline the command exits 6 and the drain stays on. The Overview page of the WebUI has the same controls. With a standby node, see [`two-node.md`](two-node.md).
- **Header hygiene.** Every `X-FreeSBC-*` header arriving on a public socket is removed before anything else; only FreeSBC adds them, and only on the private side.
- A handler panic is contained, counted (`freesbc_sip_handler_panics_total`), and answered 500 only if no final response went out.

## Carrier path

Carrier accounts live on the switch. The switch uses FreeSBC as its **outbound proxy**: it addresses requests to the carrier as usual (Request-URI = the carrier's `host[:port]`) and sends them to the private socket, `private.ip:5060` (in the single-IP layout `private.ip:<edge.listen.udp>`). FreeSBC checks the Request-URI against `edge.carriers`, forwards the request to the carrier from its public address, and keeps the switch's address out of everything the carrier sees.

### Classification of switch requests

A switch-originated out-of-dialog request is classified by Request-URI or Route, never by registration state:

1. A Request-URI (or topmost remaining Route) that carries `fsbc` makes it a client request. An unknown or expired token gets 404.
2. A Request-URI `host[:port]` equal to an `edge.carriers` entry makes it a carrier request. Methods: REGISTER, INVITE, OPTIONS; any other method gets 405.
3. Anything else gets 404. FreeSBC is never an open relay for the switch, and there is no AoR fallback.

### Switch to carrier

- Proxied, not B2BUA. The Request-URI is never changed (a digest `uri=` covers it). 401/407 challenges and the retried request pass through untouched: the switch holds the account.
- Toward the carrier only FreeSBC's public Via and Record-Route appear, and the identity headers are masked: see [Topology hiding on public legs](#topology-hiding-on-public-legs).
- REGISTER: the Contact is rewritten to `sip:<user>@public.ip:<port>;fsbc=<token>` and restored on the response. The token is derived deterministically from the switch node and its original Contact, so the Contact the carrier holds stays the same across a FreeSBC restart. The binding table is in memory: after a restart an inbound call that uses the token is treated as a DID call (hash-user, Request-URI unchanged) until the switch's next REGISTER refresh restores the binding. The binding lives for the expiry the carrier granted in the 200; a 200 to `Expires: 0` removes it.
- INVITE failures: the switch sees only FreeSBC's relay, and for a silent carrier cannot tell it from a silent FreeSBC. FreeSBC's `invite failed` log line has the carrier's own answer (see [Troubleshooting](troubleshooting.md#a-call-never-connects)).
- INVITE: media is anchored on both legs and FreeSBC constructs both SDPs. PRACK, UPDATE and delayed offers are carried the same way; see [Reliable provisionals, UPDATE and delayed offers](#reliable-provisionals-update-and-delayed-offers).
- A carrier is resolved on the public side and the first address is used. The SRV and port rules, and the addresses a DNS answer may not name, are in [`edge.carriers`](config.md#edgecarriers).
- **Transport.** A carrier is UDP unless its `edge.carriers` entry says `transport: tcp` or `tls`. Toward a tcp or tls carrier FreeSBC opens the connection itself, reuses it for every request to that address and dials again when it is lost; the switch leg stays UDP.
- **TLS to a carrier** verifies the certificate against the configured host name (the SIP domain, RFC 5922; not an SRV target) and sends it as SNI. The minimum is TLS 1.2, and a verification failure refuses the call (the switch gets 503): there is no switch to turn verification off.
- **Contact and listeners.** An outbound connection is also how a tcp or tls carrier reaches FreeSBC when no matching `edge.listen` entry exists: requests the carrier sends on it (a BYE, a new INVITE) are handled like any other. Via then carries `;alias` (RFC 5923) and names the transport's default port, and a carrier REGISTER's Contact names that port, so the carrier must reuse the connection. With `edge.listen.tls` (or `tcp`) FreeSBC advertises that port, and the carrier may also connect to it.

### Carrier to switch

- Admitted only from a carrier source; anything else that is not a registered client is dropped silently. A carrier's resolved address counts only on that carrier's transport: a `tls` carrier is admitted only on a TLS connection, whether FreeSBC opened it or the carrier made it to `edge.listen.tls`, and its address over UDP is not a carrier source. `edge.carrier_sources` addresses match by IP on any public transport.
- Every carrier to switch request is sent to `<node IP>:<edge.switch_carrier_port>`, never to the client port.
- A Request-URI carrying an outbound-registration token goes to the node that registered, with the Request-URI restored to that node's original Contact (so Asterisk `line=yes` and FreeSWITCH `${sip_gateway}` identification work).
- With no token (the carrier addressed the DID) the request goes to a node chosen by the `hash-user` pool, Request-URI unchanged. An unknown or expired token, or one whose node a reload removed from `edge.switch`, is treated as no token.
- FreeSBC adds `X-FreeSBC-Carrier: <name>`. A request from a `carrier_sources` address that matches no entry by address gets `X-FreeSBC-Carrier: unknown`.

## Topology hiding on public legs

What a public party, client or carrier, never sees:

- the switch's Via headers (it gets FreeSBC's public Via only; the switch gets its own Vias back on every response), `private.ip`, and `received=` for the private side;
- a switch or `private.ip` host in From, To, P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID, Diversion, History-Info, Referred-By, Refer-To, Call-Info, Alert-Info and Error-Info: the host becomes `public.ip` (user, parameters and tags stay), and the switch sees its original From and To in every response and in the in-dialog requests the party sends back;
- the switch's Contact, on any request or response (FreeSBC's public address replaces it; a response to a client's REGISTER carries none, except the client's own in the 2xx to a REGISTER that had one);
- Record-Route and Route entries of the private side.

On a client leg only, every header outside an allowlist is also dropped, toward the client only (a client's own User-Agent or `X-` headers still reach the switch): Server, User-Agent, Warning, Organization, every `X-` header, every `P-` header except P-Asserted-Identity and P-Preferred-Identity, and Path, Service-Route and P-Associated-URI on a REGISTER 200. A carrier leg keeps the switch's other headers, because carriers use `P-Charge-Info` and account headers.

## Calls that end for a missing ACK

FreeSBC watches the ACK of every initial INVITE's 2xx. When the ACK does not
return, the callee gives up after 64·T1 (32 s) and BYEs a call that never
really started; FreeSBC reports it as `reason=ack_timeout` in the `call ended`
line (`terminated_by=callee` when the callee's BYE came first, `proxy` when
FreeSBC's own 32 s timer fired and BYEd both ends) and counts it in
`freesbc_edge_ack_missed_total{plane}`, where `plane` is the side whose ACK
was missing. It is not a normal hangup. The usual cause is that the ACK
cannot reach the address FreeSBC advertises in the 2xx Contact and
Record-Route: a firewall or NAT that drops or rewrites it, a UDP/TCP/TLS
mismatch, or an ALG. `plane="public"` means the endpoint's ACK did not reach
the public listener; `plane="private"` means the switch's ACK did not reach
`private.ip:5060`. FreeSBC logs a WARN with the address to check for the first
miss of each plane and at most once a minute after that, and the health
condition `ack_missed:<plane>` is raised at 3 misses within 10 minutes.
Re-INVITE ACKs are not watched. The symptom, the checks for each plane and the other ways a call drops are in [Troubleshooting](troubleshooting.md#a-call-connects-then-drops).

## Switch-side requirements

FreeSBC enforces an allowlist and rewrites addresses; the switch must be set up so that this is safe. Verified FreeSWITCH and Asterisk configurations that follow this list are in [`examples/switch/`](../examples/switch/README.md); this list stays normative.

- **Point every carrier gateway, endpoint and registration at FreeSBC as outbound proxy.**
  - FreeSWITCH, standard two-profile layout: the `internal` profile (5060, `auth-calls=true`) is the `edge.switch` port, for phones and browsers. The `external` profile (5080, `auth-calls=false`) is `edge.switch_carrier_port`; its gateways set `proxy=<carrier host[:port]>`, `outbound-proxy=<private.ip>:5060` and `register-proxy=<private.ip>:5060`. Without `register-proxy` the REGISTER goes straight to the carrier, around FreeSBC.
  - Asterisk: `outbound_proxy = sip:<private.ip>:5060\;lr` on the endpoint, aor and registration (in the single-IP layout the port is `edge.listen.udp`). `;lr` is required. The aor `contact` must equal the `edge.carriers` entry.
- **The `edge.carriers` entry must equal the host[:port] the switch puts in the Request-URI** (FreeSWITCH gateway `proxy`, Asterisk aor `contact`); that equality is what routes the request to a carrier.
- **Identify inbound carrier calls** by `X-FreeSBC-Carrier` (Asterisk `identify` with `match_header`, FreeSWITCH `${sip_h_X-FreeSBC-Carrier}`), by registration line (Asterisk `line=yes`, FreeSWITCH `${sip_gateway}`), or, on FreeSWITCH and only on the carrier port, by DID: only carrier calls arrive there. On Asterisk the DID is not an identity: it only chooses the destination in the dialplan of a call that is already identified. It must not identify an endpoint without `auth=` (`identify` with `match_request_uri`), because a client call to that DID would then skip digest authentication.
  - FreeSWITCH: for a registered line `destination_number` is the gateway's `extension` (by default its username), not `gw+<name>`; match `${sip_gateway}` instead.
  - Asterisk applies `identify` and `acl` to the source address and headers, not to the transport a request arrived on, so the 5060/5080 split alone does not separate clients from carriers. `X-FreeSBC-Carrier` can be trusted only because FreeSBC strips `X-FreeSBC-*` from public input and only `private.ip` reaches the switch. Put `header` first in `endpoint_identifier_order`, with no `ip` and no `anonymous`. The order sets precedence only: Asterisk appends every method missing from it to the end and still runs it, so it does not replace the next rule.
  - Asterisk's `line=` token changes on every Asterisk restart; the carrier must accept the new Contact.
- **Never identify or trust a request by FreeSBC's IP on the client port.** Client calls also arrive from `private.ip`. In Asterisk, no `identify match=<private.ip>` and no `identify` with `match_request_uri`, no `[anonymous]` or `[anonymous@<domain>]` endpoint, no `username` and no `auth_username` in the `identify_by` of an endpoint without `auth=` (the default has `username`, so set `identify_by=header`), no `ip` and no `anonymous` in `endpoint_identifier_order` and no `ip` in a client endpoint's `identify_by`. In FreeSWITCH, no inbound ACL for `private.ip` on the `internal` profile. Otherwise client calls bypass digest authentication.
  - Asterisk challenges only a request that it identifies as an endpoint with `auth=`, or as none. An endpoint without `auth=` must therefore be identified by `X-FreeSBC-Carrier` or the registration line and by nothing else: a client call has the same source address, and the caller writes the Request-URI, the `From` user and domain, the digest user name and the other headers. A client gets in by the Request-URI past an `identify` with `match_request_uri`, by a `From` user that names no account past an `identify match=<private.ip>` or `[anonymous]`, by the `From` domain past `[anonymous@<domain>]`, and by the endpoint's own name past `username` or `auth_username`. No `endpoint_identifier_order` prevents any of these, and `identify_by` limits only `username` and `auth_username`.
- **Take caller identity and the account to charge from the authenticated account, never from a header the client sent.** A registered user, an endpoint, an `accountcode` from the switch's own directory: that is the account the switch authenticated, and the only one whose identity, permission and bill are known. A client's `P-Asserted-Identity`, `P-Preferred-Identity`, `Remote-Party-ID`, `Diversion`, `History-Info`, `P-Charge-Info`, its `X-` account headers and its `From` user are all written by the caller and say nothing about who it is. FreeSBC forwards these headers from a client unchanged, because forwarding and redirect chains legitimately carry `Diversion` and `History-Info`. Ignore or clear them on the switch before routing: the FreeSWITCH and Asterisk examples show how.
- Only the carrier port may skip authentication, because FreeSBC delivers nothing else there. Restrict it to `private.ip` so no other LAN host reaches it: FreeSWITCH `apply-inbound-acl` on the `external` profile gates INVITE only (OPTIONS, INFO, REFER, MESSAGE and others from other hosts are still answered), and Asterisk needs `acl` on the carrier endpoints, so also firewall the carrier port in both cases.
- **Subscriptions, transfers and messages are the switch's to accept and route.** A client's SUBSCRIBE (MWI, BLF), REFER and MESSAGE reach the switch from `private.ip` on the client port like its calls, and the switch authenticates and routes them by its own policy (for REFER, including where a `Refer-To` may point). The switch sends its NOTIFYs back with the dialog's own tags, to the Contact FreeSBC gave it, and addresses an unsolicited NOTIFY or MESSAGE to a client by the `fsbc=` token in its Request-URI.
- **Generate a host-free Call-ID, or accept that the switch's own name leaves with every call.** FreeSBC forwards the Call-ID unchanged, host and all. FreeSWITCH and Asterisk with pjsip need no setting to get this right; Asterisk with the legacy chan_sip does leak, and no setting removes it.
  - FreeSWITCH: sofia's Call-ID is an opaque, host-free word, whatever `outbound-use-uuid-as-callid` says.
  - Asterisk 21 and later are pjsip-only, and a pjsip Call-ID is a bare random word with no host. The driver that leaks one is the legacy chan_sip: `build_callid_pvt` writes `<32 random hex>@<the peer's fromdomain, else the local address the switch uses toward it>` (`channels/chan_sip.c`), and that `@host` is a fixed part of the format, so `fromdomain` changes which name leaks rather than removing it. Upgrade off chan_sip (removed in Asterisk 21); nothing on the edge can take the host back out.
- **Give the switch the public name as its own domain, so the bodies it writes name FreeSBC and not the switch.** FreeSBC forwards a `message-summary`, `dialog-info`, pidf or sipfrag body, and the headers that carry it, exactly as the switch wrote it, because it cannot edit a body without becoming an endpoint of the dialog. A body naming `10.77.0.10`, the switch's hostname or a private FQDN hands the public party the address the edge exists to hide.
  - FreeSWITCH: the host in an MWI `Message-Account` is the domain the `voicemail` app was called with (the stock dialplan passes `${domain_name}`, that is `$${domain}`), and a sofia profile `domain` replaces it when one is set (`sofia_presence.c`). The host can therefore come from the user's directory domain or from the profile. Keep `$${domain}` at `public.ip` or the DNS name that points at it, as [`freesbc-vars.xml`](../examples/switch/freeswitch/freesbc-vars.xml) does, then capture an MWI NOTIFY (for example with sngrep) and confirm that `Message-Account` names FreeSBC's public name. A `dialog-info` body is `entity="sip:<user>@<host>"` for the entity the watcher subscribed to (`sip_subscriptions`), so a BLF key aimed at the public name keeps it there.
  - Asterisk: an MWI NOTIFY's `Message-Account` is built from that NOTIFY's own From URI, with the user replaced by the mailbox or the endpoint's `voicemail_extension` (`res_pjsip_mwi.c`), so the host in it is the endpoint's `from_domain`. Set `from_domain` to the public name: when it is unset the host falls back to an address of the switch's own, which leaks. A `dialog-info` body takes its domain from the subscription. Point `from_domain`, and the clients' BLF and hint targets, at the public name.
  - A MESSAGE body is whatever the sender or its application wrote. FreeSBC answers a MESSAGE body over 1300 bytes with 413 and relays a smaller one unread. That cap covers MESSAGE only: NOTIFY bodies (`message-summary`, `dialog-info`, pidf, sipfrag) have no size or content check and are relayed unchanged.
- **Switch-side address-based brute-force protection (fail2ban, IP bans) sees every client request as coming from `private.ip`** and would ban FreeSBC itself. Leave source banning to FreeSBC's shield.
- **Line selection and failover are the switch's job**: FreeSWITCH `bridge sofia/gateway/a/N|sofia/gateway/b/N`, Asterisk sequential `Dial` on `DIALSTATUS`. FreeSBC never retries a carrier request on another carrier.

### The private socket's ingress rule

This section is about a private socket of its own. In the single-IP layout there is no such socket and **the filter is not attached**: the one socket also receives public traffic on the same NIC, so an ingress-interface rule could not tell the sides apart (see [Single-IP host behind a 1:1 NAT](#single-ip-host-behind-a-11-nat)).

On Linux the private socket installs a BPF receive filter: a datagram is delivered only when it arrived on the interface that owns `private.ip` (the kernel reads `skb->dev->ifindex`), or on loopback for a switch co-located with FreeSBC. This closes the weak-host path where a datagram addressed to `private.ip` and sent into the public NIC reached the trusted socket with a spoofed switch source.

- **Switch traffic must arrive on the interface that owns `private.ip`, or over loopback.** A datagram that arrives on another device — a VRF (the kernel rewrites the device to the VRF master while the address stays on the slave), asymmetric routing, a tunnel whose interface does not own `private.ip`, or `private.ip` on a dummy device — is dropped silently and shows up only as upstream timeouts.
- **The interface is resolved once at startup.** Recreating the interface that owns `private.ip` (a new VLAN/bond/bridge ifindex) drops wire traffic until FreeSBC restarts.
- **The filter is Linux-only.** Elsewhere the private socket is unfiltered and strict `rp_filter=1` or a firewall rule dropping traffic to `private.ip` on the public interface remains the mitigation; loose `rp_filter=2` is not sufficient when the spoofed source is routable.

## Single-IP host behind a 1:1 NAT

The common cloud layout is a host with one address on its NIC, behind a provider's 1:1 NAT that forwards a set of UDP ports without translating them. FreeSBC runs there with one UDP SIP socket, `<host address>:<edge.listen.udp>` (5060 by default), for both sides. A second address for the switch side (the usual layout, a separate `private.ip`) remains supported and is the stronger one: its private socket has no NAT mapping and is trusted by the socket it reaches.

```yaml
public:
  ip: 203.0.113.7    # on the NAT, not on the NIC
  bind: 10.77.0.2    # the host's own address
private:
  ip: 10.77.0.2      # the same address
rtp: 10000-19999
edge:
  switch: [10.77.0.3:5080]
  listen:
    udp: 5060
```

The switch sends to `10.77.0.2:5060`, FreeSBC sends to carriers from the same socket, and the NAT makes that `203.0.113.7:5060`. The provider forwards udp/5060 and the `rtp` range to the host, unchanged. The port is `edge.listen.udp`: set it to `16060` and the socket is `10.77.0.2:16060`, the switch's outbound proxy follows it, and Via, Record-Route and Contact carry it on both sides. Do this when a SIP ALG on the path rewrites UDP 5060 ([Troubleshooting](troubleshooting.md#a-sip-alg-rewrites-sip-on-udp-5060)). The NAT must forward the new port unchanged. With `rtp: 10000-19999` the pair 16060-16061 is left out of the media range, so capacity is one pair lower.

**Validation.** `private.ip` may equal `public.bind` only when all of these hold; each failure is its own error:

- `public.ip` differs from `public.bind`. Port translation (`edge.advertise`) alone is not enough: that is also NAT mode, but the addresses would still be one.
- The shared address is a private or CGNAT address.
- `edge.listen.udp` is set; any port.
- `edge.advertise.udp` is unset or equal to `edge.listen.udp`: a translated udp port is refused.
- Every `edge.switch` address is private or CGNAT. A reload that adds one that is not fails (see [`edge.switch`](config.md#edgeswitch)).
- No `edge.carrier_sources` prefix and no literal-IP `edge.carriers` address covers an `edge.switch` address, nor, on a reload, the address of a node a reload removed until it is dropped. A carrier named by DNS cannot be checked at startup; an answer that names a switch address is refused at run time, also when a reload adds that address to `edge.switch` (see [`edge.carriers`](config.md#edgecarriers)).
- `rtp` holds at least two pairs.

**How the switch is told apart.** On this socket a datagram whose source IP is an `edge.switch` address, or that of a node a reload removed until it is dropped (see [`edge.switch`](config.md#edgeswitch)), is the switch: it takes the private path and the arrival marker is stamped, as on a private socket. Any other source is public in full: banned-source check, rate token, malformed scan and admission, exactly as on any public listener. A tcp, tls, ws or wss listener on the same address and port stays public whatever the source IP, because only the UDP socket carries the rule. The switch's source IP is the only thing that distinguishes it; its port is not compared.

**Trust.** In this layout the switch is identified by source IP, a forged switch source reaching the shared udp socket takes the trusted path and skips the shield, and FreeSBC does not defend against this; ingress filtering is out of scope.

Further consequences of one address:

- **One range for both planes.** Each leg has its own RTP/RTCP pair, as with two addresses, and the direction of a packet follows the local port it arrives on, not its source. The public and private media pools bind the same address over the one `rtp` range, each taking a free pair from a random start and passing over a port the other holds. A call takes two pairs, so the range anchors half as many calls: the default `shield.max_sessions` is half the pair count, a larger value is a validation error, and overload gets the usual 503 + `Retry-After` before ports run out. The admin port-usage total is the range's pair count, counted once.
- **Private-plane media ports are reachable from the internet.** They sit on the forwarded range. The private leg latches strictly: it accepts only RTP (RTCP) datagrams whose source IP is the switch's signalled media IP (from any port, since a NAT may rewrite it) and drops everything else, including before the first packet, so an unrelated source cannot inject media; as with signaling, that is a source-IP check, which a forged source passes.
- **One socket in the listings.** `/api/status` lists a single udp listener with `shared: true` and `private: false`, the log line `edge proxy listening` carries `shared_socket=true`, and `freesbc_udp_socket_drops_total{socket="shared"}` names it. A HEP capture shows the shared address, not `public.ip`, as the local end of a message exchanged with the switch.
- **Records and routing.** FreeSBC tells the two sides apart by the advertised address: `private.ip` against `public.ip`, on the same port. A public Record-Route also carries the flag parameter `fsbc-rr`, and a response's Via is also matched by the branch FreeSBC sent, so a SIP ALG rewriting the advertised address does not break routing: see [troubleshooting](troubleshooting.md#a-sip-alg-rewrites-sip-on-udp-5060).

**FreeSWITCH.** The switch uses the shared socket (`private.ip:<edge.listen.udp>`) as its outbound proxy, on the carrier gateways' `outbound-proxy` and `register-proxy`:

```xml
<param name="outbound-proxy" value="10.77.0.2:5060"/>
<param name="register-proxy" value="10.77.0.2:5060"/>
```

and firewalls its own SIP port (`10.77.0.3:5080` above) to accept traffic from `10.77.0.2` only. The rest of [Switch-side requirements](#switch-side-requirements) applies with `private.ip` read as the shared address.

For an outbound carrier deployment on this layout, follow [the go-live checklist](single-ip-carrier.md).

## UDP socket buffers

FreeSBC asks the kernel for an 8 MiB receive buffer and a 1 MiB send buffer on every UDP SIP socket (public and private). The sizes are fixed, not configurable, and `rmem_default` need not be raised because the size is set explicitly. RTP sockets are not resized. The kernel caps the request at `net.core.rmem_max` and `net.core.wmem_max` (Linux) or `kern.ipc.maxsockbuf` (macOS), so raise them to at least 8 MiB and 1 MiB; only then is the receive request granted in full. Linux then allocates double the request (16 MiB of receive buffer per socket, the extra half for its own bookkeeping) and `getsockopt` reports that doubled figure. Leave out a key that is already larger, never lower a cap:

```sh
sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608
# persistent: /etc/sysctl.d/90-freesbc.conf
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
```

Apply it before FreeSBC starts: a running socket keeps the size it got. `freesbc check --deploy` notes each cap below the request (Linux, still exit 0), and `install.sh` prints the drop-in when the host needs it. If the grant falls short FreeSBC still starts and logs one warning per socket, `udp socket receive buffer below request; datagrams may drop under bursts` (or `... send buffer below request`), with the address, `requested` and `effective` bytes. A burst or a GC pause then overflows the socket and the kernel drops datagrams silently: see [SIP datagrams lost under bursts](troubleshooting.md#sip-datagrams-lost-under-bursts).

## Behind a reverse proxy on the same host

`edge.listen.ws` is for a TLS-terminating reverse proxy on the same host as FreeSBC (or for development). The browser connects to the proxy over `wss`, and the proxy opens a plain WebSocket to the `ws` port. Without help every browser would share the proxy's address for each per-source protection (the rate bucket, the 256-connection cap, bans, strikes, the REGISTER enumeration limit), so one misbehaving browser would take the others down with it.

FreeSBC handles this with no configuration key. A `ws` or `wss` connection whose source address is local (loopback, or an address assigned to an interface of this host) is a same-host proxy: no outside host can complete a TCP handshake from a local address. For such a connection FreeSBC reads `X-Forwarded-For` from the upgrade request. The client address is the rightmost entry that is not itself a local address (entries are `ip`, `ip:port`, `[v6]` or `[v6]:port`; several header lines are joined in order). An entry that is not an address (`unknown`, `_hidden`) ends the walk with no result: it is never skipped to reach an entry further left. That address is what the per-source protections count; from any other source the header is ignored. A local connection with no usable header (a script on the host, a proxy that sets none) is counted by its socket address; it is not refused.

What stays on the real proxy-to-FreeSBC `IP:port`, which is one per browser: the connection itself (sipgo's pool, the registration binding's source, dialog routes, the per-binding subscription cap, the HEP mirror, the Via `received` value) and the per-socket rate bucket of a registered client. `RemoteAddr` is not substituted, because `X-Forwarded-For` carries no port and two connections sharing one key would cross-deliver requests. A ban recorded against a forwarded client is an ordinary IP ban on every transport; its open connection is closed on its next read, and a new one is refused once the upgrade request names it. The proxy's own address is never struck or banned for what a forwarded client does. A request the proxy forwards that is not a WebSocket upgrade (a scanner's plain `GET`) is a failed connection and strikes the client it names; a local connection that names no client (no usable header, a request that never completes, a failed TLS handshake on `wss`) strikes nobody. A forwarded client address is never a carrier source: carrier classification stays on the real source.

Order at accept: a local `ws` or `wss` connection is bound before its upgrade is read only by the global connection cap and the 10 s handshake timeout. The ban check, the per-source connection cap and the new-connection rate token are then applied to the client address.

What the proxy must do:

- Set `X-Forwarded-For` to the client's address on the upgrade request. It must discard any client-supplied value, or at least never pass one through as the last entry: FreeSBC trusts the rightmost non-local entry, which is the one the proxy itself appended.
- Keep the `ws` port closed to everything but the proxy (firewall it), and forward the proxy's own port on a NAT instead: a remote host that reached the `ws` port would have no TLS.
- Pass WebSocket control frames through in both directions. FreeSBC pings every `ws` and `wss` connection every 30 s, and when a call to its client goes out, and closes it, dropping its registration bindings, when no pong arrives within 10 s ([design.md §7.1a](design.md#71a-stream-connections)). A proxy that relays the upgraded connection byte for byte, as Caddy's `reverse_proxy` and nginx do, carries the ping to the browser and its pong back, so a browser that vanished loses its binding within about 40 s. A proxy that answers pings itself, or drops them, makes the check end at the proxy: a vanished browser then keeps its binding until the proxy closes its side of the connection, or, for a proxy that drops pings and pongs, every connection is closed 10 s after its first ping.

A Caddy example (names and addresses are placeholders; `X-Forwarded-For` is set by `reverse_proxy` by default, and a client-supplied value is replaced unless `trusted_proxies` says otherwise):

```
sbc.example.com {
	reverse_proxy /sip 10.77.0.2:8080
}
```

with `edge.listen: {ws: 8080}` and `public.bind: 10.77.0.2`. The registration view (`/api/registrations`) shows each binding's `source` (the proxy's socket) and `client` (the reported address), and REGISTER and admission-drop log lines carry a `client` attribute when it differs from the socket IP. The offender and ban views and the ban log lines name the client address.

Accepted trade-off: any process on the host can connect to the `ws` port and name an arbitrary client address, and so charge strikes to it. A party that can run processes on the host can already do worse.

Not covered: a proxy on another host (all its clients share its one source address for every per-source limit, so one abusive client can ban or throttle the rest; there is no trusted-proxy key), PROXY protocol, the RFC 7239 `Forwarded` header, and tcp or tls connections.

## Multiple switches (`edge.switch`)

`edge.switch` with one entry is a single upstream. With more than one it is a pool: the proxy picks a node per user by rendezvous hashing, a pure function of the user and the set of node names.

```yaml
edge:
  switch: [10.77.0.10:5060, 10.77.0.11:5060]
```

Each node gets a score from the **lower-cased** SIP user part and the node's `IP:port`; the highest score picks the node and the rest in score order are the failover order. A user's REGISTER, its refresh, and the calls it places all start on the same node. For an inbound carrier call with no registration token the user is the Request-URI user (the DID).

Once a call is up, **the dialog record beats the hash**. A call that node 2 placed to a phone (the phone's user may hash to node 1) is carried by node 2, and the phone's ACK and BYE return to node 2 because that is what the dialog record says. A dialog never migrates between switches mid-call. An ACK, BYE or INFO from a phone or carrier whose dialog is not on record falls back to re-hashing the caller's identity, which lands on the same node the INVITE went to, and the switch answers honestly. From a public source this needs [admission](#admission-and-abuse-controls). A re-INVITE is the exception: it has to be re-anchored on the dialog's media, so without a record it is answered 481.

What the pool requires of the switch: a **shared registration database**. Registration digests are forwarded verbatim, so after a failover the new node re-challenges and the phone's answer is valid there too: one extra round trip, not a broken registration. The switches must also be interchangeable for calls: the proxy hashes to a switch, it does not choose a dialplan. A carrier registration and the calls delivered to it stay on the node that registered.

Failover is passive and transport-driven. A node that fails to accept the datagram (an unreachable route, a closed port that resets) is penalised for 30 s and retried only when no healthy alternative remains, never hard-blocked. On UDP a silent node is indistinguishable from a slow one, so a whole REGISTER attempt with zero responses is also penalised; the phone's own retry then skips that node. A node that leaves 3 REGISTER attempts in a row unanswered is not dialed for REGISTER at all for 30 s (then 1 m, then 5 m while it keeps failing); the phone gets `503` with `Retry-After: 30` from FreeSBC instead of waiting out the 32 s budget, and a pool still tries the other nodes first. After the window the next REGISTER is sent as a probe, and any response, a 401 included, closes the breaker. Watch `freesbc_edge_register_unanswered_total`, `freesbc_edge_register_breaker_rejects_total` and `/api/switch-nodes` (`cooling_down` while open). The breaker covers REGISTER only; INVITE keeps the 30 s reorder-only cooldown. Any final response, including a 401 challenge, is a real judgement and ends the attempt series; it is relayed, never retried on another node. The node set is hot; what a reload that adds or removes a node does is in [`edge.switch`](config.md#edgeswitch).

Change the pool with [`freesbc switch`](cli.md#freesbc-switch). A change of the node set or of the drained nodes carries the warning `switch_pool_rehash`: only the users of a removed or drained node, and those an added or undrained node takes over, move to another node.

```sh
freesbc switch list
freesbc switch add 10.77.0.11:5060
freesbc switch update --add-node 10.77.0.12:5060 --remove-node 10.77.0.10:5060   # swap a node in one reload
```

To take a node out for maintenance, drain it ([`edge.switch_drain`](config.md#edgeswitch_drain)). New requests go to the other nodes, and the calls it has keep every step they need, transfers included:

```sh
freesbc switch drain 10.77.0.11:5060 --apply
# wait until the switch has no calls left, then work on it
freesbc switch undrain 10.77.0.11:5060 --apply
```

Wait at least one registration interval too: a client moves with its next REGISTER, and calls to a client come from the node that has its registration. A drained node is tried only after every undrained one, also one that is cooling down, so it never comes first. If every undrained node is dead and silent, a drained node that is up gets little: an INVITE reaches it only after 32 s for each silent node before it, a SUBSCRIBE or MESSAGE not at all, and a REGISTER once the REGISTER breakers of the undrained nodes are open. The health status is `critical` then; `freesbc switch undrain` brings the node back at once.

At least one node must stay undrained, so the only node of a host cannot be drained: `freesbc switch drain` refuses it. Use [`freesbc drain on`](cli.md#freesbc-drain) before the work and `freesbc drain off` after it instead. Read first [what the drain refuses](install.md#restart-and-upgrade-on-one-node): new carrier calls, and also `OPTIONS` pings, on which a carrier may disable the trunk. Client calls are still admitted, so the node may never be free of calls, and once the switch is down, calls and registrations through it fail. Decide when to start with that in mind.

## RTCP and call quality in HOMER

FreeSBC mirrors SIP to HOMER ([`homer.md`](homer.md)) but does not report RTCP (HEP type 5): the switch sees the RTCP of every call in plain form, so a reporter there covers both legs.

**What reaches the switch.** FreeSBC anchors every stream and relays RTCP in both directions on the RTP+1 port of each leg. A browser (DTLS-SRTP) leg and an SDES-SRTP leg are decrypted from SRTCP before the switch leg and re-protected in the other direction, so the switch always receives plain RTCP. Compounds are relayed uninterpreted: no SSRC or report-block rewriting. The RTCP the switch reports comes from FreeSBC's `private.ip`, not from the public endpoint, and it is only as informative as the far end's own reports.

**Asterisk.** `res_hep` with `res_hep_rtcp` sends RTCP statistics to HOMER as HEP type 5. Set `uuid_type = call-id` in `hep.conf` so the RTCP correlates with the SIP mirrored from FreeSBC:

```ini
; hep.conf
[general]
enabled = yes
capture_address = 10.77.0.50:9060
uuid_type = call-id
```

Check the option names against the sample `hep.conf` of your Asterisk version.

**FreeSWITCH.** FreeSWITCH has no native HEP RTCP reporter. Run [heplify](https://github.com/sipcapture/heplify) on the switch host, on the interface facing FreeSBC (`any` also works, including in a container sharing the switch's network namespace). It reads the SDP in the private SIP and reports the RTCP on the announced ports, rtcp-mux or RTP+1, as HEP type 5 tagged with the Call-ID. FreeSWITCH sends no RTCP by default: turn it on per profile with the sofia parameter `rtcp-audio-interval-msec`, or per call with the `rtcp_audio_interval_msec` channel variable:

```xml
<!-- sofia profile -->
<param name="rtcp-audio-interval-msec" value="5000"/>
```

```
heplify -i <private-interface> -m SIPRTCP -hs 10.77.0.50:9060 -hi 42 -hn fs1
```

`-m SIPRTCP` (heplify's default mode) sends SIP and RTCP; `SIPRTP` reports the same RTCP. `-hi` and `-hn` name the node in HOMER; add `-nt tcp` if the collector takes HEP over TCP only. In SIPRTCP mode heplify's periodic stats may show `rtcp_fail` counts for rtcp-mux calls while the reports still arrive. The SIP heplify captures on the private side duplicates what FreeSBC already mirrors, so HOMER shows the private-side messages twice, once from each source.

Checked with FreeSWITCH 1.11.3, heplify 2.0.28 and HOMER 11: an SR from each end, in both directions, under the call's Call-ID, with rtcp-mux and with RTCP on RTP+1.

## Scope rule

FreeSBC does only what is necessary to make one switch on a private LAN safely reachable from the public internet. Anything the switch (FreeSWITCH or Asterisk) already does well, FreeSBC does not do. A feature is in scope only if it passes one of these:

1. Only the edge can see or do it: the public wire before rewrite, TLS/WSS/WebRTC termination, NAT and latching, topology hiding, media anchoring, public-side admission, or FreeSBC's own state (sockets, ports, bindings, bans, reloads).
2. The switch cannot do it well from behind the edge.

Everything else stays on the switch; FreeSBC's contribution is a documented switch-side example (see [`examples/switch/`](../examples/switch/README.md)), not a feature. Concrete examples that stay on the switch:

- Per-carrier and per-user concurrency and CPS limits: FreeSWITCH `limit`, `max-sessions`, `sessions-per-second`; Asterisk `GROUP()` / `GROUP_COUNT()`.
- Maximum call duration: FreeSWITCH `sched_hangup`; Asterisk `Dial` `L()` and `TIMEOUT(absolute)`.
- Toll-fraud protection: switch authentication plus dialplan rules.
- Call history and CDR: the switch's CDR and CEL.
- Call lifecycle events: the switch's event system.
- Config version history: the operator's VCS.
- Editing the config through the admin API: edit the file, run `freesbc check`, and the watcher reloads it. Like nginx, there is no write API.

## Non-goals

- Business routing, dial plans, least-cost routing and number transformation: the switch's job.
- Being a registrar in its own right, holding credentials, registering to carriers on its own, or terminating digest authentication: REGISTER is proxied to the switch, which owns users and credentials.
- A B2BUA: no leg-splitting, no Call-ID rewriting, no transcoding.
- SRV failover across targets, NAPTR, or carrier OPTIONS keep-alive of its own.
- RTCP reporting to HOMER: the switch does it, see [RTCP and call quality in HOMER](#rtcp-and-call-quality-in-homer).
- A kernel firewall integration, persistence, or clustering. State is in memory and lost on restart.
- PUBLISH, and any use of the proxy as a presence server: SUBSCRIBE is carried, but the presence logic stays on the switch.
- TURN and full ICE.

## SDES-SRTP on public legs

SDES (RFC 4568) keys SRTP with `a=crypto` lines carried in the SDP. FreeSBC can use it on the public leg of a call with a registered client (`edge.srtp`) or a carrier (the carrier's `srtp`). The default is `off`: `a=crypto` is ignored and the leg is plain RTP. A WebRTC leg (ws/wss) is always DTLS-SRTP and ignores `srtp`.

The public leg is SRTP/SRTCP on its usual media port pair; the switch leg is always plain `RTP/AVP`. FreeSBC decrypts what the public side sends and encrypts what it sends to it.

**Suites.** `AES_CM_128_HMAC_SHA1_80`, `AES_CM_128_HMAC_SHA1_32` and `AEAD_AES_128_GCM`. FreeSBC generates its own master keys with `crypto/rand`; keys are never copied across legs. An answer must select exactly one of the lines offered (by tag and suite), and its key is the peer's.

**Insecure transports.** The keys travel in the SDP, so SDES is used only where the signaling is encrypted. A client leg qualifies when the client registered over TLS or WSS, decided per call by that registration transport. A carrier qualifies when its `transport` is `tls`, which `check` enforces for a non-`off` `srtp`. `edge.allow_insecure_sdes: true` lifts the rule for both.

| Policy | Behavior |
|---|---|
| `off` | `a=crypto` lines are ignored and the answer is plain: an `RTP/SAVP` offer is answered `RTP/AVP`. |
| `optional` | FreeSBC offers `RTP/SAVP` with three lines (one per suite) to a public callee and accepts a plain `RTP/AVP` answer as plain. An `RTP/SAVP` offer is answered with SRTP and an `RTP/AVP` offer with plain RTP. An `RTP/SAVP` offer with no usable line is refused 488. On an insecure transport without `allow_insecure_sdes` the effective policy is `off`. |
| `required` | `RTP/SAVP` only. A plain offer is refused 488. If the callee answers our offer in plain RTP, the 2xx is ACKed and then BYEd and the other leg gets 488. On an insecure transport without `allow_insecure_sdes`, every offer and answer is refused 488: `required` is never silently downgraded. |

**Re-INVITE, UPDATE, PRACK and delayed offers** follow the same rules. The same `a=crypto` line again keeps the state (no re-key; the rollover counter and replay window are kept). A new key re-keys the leg in place, without changing ports or the latch. FreeSBC repeats its own key in its re-offers. An offer that would drop SRTP on an SRTP leg is refused 488 and the keys in force stay; the refusal is decided before anything is forwarded, and keys take effect only when the exchange does.

**Media.** There is no `a=rtcp-mux` on an SDES leg: RTCP stays on RTP+1. An SDES leg that does not yet have both keys drops packets in both directions (fail closed) rather than send or accept plaintext. A packet that fails authentication never latches the leg and never feeds the silence watchdog.

**The switch leg is plain RTP/AVP.** A switch offer or answer of `RTP/SAVP` (or `RTP/SAVPF`) is refused 488: an out-of-dialog offer with 488 to the switch (counted `media_failed`), an in-dialog re-offer with 488 and the call and keys unchanged, and an answer to our plain offer with the same ACK-then-BYE path as any unusable answer. Its `a=crypto` lines are never read, copied or logged.

**Keys are not logged.** The edge log handler and the sipgo logger rewrite `inline:<key>` to `inline:[redacted]` in every message and string attribute. Keys do not appear in admin output.

Known limitation: there is no automatic retry after a 488 to our `RTP/SAVP` offer under `optional`. An `RTP/SAVP` offer to a plain-only endpoint fails (RFC 3264), and the 488 is relayed as it is; set `srtp: off` for such a peer.

## What the media plane can and cannot protect

Read this before choosing FreeSBC for media confidentiality.

- **The public leg can be encrypted; the switch leg never is.** A client leg is DTLS-SRTP (ws/wss) or SDES-SRTP (a sips/TLS-registered client with `edge.srtp`), and a carrier leg can be SDES-SRTP (`transport: tls` plus the carrier's `srtp`). The leg toward the switch is always plain `RTP/AVP`. There is no ZRTP and no SRTP pass-through mode, so no call's media is ever protected end to end.
- **FreeSBC is a mandatory decryption point on every call with an encrypted leg.** It decrypts what a protected leg sends and encrypts what it sends back to that leg, and it holds the keys in memory while the call is up. A compromise of the FreeSBC host, or a tap on the private LAN between FreeSBC and the switch, yields every call in the clear.
- **The private leg has no in-band authentication.** A datagram is "the switch" when it reaches the private socket from an `edge.switch` address — an address test plus, on Linux, the interface test of [The private socket's ingress rule](#the-private-sockets-ingress-rule). A host that can put a datagram on that socket with a switch source IP is the switch, as far as FreeSBC is concerned.
- **`edge.allow_insecure_sdes` moves the keys onto plaintext signaling.** SDES keys travel in the SDP, so on a transport that is not TLS or WSS an on-path attacker reads them — and under `optional` can delete the `a=crypto` line to force plain RTP. Set it only where the signaling path is already protected another way (a VPN, a private link); it belongs in no public deployment.

If the private LAN is not trusted — a shared hosting VLAN, a colo cross-connect, a switch pool spanning sites — run the leg between FreeSBC and the switch over WireGuard or IPsec. The tunnel must then carry the whole private side: `private.ip` must be the tunnel interface's own address, because the Linux private-socket filter admits a datagram only when it arrives on the interface that owns `private.ip`, or on loopback (see [The private socket's ingress rule](#the-private-sockets-ingress-rule)), and every `edge.switch` entry must be a tunnel address of the switch, since `Server.readFilter` (`internal/edge/edge.go`) admits only those IPs. The interface is resolved once at startup, so taking the tunnel down and back up (`wg-quick down`/`up`) drops switch traffic until FreeSBC is restarted.

## Reliable provisionals, UPDATE and delayed offers

PRACK, UPDATE and an INVITE or re-INVITE without SDP work on client, switch and carrier legs, with the same guarantees as an ordinary INVITE: media anchored on SBC ports, every SDP built by FreeSBC, nothing of either side's SDP crossing.

- **`100rel`.** `Supported`, `Require`, `RSeq` and `RAck` pass unchanged, and `Allow` lists PRACK and UPDATE. FreeSBC never makes a provisional reliable itself. A PRACK is forwarded in the early or confirmed dialog its tags name; with no matching dialog it is answered 481.
- **UPDATE.** Without SDP (a session-timer refresh) it is forwarded and answered in either direction, early or confirmed. With SDP it is an offer, rebuilt like a re-INVITE's; its 2xx answer is rebuilt the same way and the media follows only a 2xx. A 488 or 491 from the far end leaves the session as it was. In an early dialog it works on the fork's media, and the later 18x and 2xx restate the answer it produced.
- **Glare.** An UPDATE offer is answered 491 by FreeSBC, and not forwarded, while another UPDATE or a re-INVITE offer is pending or an answer is owed (below); a re-INVITE is answered 491 while an UPDATE offer or an owed answer is pending. Crossing re-INVITEs are left to the endpoints.
- **Delayed offers.** An INVITE or re-INVITE without SDP is forwarded as it is. The offer is the callee's first SDP, in the 2xx or in a reliable 18x; FreeSBC relays it as its own offer and the caller's answer, in the ACK or the PRACK, as its own answer. No media is pointed or latched before the answer is applied.
- **Unreliable 18x with SDP in an offerless call is not an offer:** its body is removed before the 18x is relayed.
- **ACK bodies.** An ACK body is used only as the answer to an owed offer; any other ACK body is dropped. A retransmitted ACK (the first never reached the callee) is restated with the same answer. SDP in a response to a PRACK, UPDATE (other than the rebuilt answer to an UPDATE with SDP), INFO, NOTIFY or BYE is removed rather than relayed. An ACK cannot be refused: when the owed answer is missing, unparsable, without a common codec or renumbered, the ACK is forwarded without a body and both ends are sent a BYE.
- **Owed-answer backstop.** If the ACK that should carry the answer never arrives, the call is ended on both sides after 32 s.

## Known limitations

These are structural, not scheduled.

- **A forged flood can still starve a source with no proven socket.** The per-source rate limit has a bucket per IP and transport class (datagram, stream), and a live registration's exact socket or a resolved `edge.carriers` address gets its own floor, so a forged UDP flood naming a victim's IP does not lock out the victim's TLS or WebSocket connection or a registered phone refreshing from its binding's address. It does not help a source with no live binding (a first REGISTER, an expired binding, a NAT that rebinds to a new port), the IP-only `edge.carrier_sources` over UDP, or a forger that names the exact socket of a vouched UDP source (a carrier on its well-known port, a client with a fixed public port); those still share the drained bucket or floor, and a limit without `per_ip` is one global bucket. Use tcp or tls for carriers and clients that need to hold up under such a flood.
- **A rate limit is per source or shared, never both.** `shield.rate_limit` and `shield.carrier_rate_limit` default to `per_ip`: each source (an IPv4 address, an IPv6 source by its /64) has its own bucket and nothing caps their sum, so a distributed flood is many sources each within its limit. Without `per_ip` the limit is one bucket every source shares, with no vouched-source floor, so any one source can drain it for all. An aggregate ceiling on top of the per-source limit is not offered for the same reason: the floor covers only a live binding or an exact carrier address, so a drained ceiling would drop unvouched legitimate traffic such as a WebRTC agent's first REGISTER. To see a flood, alert on `freesbc_shield_drops_total`, `freesbc_shield_bans{kind}` and `freesbc_shield_ban_adds_rejected_total{kind}` (each ban table is capped at 65536 entries and refuses further bans when full).
- **A locked AoR can be abused (`shield.register_ban_aor`).** An attacker can lock a legitimate AoR by failing on purpose from many IPs. Its live bindings keep refreshing, but a new device, or a re-register after the binding expired, is silently dropped until the lock ends (`shield.ban`, default 1 h). A device with a stale password that keeps retrying locks its own AoR the same way. Set `shield.register_ban_aor: "off"` if this bites.
- **A client that fails the TLS handshake is struck, whatever the reason.** A failed handshake on `tls` or `wss` counts against `shield.admission_ban` like a prober's, so a phone or browser that does not trust the certificate (no root for a private CA, a name mismatch, an expired certificate) and keeps reconnecting bans its IP on every transport, and every other device behind that NAT with it: with the defaults, more than 50 failures in 5 minutes or more than 30 in an hour. The edge cannot tell such a client from a scanner. Replacing the pair on disk applies it within 10 minutes without a restart, though in-memory bans from earlier failed handshakes stay until `shield.ban` expires (or a restart clears them). Carrier sources and IPs holding a registration binding are exempt. Watch `freesbc_edge_stream_closed_total{reason="handshake"}` and the `connection` rows of `/api/shield/offenders` after a certificate change.
- **Media from an unvouched source starts late, and only RTP and RTCP are relayed.** On a public leg, an endpoint whose RTP comes from an address neither its SDP nor its SIP names (a NAT that maps media to another public IP) latches only after 3 consecutive RTP packets with one SSRC from one socket, so its first 40 ms or so of audio are dropped; its RTCP latches only from the IP its RTP latched to, so RTCP it sends before that, or with no RTP at all, is refused. A datagram on a media port that is not RTP (on the RTCP port, not RTCP) is dropped: STUN or empty NAT keep-alives, and ZRTP (RFC 6189) packets, so ZRTP between a client and the switch does not work through FreeSBC. On an RTP port it is counted in `freesbc_rtp_packets_rejected_total{plane}`; on an RTCP port only in the call's `RTCPRejected`, which the `call ended` line's `stats` shows and no metric exports. Such packets from the latched endpoint itself are counted without a WARN, and on a plain leg still refresh the silence watchdog for that side (so STUN or empty NAT keep-alives during hold keep the call alive); packets from any other source, or before the side has latched, do not. On an SDES leg the silence watchdog is refreshed only after SRTP authentication, so an SDES endpoint that sends only unauthenticated keep-alives on hold (no SRTP or SRTCP) is reclaimed after the timeout. A pair released at a call's end is not reused for 2 s while another pair is free. None of this is a config key.
- **A carrier's early media is not sent to a private, CGNAT or FreeSBC address.** Before a carrier's first packet latches the side, FreeSBC sends to the media address in the carrier's SDP only if it is not RFC 1918, IPv6 ULA, 100.64.0.0/10, loopback, link-local, or one of `public.ip`, `public.bind` and `private.ip`. A carrier that reaches the switch over a private interconnect and names a private media IP gets no ringback or announcement until it sends RTP first (its packet latches the side as usual, so a call that has audio both ways is unaffected). A registered client's early media always goes to its signalling IP at its SDP port, so a client whose media server is a different host than its signalling IP gets nothing before that host sends. The restriction is lifted only when `public.ip` is itself in a private class (a lab); it does not follow `public.bind`, so a 1:1 NAT host keeps it.
- **A public call must come from a registered transport address or a carrier source.** A device that calls without registering through FreeSBC, or that sends its INVITE from a different socket than its REGISTER (a NAT mapping that changed since the last refresh, a new WebSocket connection), is refused until it registers again from that address.
- **A call follows its client only through a registration of the same client.** That is the same AoR, the same REGISTER Call-ID and the same transport. A phone that registers again with a new Call-ID (one that restarted, or a browser page that was reloaded) or over another transport is not followed: requests for the call still go to where it was and are lost if it is gone. The Contact does not count, because two phones of one account can send the same one. A BYE that the switch sends before the phone has registered again is lost too. SIP.js keeps the Call-ID when it registers again after a reconnect.
- **The audio of a phone that changes its public IP moves with its registration.** Until the phone has registered from the new IP, its RTP from there is refused if the call has received RTP from the old one, so neither side hears the other. After that its audio works both ways without a re-INVITE, once the old stream has been silent for a second and the phone sends RTP. A phone that had sent audio from its old IP and only receives after the move gets none at the new one until it sends RTP or a re-INVITE moves its media address. This is for plain RTP and SDES; a browser's media follows ICE.
- **Topology hiding on public legs has two limits.** The digest realm in a 401/407 challenge passes verbatim, because the client's digest covers it: if the realm is the switch's IP address, the client sees it, so configure a domain name as the realm. A header value that names the switch outside a SIP URI (free text in `Subject` or a `Reason` text, an `X-` header's value on a carrier leg) is not rewritten.
- **Call-ID, and NOTIFY and MESSAGE bodies, pass through.** Any host or address the switch writes into them reaches the public party unchanged. The settings that decide those names are the switch's: see [Switch-side requirements](#switch-side-requirements).
- **A switch 3xx redirect is not usable by a client.** The Contact in a 3xx toward a client is FreeSBC's public address, and a 3xx to a REGISTER carries none, so a client cannot follow the redirect target the switch named.
- **A client cannot query its registrations.** A REGISTER without a Contact asks the registrar for the bindings of the AoR (RFC 3261 §10.2.1). It reaches the switch, but the 200 comes back without the list, which names `private.ip` and every device of the AoR, so a client may read the answer as "not registered". The binding is not affected.
- **The switch's own From and To are restored only when FreeSBC holds the record.** On the way to a public party the switch's host is rewritten to `public.ip`, and the party echoes that in its in-dialog requests. FreeSBC maps it back from the dialog or subscription record; a request that matches no record is forwarded as received, naming `public.ip`.
- **No failover across SRV targets inside FreeSBC.** A carrier name that resolves to several addresses uses the first; failover between carriers belongs to the switch. A DNS failure at startup is not fatal: FreeSBC logs it, retries, and keeps the last good answer when a refresh fails.
- **The REGISTER brute-force ban does not count everything.** A REGISTER the switch never answers is not counted: at the edge it is indistinguishable from a switch outage, and banning phones that keep retrying would prolong one. A source holding one valid credential can reset its count with a successful registration every few attempts. An attempt with a nonce FreeSBC did not relay to that source (a forged datagram, or a nonce learned elsewhere) is never counted, and after a FreeSBC restart nothing is counted until the switch challenges again. Guessing other accounts' passwords on the call path is closed by a check, not by counting: a source admitted as a registration may send an INVITE, MESSAGE or SUBSCRIBE carrying an `Authorization` or `Proxy-Authorization` only for a digest username that a live binding at its exact transport and IP:port has proved by registering, else the edge answers `403` itself and forwards nothing (`freesbc_edge_credential_mismatch_total{method}`, `freesbc_edge_invite_rejects_total{reason="credential_mismatch"}`; nobody is struck or banned). A client that registers with one credential and authenticates calls with another is refused. In-dialog requests are not checked. Credentials guessed against the switch from behind FreeSBC's private side are the switch's to police.
- **The carrier registration token is deterministic and can in principle be brute-forced.** It is derived from the switch node and its original Contact so that it survives a restart. An attacker who guessed a token could address a request to the registered Contact and so learn the switch's original Contact. This is accepted; keep carrier sources restricted and the switch's carrier port closed to everything else.
- **An answer that renumbers a payload type is refused (488).** RFC 3264 §6.1 says an answerer SHOULD reuse the offer's numbers; it does not require it. FreeSBC relays RTP without rewriting the payload-type byte, so an answer that moves an offered codec to a number the offer never gave it (`sdp.ErrRenumbered`) fails the call rather than being bridged.
- **A browser offer or answer without `a=rtcp-mux` is refused (488).** The WebRTC leg is a single ICE component carrying RTP and RTCP together, and RFC 5761 §5.1.1 lets an answer say `a=rtcp-mux` only when the offer did. Every current browser offers it.
- **A browser leg's media source is not the address it signalled from.** The WebRTC leg's destination is the pair the peer's ICE agent nominated, and a browser behind a symmetric NAT, on a TURN relay or over a VPN egress sends connectivity checks and takes its media at an address its SIP never used. A capture or flow log therefore shows media to and from an address that never registered, and a media-source-vs-SIP-source heuristic flags a healthy call; the divergence is normal. What gates the relay is the DTLS fingerprint, not the source address: both directions drop every packet until the peer's certificate matches the signalled `a=fingerprint`. Anyone who holds the ICE pwd, or can observe the browser's checks on the media path and replay one from another address, cannot read or inject media, but can take it away from the browser: FreeSBC's lite ICE agent switches the selected pair on such a nominating request without a priority check, and outbound media follows the current pair. On an established call, a browser that keeps nominating its pair moves it back with its next check, so audio is one-way only while the requests keep coming; a browser that does not stays one-way until ICE fails, which ends the call with `ice_failed`. Before establishment, the party can stall the DTLS handshake or fail it on the fingerprint check, and the call ends ([design §8.7](design.md)).
- **`a=fmtp` carries only allowlisted parameters.** Codec parameters cross legs re-rendered from a per-codec allowlist (opus, telephone-event events, and a few others); anything else in an fmtp line is dropped, so the far side uses the codec's defaults for it.
- **One media session per call.** Dialogs are identified by Call-ID and both tags, and each early dialog of a forking far end gets its own answer; the anchored media follows the fork that answered last and, once one sends a 2xx, that fork. A 2xx from a second fork after that is ACKed and BYEd rather than relayed: two confirmed dialogs would need two sessions, a B2BUA's problem.
- **Switches are UDP at literal addresses.** One or a pool, with per-user hashing and passive failover between pool members, but no SRV, no TCP/TLS toward the switch, and no failover to a switch outside the pool. Carriers may use UDP, TCP or TLS.
- **IPv6 is not tested end to end**, though the code paths are address-family agnostic and unit tests cover IPv6 address handling.
- **PRACK with SDP is accepted only as the answer to a pending offer.** A PRACK that carries SDP when no offer of a reliable 18x is owed on its fork is refused 488, and so is one that arrives after the 2xx confirmed the dialog (the answer can still come in the ACK). An offer in a PRACK is not supported; use UPDATE.
- **SUBSCRIBE is bound to a registration.** A SUBSCRIBE (RFC 6665) from a registered client goes to the switch node hashed from the subscriber, with FreeSBC's own Contact and a Record-Route (the pair toward the switch, the public entry alone in the 2xx to the subscriber), so its NOTIFYs come back through the proxy; a SUBSCRIBE from the switch is delivered to the client its `fsbc=` token names (unknown token 404, a carrier destination 405). Without an `Event` header it is refused 489. FreeSBC keeps one small record per subscription and routes a NOTIFY or a refresh only when its Call-ID and both tags match a record, from either plane; a public NOTIFY, REFER or MESSAGE that names no dialog or subscription is answered 481 and never reaches the switch. A record is bound to the registration it was made under and ends with it (un-REGISTER, WebSocket close, expiry), on a terminated NOTIFY, on a 481, on any non-2xx final to the first SUBSCRIBE, or at its own deadline (the granted `Expires` plus 32 s; an hour if none was given). A NOTIFY or SUBSCRIBE that carries a subscription's tags from the wrong side (a client NOTIFYing its own subscription, the switch refreshing it) matches nothing and is answered 481. A binding removed while its SUBSCRIBE is being set up ends the record, and the requester gets 480 (public) or 404 (switch). Requests toward a client follow its NAT: a public subscriber's later requests update where its NOTIFYs go, and a switch-initiated subscription resolves the client's binding at send time. A 2xx that cannot confirm its record is still relayed (Debug log only). There are at most 32 records per registration and 20000 in all; a SUBSCRIBE over either cap gets 503 with `Retry-After: 30` before anything is forwarded, logged at WARN at most once per 30 s per cap. MWI (`message-summary`) and BLF (`dialog`) work end to end when the switch accepts the subscription. Behind one NAT or WebSocket source shared by several registrations, the per-registration cap is charged to the binding whose user equals the From user, else any live binding at that source (the one registered last when there are several), so it can be charged to another user's binding.
- **REFER is in-dialog only and is not interpreted.** It is forwarded unchanged, so `Refer-To`, `Referred-By` and `Replaces` reach the other end as written; the transfer target's call is that endpoint's own INVITE, admitted like any other, and the sipfrag NOTIFYs ride the call's dialog. A REFER with no To tag or no matching dialog is answered 481. A REFER on a carrier dialog is declined 603 and never forwarded, because its `Refer-To` would name an address behind the topology hiding; transfers on carrier calls stay on the switch. The switch must route a `Refer-To` target by its own policy: FreeSBC neither rewrites nor vets it.
- **MESSAGE (RFC 3428) is proxied with its body untouched, up to 1300 bytes.** A larger body (or `Content-Length`) is answered 413, so a registered client cannot push large payloads at the switch; the check follows admission, so an unregistered source still gets silence. A MESSAGE from the switch with no To tag is delivered to the client its token names (unknown token 404). A `Content-Length` longer than the body makes the message unparsable and it is dropped silently; a shorter one truncates the body to the declared length, which is what the cap sees. A Contact in a response (a 3xx) is rewritten to FreeSBC's side, out of dialog and in a call. Delivery of a public MESSAGE to another user is the switch's routing, as for any request from that user.
- **NOTIFY is proxied.** A NOTIFY on a subscription FreeSBC carried is forwarded along it; an in-dialog NOTIFY in either direction is forwarded whatever its `Event`, and the switch's in-dialog NOTIFY (BroadSoft `talk`/`hold`) reaches the client even on an early dialog, routed by the `fsbc=` token in its Request-URI. An out-of-dialog NOTIFY (no To tag) from the switch is forwarded when its Request-URI carries the token of a binding FreeSBC holds; a token that names no live binding is answered 481, a carrier destination 405 and anything else 404. One from a client that names no subscription or dialog is answered 481. A NOTIFY from the switch whose tags match no dialog is not refused on that account: if its Call-ID names a dialog FreeSBC holds, it is forwarded to that dialog's client with its To header untouched, whatever its To and From tags (the newest such dialog when several share the Call-ID), and it is answered 481 only when no dialog with that Call-ID has a client side to send to. This is for FreeSWITCH's `uuid_phone_event` NOTIFY, whose To is copied from the `sip_full_to` channel variable and can carry another leg's tag; the first one per dialog is logged at WARN, later retries at Debug. It applies to NOTIFY from the switch only: BYE, INFO and ACK, and every NOTIFY from a client, still need tags that name the dialog.
- **SIP over UDP is sent above the RFC 3261 §18.1.1 size guidance.** A realistic switch INVITE plus the proxy's own headers clears 1300 bytes, and the RFC's remedy, switching to TCP, is not available when both the switch and the phone are UDP. FreeSBC raises the send ceiling to 8 KiB and relies on IP fragmentation, as production SIP elements do.
- **Stream connections are bounded by constants**, listed under [`edge.listen`](config.md#edgelisten). A phone that does not keep its flow alive with CRLF pings or REGISTER refreshes inside its NAT's TCP timeout loses it in the NAT and re-registers on a new connection, which replaces the binding. A binding made over a new connection with a different Call-ID than the old one (a phone that picks a new Call-ID per boot) coexists with the old one until that connection closes or the binding expires.
- **TCP and TLS are for registered clients only.** A call the switch places to such a client rides its registered connection; if the connection is gone the call fails 480 and nothing is dialed. Carriers have their own transport (`edge.carriers`), and the switch leg is always UDP. A request URI toward a TLS client carries `;transport=tls` rather than the `sips:` scheme, because a `sips:` URI would demand TLS on the switch leg too.

## Verification against a real FreeSWITCH

The suite includes an opt-in interop pass that runs against a live switch rather than a fake one, because the questions that decide whether this works in production are questions about sofia's behaviour. It is skipped unless `FREESBC_FS_INTEROP=1` is set:

```sh
FREESBC_FS_INTEROP=1 FREESBC_FS_ADDR=<fs-ip>:5060 FREESBC_FS_LOCAL=<this-host-ip> FREESBC_FS_USER=1000 FREESBC_FS_PASS=<password> go test ./internal/edge/ -run TestFreeSWITCH -v
```

It confirms that sofia accepts a proxied REGISTER and **preserves the `fsbc=` binding token** in the contact it stores (the whole inbound-call path depends on this), that a switch-originated call and its hangup both traverse the proxy, and that audio survives a round trip through the anchor into FreeSWITCH's `echo` application and back. The tests drive the switch through `/usr/local/freeswitch/bin/fs_cli`, so run them on the FreeSWITCH host.
