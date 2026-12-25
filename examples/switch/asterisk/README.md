# Asterisk (pjsip) behind FreeSBC

Minimal, copy-pasteable Asterisk configuration for the FreeSBC reference topology. [`docs/edge.md`](../../../docs/edge.md) ("Switch-side requirements") stays the normative list; these files illustrate it.

**Verified with** Asterisk 23.5.0 (`andrius/asterisk:latest`, aarch64, stock modules), end to end in Docker by [`test/run.sh`](test/run.sh):

- a client registers with digest through FreeSBC; its stored Contact keeps `;fsbc=<token>`; it calls `600` (Echo) and RTP flows both ways through the anchor; the switch calls the registered client;
- a carrier `REGISTER` (digest, `outbound_proxy`) succeeds; an outbound call to a carrier that digest-challenges the INVITE; `Dial` failover from `carrier-a` to `mobile` after a 503;
- inbound carrier calls identified by `X-FreeSBC-Carrier`, with the header visible in the dialplan (`PJSIP_HEADER(read,...)`), also by registration line (`line=yes`, a manual one-off run, not part of `test/run.sh`);
- a request to port 5080 from a LAN address other than `private.ip` is rejected by the endpoint `acl` (the switch answers a generic 401); an INVITE without credentials on 5060 is challenged; a client that sends `X-FreeSBC-Carrier` on the public side never reaches the switch with it (FreeSBC strips it);
- the per-user `GROUP_COUNT()` limit on the authenticated endpoint: a fourth concurrent call gets `Busy()`; a call whose `From` user differs from its digest user is refused at authentication and counted under nobody; a user-to-user call counts against the caller, another user's call is unaffected;
- a client's `Diversion`, `History-Info` and `P-Charge-Info` reach the switch and none of them reaches carrier-a;
- drain (`POST /api/drain`): carrier calls are refused `503` in both directions while an agent still gets and makes calls; a restart of FreeSBC leaves a stale Contact; `max_contacts=1` + `remove_existing=yes` replaces a Contact; qualify on carrier contacts, and the effect of OPTIONS `503` and `404` on it (below);
- an active/standby takeover ([`docs/two-node.md`](../../../docs/two-node.md)): the active host is killed during calls and `rtp_timeout` tears them down; the floating addresses move to the standby, FreeSBC starts there, the client registers again by itself and calls work in all four directions with no change on the switch.

**Not verified:** a failover manager or a cloud virtual IP for the takeover (the script moves the addresses), TCP/TLS/WS/WSS clients and carriers, WebRTC clients, SDES-SRTP, a switch pool, SUBSCRIBE/MWI/BLF, REFER, MESSAGE, PRACK/UPDATE against a peer that needs them, `qualify_frequency` on client contacts other than the stale-Contact case, the `Dial` `L()` / `TIMEOUT(absolute)` timers actually firing (the options are accepted; the 1 h limit was not waited out), DNS-named carriers (the test substitutes IP addresses for the two `edge.carriers` entries), `opus` (accepted in `allow=`, not exercised on a call), other Asterisk versions (the option names below are for Asterisk 20+).

The test uses other subnets (10.78.0.0/24 and 198.18.0.0/24) so it does not collide with a lab on the documented ones; it rewrites the addresses with `sed` and runs the files in this directory unchanged otherwise, except for three shortened timers (`rtp_timeout` 30 to 10 s, carrier `qualify_frequency` 30 to 5 s, and qualify turned on for client 1002 only).

## Files

| File | Install as | Content |
|---|---|---|
| [`pjsip.conf`](pjsip.conf) | `/etc/asterisk/pjsip.conf` | two UDP transports, client endpoints, two carriers (one registered, one identified by header for calls to a DID), each with one endpoint |
| [`extensions.conf`](extensions.conf) | `/etc/asterisk/extensions.conf` | client, outbound (failover between carriers, limits) and carrier contexts |
| [`acl.conf`](acl.conf) | `/etc/asterisk/acl.conf` | `freesbc-only`: the carrier endpoints accept only FreeSBC's `private.ip` |

## Reference topology

The addresses of `freesbc.example.yaml`: FreeSBC `public.ip` 203.0.113.7, `private.ip` 10.77.0.2; this switch 10.77.0.10 (ports 5060 and 5080). With an active/standby pair these are the floating addresses, and nothing on the switch changes.

```yaml
edge:
  switch: [10.77.0.10:5060]      # client port
  switch_carrier_port: 5080      # carrier port
  carriers:
    carrier-a: sip.carrier-a.com          # = aor contact in pjsip.conf
    mobile:    198.51.100.10:16060        # = aor contact in pjsip.conf
```

Replace the passwords (`CHANGE-ME-*`), the carrier names and the account (`acct`). Carrier and client users are examples.

## Rule to snippet

| `docs/edge.md` rule | Where |
|---|---|
| Carrier requests arrive on `switch_carrier_port`, clients on the switch port | `[transport-clients]` 10.77.0.10:5060, `[transport-carrier]` 10.77.0.10:5080; each carrier object sets `transport=transport-carrier`, each client `transport=transport-clients` |
| Outbound proxy on every carrier object, with `;lr` | `outbound_proxy=sip:10.77.0.2:5060\;lr` on the carrier `endpoint`, `aor` and `registration` (the backslash keeps the semicolon from starting a comment) |
| The `edge.carriers` entry equals the Request-URI host[:port] | carrier `aor` `contact=sip:sip.carrier-a.com` / `sip:198.51.100.10:16060`; the `registration` `server_uri` uses the same host so the REGISTER also matches |
| Identify inbound carrier calls | `type=identify` with `match_header=X-FreeSBC-Carrier: /^carrier-a$/` (anchored, so `carrier-a2` does not match); alternative: `line=yes` + `endpoint=` on the registration (commented in `pjsip.conf`) |
| Never trust or identify by FreeSBC's IP on the client port | no `identify` with `match=` or `match_request_uri`, no `[anonymous]` or `[anonymous@<domain>]` endpoint, `identify_by=header` on the carrier endpoints, which have no `auth=`; besides, no `ip` and no `anonymous` in `endpoint_identifier_order=header,username,auth_username` |
| Take caller identity and the account to charge from the authenticated account, never from a header the client sent | see [Caller identity and the account to charge](#caller-identity-and-the-account-to-charge) |
| Only the carrier port may skip authentication, restricted to `private.ip` | the carrier endpoints have no `auth=` and carry `identify_by=header` and `acl=freesbc-only` (`acl.conf`); also firewall 5080 (below) |
| Subscriptions, transfers, messages are the switch's to accept | client endpoints are authenticated like calls (`allow_subscribe=yes`; MWI needs `mailboxes=`, BLF needs hints); REFER and MESSAGE follow the endpoint's context |
| Line selection and failover are the switch's job | `[outbound]` in `extensions.conf`: `carrier-a`, then `mobile` when `DIALSTATUS` is `CHANUNAVAIL` or `CONGESTION` |
| Multiple switches need a shared registration database | see [A switch pool](#a-switch-pool) |

### Why the carrier is identified by header, and why that is safe

Asterisk applies `identify` and `acl` to the source address and headers of a request, not to the transport it arrived on: a request on 5060 can be identified as the carrier endpoint, and one on 5080 as a client. The split into two ports therefore does not by itself separate the two kinds of traffic. What does:

- FreeSBC strips every `X-FreeSBC-*` header from public input and sets `X-FreeSBC-Carrier` only on carrier-to-switch requests (always to port 5080). A public client cannot make the switch see it.
- The carrier endpoints carry `acl=freesbc-only`: a request that matches the header from any other address is not identified (the log says "Not match Endpoint ACL", and it is answered 401).
- The `from-carrier` context can only ring local extensions (`[did]`): even a request that did get through could not dial out.
- Firewall the carrier port to FreeSBC as well, so no other host reaches it at all:

```sh
iptables -A INPUT -p udp --dport 5080 ! -s 10.77.0.2 -j DROP
```

`header` is first in `endpoint_identifier_order` so a carrier call whose caller ID user equals a client name (for example `1001`) is not matched by `username` and challenged. `ip` and `anonymous` are left out on purpose, but that does not turn them off: Asterisk appends every method missing from the order to the end and still runs it (`pjsip show identifiers` lists them all). What keeps client calls authenticated is that nothing a client sends identifies an endpoint without `auth=`:

- There is no `type=identify` with `match=`, so `ip` finds nothing. With one on private.ip, an INVITE whose `From` user names no account would skip digest. Neither is there one with `match_request_uri`: the caller writes the Request-URI, and on an endpoint without `auth=` a client call to that DID would skip digest. The DID only chooses the dialplan destination of a call already identified.
- There is no `[anonymous]` and no `[anonymous@<domain>]` endpoint, so `anonymous` finds nothing. The first takes any `From` that names no account, the second any such `From` with that domain.
- The carrier endpoints set `identify_by=header`. The default allows `username`, and a client that sends `mobile` or `carrier-a` as its `From` user would then be that carrier; `auth_username` does the same with the digest user name. The acl does not help, because client calls come from private.ip too. Every endpoint without `auth=` needs this setting.

The caller writes the whole `From` header and the Request-URI, so keep all three and keep `match_request_uri` off an endpoint without `auth=`. The order only limits the damage: with `ip` ahead of `username`, a `match=` on private.ip would take every client call, those with a valid account included.

The client endpoints set `identify_by=username`, which binds the `From` user to the account: the From user names the endpoint, and the digest that follows must match that endpoint's auth. An INVITE whose `From` user names no client, or another client, is answered `401` again and never reaches the dialplan (the switch logs `Failed to authenticate`). `identify_by` decides whether `username` and `auth_username` may identify the endpoint (the other methods do not read it), and `auth_username` is deliberately not allowed. With it, a From user that names no account (a PSTN number, say) would authenticate as the account in the `Authorization` header instead, and `CALLERID(num)` would then be whatever the caller wrote.

`line=yes` identification also works, under any order (Asterisk always tries the line first) and with `identify_by=header`, but the line token is the only secret, and a request with that token in its Request-URI is identified wherever it arrives. Use the header; keep `line=yes` only if you cannot match the header. The token changes when Asterisk restarts, so a carrier that allows one contact per account must accept the new one (the example carrier simulator uses `remove_existing=yes`).

An `unknown` value (a `carrier_sources` address matching no `edge.carriers` entry) matches no identify and is challenged like any unknown caller.

## Caller identity and the account to charge

Take both from the authenticated account, never from a header the client sent ([`docs/edge.md`](../../../docs/edge.md#switch-side-requirements)). Every name a client writes is the caller's to choose, except the `From` user, which identification and the digest bind to the account (above). What the shipped files do about it:

- **What `pjsip.conf` does with inbound identity.** The client endpoints carry no `callerid=` and `send_pai=no`, and `trust_id_inbound` stays at its default `no` ([res_pjsip documentation](https://docs.asterisk.org/Latest_API/API_Documentation/Module_Configuration/res_pjsip/)), at which Asterisk accepts no identity from a client's `P-Asserted-Identity`, `Remote-Party-ID` or `P-Preferred-Identity`. So the caller ID is the `From` user, bound to the account, and the `From` display name (`CALLERID(name)`), which is still free text. Do not set `trust_id_inbound=yes`: it takes the identity from the header instead.
- **`CALLERID(num)` and `${CHANNEL(endpoint)}` hold the same name here, but do not lean on that.** The per-user limit keys on `${CHANNEL(endpoint)}` so it still holds under a dialplan that overwrites `CALLERID(num)` for presentation, or for an endpoint identified another way. If a call should present a caller ID you can stand behind, set `CALLERID(num)` from the account in `[from-clients]`, before any `Dial`; toward a carrier, `send_pai=yes` on the carrier endpoint then sends a `P-Asserted-Identity` built from it (not set in the examples).
- **`Diversion` is the one identity header that would follow the call out.** An outbound INVITE is built from the channel, not copied from the incoming request, but `res_pjsip_diversion` turns an incoming `Diversion` into the channel's redirecting information, and an endpoint with the default `send_diversion=yes` then writes a `Diversion` of its own from it, with the switch's own address as host. `[from-clients]` therefore clears the inherited information with `Set(REDIRECTING(count)=0)`; a forward the switch sets up afterwards (`REDIRECTING(...)` in `[client-routes]`) still sends its own.
- **`History-Info` and `P-Charge-Info` do not cross.** Asterisk has no `P-Charge-Info` handling, and `send_history_info` is `no` by default (the header it builds when turned on names the outbound Request-URI, not anything the client sent). Do not read the client's copies for identity or for the account; read `${CHANNEL(endpoint)}`.
- **`Set(PJSIP_HEADER(remove,P-Charge-Info)=)`** keeps a header off the outbound side. It drops headers that were added to the channel (`add`, `update`) and takes a wildcard (`X-My*`). In a normal dialplan context it works on the caller's channel; a header on the callee's channel needs a `b()` predial handler.

## Restarts, outages and drain

What the switch sees when FreeSBC drains, restarts or is gone. The same settings serve one FreeSBC and an active/standby pair ([`docs/two-node.md`](../../../docs/two-node.md)). Observed with `test/run.sh`:

- **Drain.** A new carrier call gets `503`, which ends `Dial` with `DIALSTATUS=CONGESTION` at once, so `[outbound]` tries the next carrier (which goes through the same FreeSBC and is refused too). Agents still get and place calls.
- **Qualify and OPTIONS `503` from a draining FreeSBC.** Asterisk counts any answer, including `503` with `Retry-After`, as reachable: the contact stays `Avail`. Qualify therefore detects a dead or unreachable FreeSBC, not a drain.
- **FreeSBC gone.** `Dial` through it ends `CHANUNAVAIL` after 32 s, the pjsip INVITE timer, not the `Dial` timeout of 60. Once `qualify_frequency=30` / `qualify_timeout=3` on the carrier aors has marked the contact `Unavail`, `Dial` skips it at once.
- **Stale Contact.** After a restart or a takeover FreeSBC does not know the stored `fsbc=` token and answers `404`: `Dial` ends `CHANUNAVAIL` at once, and qualify leaves the contact `Avail`. The client's next registration replaces it.
- **One Contact per agent.** With `max_contacts=1` and `remove_existing=yes`, an agent that registers again from another address replaces its Contact: exactly one is left.
- **`rtp_timeout`.** With FreeSBC killed (`SIGKILL`, so no BYE is sent), Asterisk logs `Disconnecting channel ... for lack of audio RTP activity in N seconds` and hangs the channel up, about N seconds after the last RTP (checked with N=10; shipped 30); in a bridged call the leg that times out first can take the other with it, which then logs no such line. Media that never flows is torn down the same way, so keep `rtp_timeout` above the longest silence a far end can send (hold and `rtp_timeout_hold` were not exercised; `rtp_timeout_hold` is not set).

## Common notes

- **Transport to FreeSBC is UDP only**: `protocol=udp` on both transports, no TCP/TLS toward the switch.
- **Keep the `fsbc=` parameter.** The stored Contact of a client is `sip:1001@10.77.0.2:5060;transport=udp;fsbc=<token>`; pjsip stores it as is and uses it as the Request-URI of calls to the client. The same holds for the carrier side's `;line=` parameter. Do not enable anything that rewrites a registered Contact (`rewrite_contact=yes`).
- **The registrar must return an expiry.** The `aor` bounds are `default_expiration=300`, `minimum_expiration=60`, `maximum_expiration=3600`; the 200 OK carries `;expires=`. FreeSBC relays it, the carrier-side binding lives for the granted expiry.
- **NAT is FreeSBC's job.** FreeSBC anchors all media and rewrites Contact and SDP to `private.ip`, so on the switch: `direct_media=no`, `rewrite_contact=no`, `force_rport=no`, `rtp_symmetric=no`, `ice_support=no`, `media_encryption=no`, no `external_signaling_address`, `external_media_address` or `local_net` on the transports. Each would only matter if a public address were involved; none is. `media_address=10.77.0.10` only pins the advertised address on a multi-homed host. The switch sees the real client address in the proxy's `Via ... received=` only.
- **Plain RTP/AVP, also for WebRTC clients.** Do not set `webrtc=yes` or DTLS options on the endpoints: FreeSBC terminates ICE and DTLS-SRTP toward the browser and speaks plain RTP/AVP to the switch (the switch leg is never SRTP).
- **Codecs and DTMF.** `allow=ulaw,alaw,opus`, `dtmf_mode=rfc4733` (`telephone-event`).
- **Reliable provisionals, UPDATE, SUBSCRIBE/NOTIFY (MWI, BLF), REFER and MESSAGE are proxied**; the defaults (`100rel`, `timers`) are fine. The switch authenticates and routes them by its own policy. PUBLISH is answered 405 by FreeSBC.
- **No qualify on clients.** `qualify_frequency=0`: a client's reachability is its registration. An OPTIONS ping adds nothing over it, because a stale contact stays `Avail` (see [Restarts, outages and drain](#restarts-outages-and-drain)). Carrier aors do use qualify.
- **No address banning on the switch.** Every client request comes from `10.77.0.2`, so fail2ban on the security log or `acl` lockouts would ban FreeSBC itself. Leave bans to FreeSBC's `shield`.
- **From/To hosts.** Toward the carrier FreeSBC rewrites a From/To/P-Asserted-Identity host equal to `private.ip` or a switch IP to `public.ip`; set `from_domain=` on a carrier endpoint only if the carrier needs a specific domain.

## Policy FreeSBC deliberately does not do

These stay on the switch ([scope rule](../../../docs/edge.md#scope-rule)). `extensions.conf` carries working examples.

```asterisk
; per-user concurrency, in [from-clients], before the call is routed anywhere: the key is
; the endpoint Asterisk authenticated, and every call a client places passes here
exten => _X.,1,Set(GROUP(user)=${CHANNEL(endpoint)})
 same => n,GotoIf($[${GROUP_COUNT(${CHANNEL(endpoint)}@user)} > 3]?busy)
 same => n,Goto(client-routes,${EXTEN},1)
 same => n(busy),Busy()

; per-carrier concurrency and the maximum call duration, in [outbound]
exten => s,1,Set(GROUP(carrier)=carrier-a)
 same => n,Set(TIMEOUT(absolute)=3600)
 same => n,GotoIf($[${GROUP_COUNT(carrier-a@carrier)} > 30]?trynext)
 same => n,Dial(PJSIP/${ARG1}@${ARG2},60,L(3600000:60000:30000))
```

- **The per-user key is `${CHANNEL(endpoint)}`**, the PJSIP endpoint Asterisk authenticated, and the count is taken once, at the top of `[from-clients]`, before the `Goto` into `[client-routes]`. `[outbound]` alone would miss user-to-user calls and calls to `600`.
- **Over the limit** the call is refused `Busy()` (a `486`) in `[from-clients]`, before any `Dial`, so no leg and no FreeSBC media port is taken; the channel ends at once, so it holds no slot. The `NoOp` line logs the key and the count when you need to see why a call was refused (`Executing [600@from-clients:2] NoOp("PJSIP/1001-...", "user-limit endpoint=1001 callerid=1001 count=1")`).
- **Toll fraud.** Every client endpoint needs a strong password (digest auth is the only gate; FreeSBC holds no credentials). There is no anonymous or IP-trusted endpoint. `[from-clients]` routes only local extensions and 10-digit national numbers; everything else, in particular international and premium prefixes, falls into a catch-all `Hangup(21)` with a log line. `[from-carrier]` can only ring local extensions, so a stolen or forged carrier identity cannot place outbound calls. Keep the dialplan patterns narrow; a single `_X.` that reaches a carrier is the usual hole.
- **CDR/CEL.** Enable in `cdr.conf`/`cel.conf` as usual (`cdr_csv`, `cdr_adaptive_odbc`, `cdr_custom`). The caller's real address is not in the switch's view; the call's `Via ... received=` is. FreeSBC's own record of a call is the `call ended` log line and `freesbc_edge_calls_ended_total{reason}`.

## A switch pool

With more than one entry in `edge.switch` every node needs the same registrations: FreeSBC hashes a user to a node, and after a failover the next node re-challenges and must accept the same credentials and find the same AoR. Asterisk has no ready-made shared registrar: the options are pjsip realtime (`sorcery.conf` + `extconfig.conf` mapping `ps_endpoints`, `ps_auths`, `ps_aors`, `ps_contacts` to a shared database, `ps_contacts` being the shared registration table) or an external provisioning tool that writes identical endpoints and auth to every node. Realtime contacts across several writers has its own pitfalls (expiry, qualify, `max_contacts` races), and this example does not cover or test it. Carrier registrations and the calls delivered to them stay on the node that registered (the token names that node), so register each carrier from one node or give each node its own carrier account.

## Running the test

```sh
examples/switch/asterisk/test/run.sh
```

Needs Docker and Go. It builds FreeSBC for Linux, creates networks and containers named `ast108-*` (the switch, two hosts A and B for FreeSBC, two client simulators, two carrier simulators and a LAN intruder), runs the checks printed as `PASS`/`FAIL` (and `INFO` lines with the observed values), and removes everything. It takes about 4 minutes. `KEEP=1` leaves the containers for inspection.

The order: single-node checks with the floating addresses on A; drain (`POST /api/drain`); restart FreeSBC (stale Contacts); put long calls through A and kill the host; add both addresses to B, send gratuitous ARP, start FreeSBC (the script stands in for a failover manager, and prints the time from the loss of A to the first working call); wait for the client to register again and call in all four directions; register the same user from a second client; last, take the addresses away from B and see what `Dial` and qualify do with no FreeSBC.
