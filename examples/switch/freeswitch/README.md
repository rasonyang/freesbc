# FreeSWITCH behind FreeSBC

Minimal FreeSWITCH configuration for the reference topology. It illustrates the normative list in [`docs/edge.md`](../../../docs/edge.md#switch-side-requirements) ("Switch-side requirements"); if the two disagree, `docs/edge.md` wins.

| | Address | Role |
|---|---|---|
| FreeSBC public side | `203.0.113.7` | `public.ip` |
| FreeSBC private side | `10.77.0.2:5060/udp` | `private.ip`, the only socket the switch talks to |
| FreeSWITCH `internal` profile | `10.77.0.10:5060` | `edge.switch`: phones and browsers (auth required) |
| FreeSWITCH `external` profile | `10.77.0.10:5080` | `edge.switch_carrier_port`: carriers and carrier gateways |

These are the addresses of [`freesbc.example.yaml`](../../../freesbc.example.yaml). With an active/standby pair ([`docs/two-node.md`](../../../docs/two-node.md)) they are the floating addresses, and nothing on the switch changes. The carrier lines below use `203.0.113.60:5060` and `203.0.113.60:5061` as stand-ins; use your own. The matching FreeSBC side:

```yaml
edge:
  switch: [10.77.0.10:5060]
  switch_carrier_port: 5080
  carriers:
    carrier-a: 203.0.113.60:5060   # must equal gateway "proxy" in sip_profiles/external/carrier-a.xml
    carrier-b: 203.0.113.60:5061   # must equal gateway "proxy" in sip_profiles/external/carrier-b.xml
```

## Files

Paths are relative to the FreeSWITCH conf directory (`/etc/freeswitch`, `/usr/local/freeswitch/conf`, ...). They are written against the stock `vanilla` configuration of FreeSWITCH 1.10.

| File | Purpose |
|---|---|
| `freesbc-vars.xml` | Global variables: SIP domain, pinned `ext-*-ip`, default password, FreeSBC's `private.ip`. Included from `vars.xml`. |
| `autoload_configs/acl.conf.xml` | `freesbc_carrier` list: only FreeSBC (`10.77.0.2`) may use the carrier port. |
| `sip_profiles/internal.xml` | Client port 5060: digest auth, no trust, no NAT handling. |
| `sip_profiles/external.xml` | Carrier port 5080: ACL, own context, owns the gateways. |
| `sip_profiles/external/carrier-a.xml` | Registered carrier line `carrier-a`. |
| `sip_profiles/external/carrier-b.xml` | IP-authenticated carrier line `carrier-b` (failover). |
| `dialplan/carrier-in.xml` | Context for inbound carrier calls. |
| `dialplan/default/00_freesbc_outbound.xml` | Outbound routing with failover across carriers, for authenticated users. |
| `dialplan/default-early/00_freesbc_user_limit.xml` | Per-user concurrent-call limit (3), applied to every call an authenticated user originates. Included at the top of the stock `default` context. |

### Install

```sh
FS_CONF=/etc/freeswitch          # your conf directory
cd examples/switch/freeswitch

cp freesbc-vars.xml                          $FS_CONF/
cp autoload_configs/acl.conf.xml             $FS_CONF/autoload_configs/
cp sip_profiles/internal.xml sip_profiles/external.xml  $FS_CONF/sip_profiles/
cp sip_profiles/external/*.xml               $FS_CONF/sip_profiles/external/
cp dialplan/carrier-in.xml                   $FS_CONF/dialplan/
cp dialplan/default/00_freesbc_outbound.xml  $FS_CONF/dialplan/default/
mkdir -p $FS_CONF/dialplan/default-early
cp dialplan/default-early/*.xml              $FS_CONF/dialplan/default-early/

# The per-user limit must run before Local_Extension and every other extension, and the
# stock default.xml includes default/*.xml only after them: add one include as the first
# line of the "default" context.
grep -q 'default-early' $FS_CONF/dialplan/default.xml ||
  sed -i 's#^  <context name="default">#&\n    <X-PRE-PROCESS cmd="include" data="default-early/*.xml"/>#' $FS_CONF/dialplan/default.xml
grep -c 'default-early' $FS_CONF/dialplan/default.xml   # must print 1, else add the line by hand

# Stock files to remove: IPv6 profiles listen on the same ports with the stock ACLs;
# 01_example.com.xml routes 7/10/11-digit numbers to a stock "default_gateway".
rm -f $FS_CONF/sip_profiles/*-ipv6.xml $FS_CONF/dialplan/default/01_example.com.xml

# Include the variables LAST in vars.xml, just before the closing </include>, so they override
# the stock ones (a later "set" wins):
sed -i 's#^</include>#  <X-PRE-PROCESS cmd="include" data="freesbc-vars.xml"/>\n</include>#' $FS_CONF/vars.xml
```

Edit before use: the addresses and `domain` in `freesbc-vars.xml` (including `freesbc_ip`, which the ACL and the gateways read), the `10.77.0.10` addresses in the profiles, the gateway usernames, passwords and `proxy` values, and the `default_password`. Then restart FreeSWITCH (profiles) or `reloadxml` and `reloadacl` (dialplan, ACL, gateways via `sofia profile external rescan`).

The stock `vars.xml` resolves `external_rtp_ip` and `external_sip_ip` through `stun.freeswitch.org` at startup. The later `set` in `freesbc-vars.xml` wins, but the lookups still run and, offline, cost about 5 s each with an `[ERR] stun-set failed` log line. Comment the two `stun-set` lines out of `vars.xml` to skip them.

## Rule by rule

### The client port trusts nothing

Every client REGISTER, INVITE, SUBSCRIBE and MESSAGE reaches the `internal` profile from FreeSBC (`10.77.0.2`). If anything on that profile trusts that address, every client call skips digest authentication (`docs/edge.md`: "Never identify or trust a request by FreeSBC's IP on the client port"). `sip_profiles/internal.xml` therefore has:

- `auth-calls=true`, `auth-subscriptions=true`, `inbound-reg-force-matching-username=true`.
- **No `apply-inbound-acl`.** The stock profile sets `apply-inbound-acl=domains`. The `domains` list is built from the directory: a user with a `cidr=` attribute, or a `cidr`/`10.77.0.2` node added to the list, makes that address a trusted source. `acl.conf.xml` keeps the `domains` list but nothing applies it. Do not add `cidr=` to directory users either.
- No `apply-register-acl` either (same reason).
- `challenge-realm` and `force-register-domain` fixed to `$${domain}`, which `freesbc-vars.xml` sets to the name clients register with (`203.0.113.7` here, or the DNS name pointing at FreeSBC). The stock `domain` is the switch's own IP, which no client would use. Remove the `force-*` and `challenge-realm` lines if you host several domains.

Observed: an INVITE without credentials from `10.77.0.2` to `10.77.0.10:5060` is answered `407 Proxy Authentication Required`, and a REGISTER `401`. With a list containing `10.77.0.2` applied as `apply-inbound-acl`, the same INVITE gets `100 Trying` and goes straight to the dialplan (`480` for an absent callee), with no challenge.

### The carrier port is for FreeSBC only

`sip_profiles/external.xml` sets `auth-calls=false` (nothing else is delivered there) and `apply-inbound-acl=freesbc_carrier`; the list in `acl.conf.xml` allows `10.77.0.2/32` (FreeSBC) and denies the rest.

**The ACL is not enough on its own; also firewall port 5080.** Observed on FreeSWITCH 1.10.12 from a host that is not `10.77.0.2`:

| Request to `10.77.0.10:5080` | Answer |
|---|---|
| INVITE | `403 Forbidden` (the ACL) |
| REGISTER, SUBSCRIBE, PUBLISH | `405` |
| OPTIONS, INFO | `200 OK` |
| MESSAGE | `407` |
| NOTIFY | `481` |
| REFER | `202 Accepted` |

So only INVITE is ACL-gated. Let only FreeSBC reach the port, for example:

```sh
iptables -A INPUT -p udp --dport 5080 -s 10.77.0.2 -j ACCEPT     # FreeSBC
iptables -A INPUT -p udp --dport 5080 -j DROP
```

The external profile also has `disable-register=true`: nothing registers on it, carrier registrations are outbound.

### Carrier gateways

```xml
<gateway name="carrier-a">
  <param name="username" value="acct-a"/>
  <param name="password" value="CHANGE-ME"/>
  <param name="proxy" value="203.0.113.60:5060"/>            <!-- == edge.carriers entry -->
  <param name="outbound-proxy" value="10.77.0.2:5060"/>      <!-- INVITE (and in-dialog) go here -->
  <param name="register-proxy" value="10.77.0.2:5060"/>      <!-- REGISTER goes here -->
  <param name="register" value="true"/>
  <param name="expire-seconds" value="300"/>
</gateway>
```

What FreeSWITCH 1.10.12 puts on the wire, observed with `sofia global siptrace on`:

- **`outbound-proxy` alone does not route REGISTER.** With only `proxy` and `outbound-proxy`, the REGISTER went `10.77.0.10:5080 -> 203.0.113.60:5060` directly, around FreeSBC, exposing `10.77.0.10` to the carrier. `register-proxy=10.77.0.2:5060` is required for REGISTER. `outbound-proxy` is what sends the INVITEs through FreeSBC. **The gateway ping (`ping`) goes to `register-proxy`, never to `outbound-proxy`**: on a gateway with `register=false` and no `register-proxy` the OPTIONS goes straight to the carrier from the switch, around FreeSBC, is not answered (the switch is on a private LAN) and the gateway is marked DOWN for good (`Ping failed ... with code 408`, `Status DOWN (ping)`). So `carrier-b.xml` sets `register-proxy` although it does not register.
- **Request-URI of REGISTER and INVITE is `sip:<proxy>`**, taken verbatim from `proxy` with `;transport=udp` appended: `REGISTER sip:203.0.113.60:5060;transport=udp`. FreeSBC compares `host[:port]` only, so the parameter does not matter. Include the port in both `proxy` and the `edge.carriers` entry, or in neither.
- **`realm`, `from-domain`, `register-transport` are not needed.** With none set, From and To carry the proxy host (`<sip:acct-a@203.0.113.60:5060>`) and the digest realm is taken from the carrier's challenge.
- The REGISTER `Contact` is `sip:gw+carrier-a@10.77.0.10:5080;transport=udp;gw=carrier-a`. FreeSBC rewrites it toward the carrier to `sip:gw+carrier-a@203.0.113.7:5060;fsbc=<token>`, so the switch address never leaves the LAN.
- The registration shows in the FreeSBC log: `carrier registration carrier=carrier-a ... expires=300`.

`outbound-proxy` and `register-proxy` take `host:port` and are always UDP.

### Inbound carrier calls

FreeSBC delivers every carrier request to `10.77.0.10:5080`, so it lands in the `carrier-in` context (the `external` profile's `context`), which can only be reached from there. Three ways to tell which carrier it is, all shown in `dialplan/carrier-in.xml`:

1. **`${sip_h_X-FreeSBC-Carrier}`** is the `edge.carriers` name (`carrier-a`), or `unknown` for an `edge.carrier_sources` address that matches no entry. Works for both a registered line and a DID.
2. **The registration line.** A carrier call that uses the Contact the gateway registered is delivered with the Request-URI restored to `sip:gw+carrier-a@10.77.0.10:5080;transport=udp;gw=carrier-a`. sofia then sets `${sip_gateway}=carrier-a` and `${sip_req_user}=gw+carrier-a`. `destination_number` is the gateway `extension` param, which defaults to the **username** (`acct-a`), not `gw+carrier-a`; match `${sip_gateway}`.
3. **The DID.** A call addressed to the number (no token) arrives with the Request-URI unchanged (`sip:1555010001@203.0.113.7:5060`) and `destination_number` is the number.

`X-FreeSBC-Carrier` is added by FreeSBC on the private side and every `X-FreeSBC-*` header from the public side is stripped, so it can be trusted as long as only FreeSBC reaches the carrier port (see above).

### Outbound and failover

```xml
<action application="set" data="continue_on_fail=true"/>
<action application="bridge" data="sofia/gateway/carrier-a/$1|sofia/gateway/carrier-b/$1"/>
<action application="hangup" data="${originate_disposition}"/>
```

FreeSBC never retries on another carrier; the `|` does it: when `carrier-b` answers `503`, FreeSBC relays it and FreeSWITCH moves on to `carrier-a`.

`00_freesbc_outbound.xml` lives in the `default` context (reached only by authenticated users, whose `user_context` is `default`) and is named so it sorts before the stock `01_example.com.xml`. Its number pattern is an allowlist; narrow it to what you sell.

## Restarts, outages and drain

What the switch sees when FreeSBC drains, restarts or is gone, observed on FreeSWITCH 1.10.12. The same settings serve one FreeSBC and an active/standby pair ([`docs/two-node.md`](../../../docs/two-node.md)). [`test/run.sh`](test/run.sh) checks what is not marked "by hand":

- **Gateway ping with OPTIONS `503` (draining).** The gateway is marked `DOWN` on the first `503` (`Ping failed carrier-a with code 503 - count 1/0/1, state DOWN`). After `DELETE /api/drain` the next ping returns `200` and the gateway is `UP`, and a registered one `REGED` again, with no action on the switch. By hand: a registered gateway shows `State FAIL_WAIT`, `Status DOWN`, an IP-authenticated one `NOREG`, `Status DOWN (ping)`, and registered gateways still refresh their registration through the draining FreeSBC (drain does not touch REGISTER).
- **Gateway ping with FreeSBC gone.** The gateway goes `DOWN`, and `originate sofia/gateway/carrier-a/...` then returns `GATEWAY_DOWN` at once. By hand: no answer is a `408` after sofia's 32 s timeout, so `DOWN` came between 32 and 47 s after the stop (ping every 15 s); until then a bridge leg cost up to 32 s (`RECOVERY_ON_TIMER_EXPIRE`, sofia's INVITE timeout; 18 s when the network returned ICMP host-unreachable) before `continue_on_fail=true` moved on. No `leg_timeout` or `originate_timeout` is needed; they would only add a shorter limit that also cuts a legitimately ringing carrier.
- **OPTIONS `404` (unknown `fsbc=` token), stale Contact.** The `404` applies to registered Contacts, not to gateways. After FreeSBC restarts (empty binding table) the stored Contact of a user still carries the old token: an INVITE to the user (`user/1000@domain`, one Contact, no other to try) fails at once with `UNALLOCATED_NUMBER` (FreeSBC `404`), and keeps failing until the phone registers again; the call is not retried anywhere else. The profile does not ping registrations, so nothing removes the row before the client's next REGISTER or its `Expires`.
- **Registration OPTIONS ping (`all-reg-options-ping`, `unregister-on-options-fail`): not enabled, because it is unsafe here.** With both set (`ping-mean-interval=15`/`30`) the switch's OPTIONS to a stale Contact got `404` (`Ping to sip user '1000@...' failed with code 404`), the Contact went `Unreachable` and the next ping expired the registration (`Expire sip user ... due to options failure`) within about 45 s, after which calls failed with `USER_NOT_REGISTERED` until the client registered again. The expiry is by user: with the phone already registered under a new Contact, the switch still expired `1000` (the ping to the old one was in flight), so calls to a working agent failed. The cause was inferred from the log, not isolated. Leave both off. (By hand.)
- **One Contact per AoR.** `multiple-registrations=false`, set explicitly. A second REGISTER for `1000` with another Contact replaces the first.
- **Media timeout.** `rtp-timeout-sec=60`: a carrier call (two channels, `external` and `internal`) whose FreeSBC was killed is hung up with `MEDIA_TIMEOUT` (`Reason: SIP;cause=804`). FreeSBC's own watchdog (5 minutes) cannot help here, it is gone with the process. The default of the profiles here was 300; a held call keeps `rtp-hold-timeout-sec` (1800).
- **Drain and agents.** New carrier calls are refused; the switch still reaches a registered agent, and the agent's own calls are admitted.

## Common notes

- **UDP only toward FreeSBC.** `outbound-proxy`/`register-proxy` take no transport and both profiles bind UDP on a fixed port. Large INVITEs (WebRTC-sized SDP, many headers) go over UDP with IP fragmentation, so keep the path MTU clean between the switch and FreeSBC.
- **Keep the `fsbc=` parameter.** FreeSBC rewrites a client's Contact to `sip:<user>@10.77.0.2:5060;transport=udp;fsbc=<token>` and routes a call to the client by that token. sofia stores the Contact as it received it, parameter included (see `sofia status profile internal reg`). Do not use `NDLB-*` options or a custom `dial-string` that rebuilds or strips the Contact.
- **Return an expiry in the 200 OK.** sofia does (`Contact: ...;expires=120`), and FreeSBC keeps the binding for that value. Do not rewrite the registrar's reply.
- **No NAT handling on the switch.** FreeSBC anchors all media and rewrites Contact and SDP to `10.77.0.2`/its own ports. FreeSWITCH is on a flat LAN with FreeSBC, so:
  - no `apply-nat-acl` on either profile (stock `internal`: `nat.auto`, i.e. RFC1918 minus the local LAN: a FreeSBC on another private subnet would be treated as a NAT);
  - no `aggressive-nat-detection`, `NDLB-force-rport`, `NDLB-received-in-nat-reg-contact`, no `stun:` anywhere;
  - `ext-sip-ip` and `ext-rtp-ip` pinned to the switch's private address (`10.77.0.10`), not `public.ip` and not a STUN result. FreeSBC sends RTP to the address in the switch's SDP and latches the private leg strictly on that IP, so it must be the address the RTP is sent from; on a multi-homed switch set `rtp-ip`/`sip-ip` to the interface on the FreeSBC LAN.
- **Media is plain RTP/AVP on the switch leg**, also for WebRTC clients and for SDES-SRTP carriers; leave `rtp_secure_media` and DTLS off. Codecs are PCMU, PCMA, Opus and `telephone-event` (RFC 4733, payload type taken from the offerer): `inbound-codec-prefs`/`outbound-codec-prefs` list those. Opus needs `mod_opus` on the switch (loaded in the stock `vanilla` config).
- **`rtp-timer-name=soft`** is set because the minimal profiles drop it with the rest of the stock text. In the lab a FreeSWITCH profile without it sent a 440 Hz tone as 2 RTP packets per call instead of 50 per second, while echoed media was fine.
- **100rel/PRACK, UPDATE, SUBSCRIBE/NOTIFY, REFER, MESSAGE are carried** (see `docs/edge.md`); the switch authenticates and routes them by its own policy. The profile sets `auth-subscriptions=true`, as the stock one does. `enable-100rel` stays at the stock off (the stock profile warns about crashes with it). A REFER's `Refer-To` is routed by FreeSWITCH, not FreeSBC, so it follows the dialplan context of the user (restrict that context; see toll fraud). **PUBLISH is answered `405` by FreeSBC**; phones that PUBLISH presence get that, BLF via SUBSCRIBE/NOTIFY is unaffected.
- **A switch pool needs a shared registration database**: set `odbc-dsn` on the `internal` profile (and `core-db-dsn` for shared call state if you use it), identical directory and dialplan on every node, and a distinct carrier account or sub-account per node for outbound registrations (a carrier registration stays on the node that made it).

## Policy FreeSBC deliberately does not do

These stay on the switch ([scope rule](../../../docs/edge.md#scope-rule)).

**Per-user concurrent-call limit** (`dialplan/default-early/00_freesbc_user_limit.xml`, `mod_hash` is loaded in the stock config). One credential can be registered from several addresses, and every call it places anchors media on the edge, so bound it here:

```xml
<extension name="freesbc-user-limit" continue="true">
  <condition field="${sip_auth_username}" expression="^(.+)$">
    <action application="limit" data="hash user $1 3 !USER_BUSY"/>
  </condition>
</extension>
```

- **It sits at the top of the `default` context**, ahead of `Local_Extension`, so a call to another user, to a carrier, to a feature code and a call that is still ringing all pass it before any bridge. A file in `dialplan/default/` would be too late: the stock `default.xml` includes that directory after `Local_Extension`, and a user-to-user call would skip it. Carrier calls (`carrier-in`) and the carrier trunks do not pass it and are not counted.
- **The key is `${sip_auth_username}`**, the digest username the switch verified on the INVITE. `${sip_from_user}` and `${caller_id_number}` are chosen by the caller; `${username}` was `0000000000` and `${accountcode}` is set only by the stock directory users, nothing in this example sets it.
- **Over the limit** the call is refused `486 Busy Here` (`USER_BUSY`), which does not invite retries, before a leg or an edge media port exists. The slot is released when the channel hangs up.
- **Per-carrier limit**, in the outbound extension before the bridge: `<action application="limit" data="hash outbound carrier-a 30 !NORMAL_CIRCUIT_CONGESTION"/>`. With a limit of 1, a second concurrent call is refused (`limit_usage hash outbound carrier-a` shows 1; the second gets `NORMAL_CIRCUIT_CONGESTION`, recorded in the CDR).

**Whole-switch limits** in `autoload_configs/switch.conf.xml` (stock: 1000 and 30): `<param name="max-sessions" value="1000"/>` and `<param name="sessions-per-second" value="30"/>`. Keep FreeSBC's `shield.max_sessions` below the real media capacity, as `docs/edge.md` advises.

**Maximum call duration**, set before the bridge, hangs up both legs after an hour:

```xml
<action application="set" data="api_on_answer=sched_hangup +3600 ${uuid} ALLOTTED_TIMEOUT"/>
```

(with `+6` the call ended at 6 s with `ALLOTTED_TIMEOUT`). `execute_on_answer=sched_hangup +3600 ALLOTTED_TIMEOUT` does the same on a leg that executes dialplan applications.

**Caller identity and the account to charge come from the authenticated account, never from a header the client sent.** The switch verified a digest, so it knows the user: `${sip_auth_username}` (the key of the per-user limit above), that user's directory entry, and the `accountcode` the entry sets. Nothing in the INVITE is that account. The shipped `sip_profiles/internal.xml` sets no caller-ID policy, so `mod_sofia`'s defaults apply ([channel variables](https://developer.signalwire.com/freeswitch/reference/channel-variables/)); the table says where each value comes from and what it is good for:

| Read in the dialplan | Where it comes from | Use it for |
|---|---|---|
| `${caller_id_number}`, `${caller_id_name}` | the INVITE's From user and display name; a `Remote-Party-ID`, `P-Asserted-Identity` or `P-Preferred-Identity` the client sent replaces them (the caller profile `mod_sofia` builds at call arrival) | display only, never as the account |
| `${effective_caller_id_number}`, `${effective_caller_id_name}` | set by the dialplan; overrides what the next leg is presented with (before `bridge`) | the caller ID to present |
| `${sip_h_P-Charge-Info}` (and any header as `${sip_h_<header-name>}`) | the header of that name in the client's INVITE | nothing, unless it came from a carrier |
| `${accountcode}` | the channel's account code, from the directory entry or the dialplan | the account to bill |

So, before routing an authenticated client call, overwrite the caller ID from the account and clear the headers it could have set: the `sip_h_` variables are what `mod_sofia` puts into the next leg's request, so an uncleared one travels with the call. In the dialplan that is `<action application="set" data="effective_caller_id_number=${sip_auth_username}"/>` (and the same for `effective_caller_id_name`), followed by `<action application="unset" data="sip_h_P-Charge-Info"/>` for each header above (`unset` is a dialplan application, `mod_dptools`); overwriting a `sip_h_` variable with the account's own value does the same job. Set `${accountcode}` from the directory entry, not from a header. Put this in a dialplan extension of its own at the top of the `default` context, beside the per-user limit above, so it runs before any `bridge`.

**Toll-fraud protection.** Every public request reaches the switch from `10.77.0.2`, so the switch's own controls are the only barrier:

- Digest authentication on the client port (above), strong passwords: `default_password` is `1234` in the stock `vars.xml`, shared by users 1000-1019, and the stock dialplan sleeps 10 s while it is `1234`. `freesbc-vars.xml` sets it to a placeholder; set a real one, or delete the stock users and create your own with per-user random passwords.
- Never route `public`, `carrier-in` or an unauthenticated context to a gateway. `carrier-in` here can only `bridge` to a local user.
- Allowlist destinations in the outbound extension (the pattern in `00_freesbc_outbound.xml`), and gate it on the `toll_allow` directory variable (it requires `domestic`) for per-user permission. Remove the stock `01_example.com.xml` (7/10/11 digit and `011` international patterns).
- The `fs_cli`/event socket password must differ from every SIP password (and from FreeSBC's admin password). It is the `password` param of `autoload_configs/event_socket.conf.xml` (`ClueCon` in the stock config), and whoever holds it can originate calls and read every channel's variables ([event socket](https://developer.signalwire.com/freeswitch/integration/event-socket/)).
- A pcap holds credential material: a capture of the client port carries the `Authorization` digest response of every registration, which an attacker can work on offline, and the call contents. Keep captures out of world-readable paths, and prefer the HEP mirror, whose `hep.redact_auth` (default on) replaces the credential in the copy FreeSBC sends ([`docs/homer.md`](../../../docs/homer.md)).

**CDR.** `mod_cdr_csv` is loaded in the stock config and writes `log/cdr-csv/Master.csv`. Use `mod_xml_cdr` or `mod_cdr_pg_csv` for a database. FreeSBC's own record is the `call ended` log line and `freesbc_edge_calls_ended_total{reason}`.

## Verified with

FreeSWITCH `1.10.12-release-10222002881-a88d069d6f` (image `safarov/freeswitch:1.10.12`, linux/amd64 under emulation, stock `vanilla` config plus the files in this directory), end to end in Docker by [`test/run.sh`](test/run.sh). The script builds FreeSBC, uses a second FreeSWITCH as the phone and a third as the carrier (a registrar for `acct-a` on `203.0.113.60:5060`, a profile that answers `503` on `:5061`), prints `PASS`/`FAIL` and removes everything; `KEEP=1` keeps the containers. It checks:

- A client registers through FreeSBC with digest and calls `9196` (echo) with RTP both ways; a call placed with `originate user/1000@203.0.113.7` reaches the phone.
- The carrier gateway registers through FreeSBC; an outbound call reaches the carrier with `Via` and `Contact` showing `203.0.113.7`; failover `carrier-b` (503) then `carrier-a`.
- Inbound carrier calls reach `carrier-in` with the carrier visible, for a DID call (bridged on to the phone) and for a call to the registered Contact.
- From `10.77.0.99` (not `private.ip`), an INVITE to `10.77.0.10:5080` gets `403 Forbidden`; an INVITE and a REGISTER from `10.77.0.2` to `:5060` with no credentials are challenged.
- The per-user limit of 3: the fourth call is refused `486` and takes no slot, another user is still admitted, a `From` user that differs from the digest user is refused and counted under nobody, user-to-user calls count against the caller, and the slots are released on hangup.
- FreeSBC restarted, killed during a carrier call, and drained ([Restarts, outages and drain](#restarts-outages-and-drain)).

Run by hand: the non-INVITE answers on 5080, the per-carrier `limit`, `sched_hangup` and the CDR.

Not verified: other FreeSWITCH versions; a takeover to a standby (the Asterisk test does that); a pool of several switches; TLS/WebSocket/WebRTC clients and SDES carriers (FreeSBC converts them before the switch); real carriers; IPv6; the `iptables` rule; Opus; SUBSCRIBE/MESSAGE/REFER/PRACK/UPDATE from a client.
