# Troubleshooting

Run [`freesbc diag`](cli.md#freesbc-diag) first: it names every active health condition and shows the main counters. It needs no `admin` section and no password; `/metrics` needs both.

## A phone cannot register

The switch is the registrar: it checks the password, and FreeSBC relays its answer. Read the findings of `freesbc diag`, then the log (`journalctl -u freesbc`), then the counters in `diag` (`runtime.counters`; one that is zero is left out) and `freesbc bans`. A counter names no phone and strangers raise it too: read it again after the phone's next attempt.

| What FreeSBC shows | What it means | Look at |
|---|---|---|
| Warn `upstream REGISTER unanswered`; finding `switch_cooldown:<node>`, which comes and goes; `freesbc_edge_register_breaker_rejects_total` goes up | The REGISTER reached FreeSBC, but the switch answered nothing. The phone gets 503 or 504 | Whether the switch is up, listens on that address and port, and its firewall admits `private.ip` ([Switch-side requirements](edge.md#switch-side-requirements), [ingress rule](edge.md#the-private-sockets-ingress-rule)) |
| Info `registration rejected` with `status=` | The switch refused it. FreeSWITCH answers 403 to a wrong password and to an unknown account alike. If `freesbc_edge_register_auth_failures_total` goes up too, the phone had sent credentials | The password and the account, and the reason in the switch's log |
| No finding and no line, but `freesbc_edge_register_auth_failures_total` goes up | The phone sent credentials and the switch answered with 401 or 407 again, which is logged only at Debug. Asterisk does this for a wrong password and for an unknown account | The credentials in the phone against the account on the switch |
| Warn `shield banned source for repeated failures`, once, then silence. `freesbc bans` has the address (IPv6: its /64) | This address, perhaps another phone behind the same NAT, failed too often. What it sends is dropped until the ban ends (kind `udp_ip`: over UDP only) | `reason=register`: the credentials. `admission`: requests from an unregistered phone, such as OPTIONS keep-alives. `connection`: the TLS handshake, often a certificate the phone does not trust. Limits: [`shield`](config.md#shield) |
| Warn `public request dropped by admission`, once per address, with `reason=register_aor_locked` or `register_enumeration` | Too many failures for this account from all addresses, or 10 accounts refused from this address | [Admission and abuse controls](edge.md#admission-and-abuse-controls) |
| No line, but `freesbc_shield_drops_total{reason="rate"}` goes up | More arrives than `shield.rate_limit` allows, by default per address | How many phones share the address |
| Warn `admission drops: ...`, once a minute, with a `connection` count above zero. Scanners cause it too: `top=` is only the address with the most drops | On `tls`, `wss` or `ws`, a client reached FreeSBC and its TLS handshake or WebSocket upgrade failed, so no REGISTER was sent. Enough of these ban the address | The certificate: expired, another name, or a CA the phone does not trust. "A client that fails the TLS handshake is struck" in [Known limitations](edge.md#known-limitations) |
| Warn `registration binding not recorded` | The switch accepted, so the phone looks registered, but its calls are dropped. `reason=no_auth`: the switch asked for no password. `reason=auth_aor_mismatch`: the auth user is not the account's name | "A 2xx is not proof of a registration" in [Admission and abuse controls](edge.md#admission-and-abuse-controls) |

**None of these** usually means that nothing from the phone arrives here, but two cases look the same in `diag` and the log. With `admin` on, `/metrics` tells them apart:

- `freesbc_sip_requests_total{method="REGISTER"}` goes up (the switch's own REGISTERs to a carrier count too): the phone gets the challenge and never answers it, because it has no password. It usually shows 401, not a timeout.
- `freesbc_edge_stream_closed_total{reason="handshake"}` goes up (a port probe that sends nothing and a failed TLS connection to a carrier count too): the TLS or WebSocket connection fails, as above. There is no log line when another device at the same address is registered.

If nothing arrives, compare the server, port and transport set in the phone with `advertised` on the `edge proxy listening` line. Then check the way there: the DNS name, the NAT forwards that `freesbc check` prints, the security group and host firewall, and a [SIP ALG](#a-sip-alg-rewrites-sip-on-udp-5060). A capture while the phone tries settles it. That, like any test traffic, needs the yes of the person who runs the system.

## A call connects, then drops

Start from the `call ended` line (Info, one per confirmed call) and read two fields, `reason` and `terminated_by`:

```
call ended sip_call_id=... reason=ack_timeout terminated_by=proxy duration=32.1s webrtc=false carrier=false stats=... rtp_public_seed=192.168.1.50:40000 rtp_public_target=198.51.100.20:20004 rtp_public_port=20000 rtp_private_seed=10.77.0.10:30000 rtp_private_target=10.77.0.10:30000 rtp_private_port=30000
```

`reason` is also the label of `freesbc_edge_calls_ended_total{reason}`, so a dashboard shows the spread without reading logs. `duration` runs from the 2xx that confirmed the call. The labels are a fixed set, all exported from zero:

| `reason` | `terminated_by` | Meaning | Go to |
|---|---|---|---|
| `ack_timeout` | `callee` or `proxy` | The ACK to the initial 2xx never arrived | [Lost ACK](#lost-ack-reasonack_timeout) |
| `rtp_silence` | `proxy` | No genuine RTP or RTCP from one side for 5 minutes | [RTP silence](#rtp-silence-reasonrtp_silence) |
| `bye_caller`, `bye_callee` | `caller`, `callee` | A BYE from that side was accepted: a hangup, or that end's own timer | [A BYE you did not expect](#a-bye-you-did-not-expect-reasonbye_caller-or-bye_callee) |
| `bye_unanswered` | `proxy` | A BYE was relayed, the far side never answered it, FreeSBC ended the dialog and re-sent the BYE | [A BYE you did not expect](#a-bye-you-did-not-expect-reasonbye_caller-or-bye_callee) |
| `dtls_failure` | `proxy` | A WebRTC leg failed during establishment (ICE, DTLS or fingerprint) | `webrtc=true` on the line; see the `webrtc leg failed` WARN and `freesbc_webrtc_dtls_failure_total` |
| `ice_failed` | `proxy` | An established WebRTC call stopped answering ICE checks: the ICE agent went Disconnected after 10 s and Failed 25 s later (about 35 s) | `webrtc=true` on the line; the browser is gone or the media path is broken; FreeSBC BYEs both ends |
| `reinvite_refused`, `answer_unusable`, `answer_timeout` | `proxy` | The answer to a re-INVITE, UPDATE or delayed offer could not be anchored, or never came | [Reliable provisionals, UPDATE and delayed offers](edge.md#reliable-provisionals-update-and-delayed-offers) |
| `media_fault` | `proxy` | The media session closed for another reason (a relay goroutine panicked) | A bug: keep the log around the line and report it, [privately](https://github.com/rasonyang/freesbc/security/advisories/new) if someone outside may be able to cause it or you are not sure, otherwise with the [bug form](https://github.com/rasonyang/freesbc/issues/new?template=bug.yml) |
| `shutdown` | `proxy` | The process was stopping | Expected |

A call that never connected has no `call ended` line; it has an `invite failed` line instead ([A call never connects](#a-call-never-connects)), and `freesbc_edge_invite_rejects_total{reason}` counts the INVITEs FreeSBC refused itself.

### Lost ACK (`reason=ack_timeout`)

**Fingerprint.** Setup works, audio may flow, then the call ends about 32 s after the 2xx (64*T1, `duration=32.1s` or close), with the 200 OK retransmitted on the wire meanwhile. FreeSBC logs this at WARN for the first miss on each plane and at most once a minute after that:

```
2xx ACK never arrived; the far end is not reaching the advertised Contact/Record-Route address (NAT or firewall?) plane=public advertised=sip:203.0.113.7:5060 sip_call_id=... suppressed=0 interval=1m0s
```

`freesbc_edge_ack_missed_total{plane}` counts every miss, and `freesbc diag` reports `ack_missed:public` or `ack_missed:private` at 3 misses within 10 minutes. `terminated_by=callee` means the callee's BYE came first (it gave up on the ACK); `terminated_by=proxy` means FreeSBC's own 32 s timer fired and BYEd both ends. Only the ACK of an initial INVITE's 2xx is watched.

**Why it looks asymmetric.** Responses follow Via and `rport`, so the 18x and 2xx reach the endpoint even when nothing is forwarded to FreeSBC. The ACK and every other in-dialog request (BYE, re-INVITE, UPDATE) follow the Contact and Record-Route FreeSBC advertised. If the sender cannot reach that address, setup works and the dialog dies at 32 s.

**Which side.** `plane` says whose ACK is missing, and `advertised` is the address that must be reachable from there:

- `plane=public`: the endpoint (or carrier) did not reach the public listener at `advertised`. Check in this order:
  1. Behind 1:1 NAT (`public.bind` differs from `public.ip`), the router forwards every `edge.listen` port and the whole `rtp` range to `public.bind`, as the [1:1 NAT checklist](config.md#11-nat-checklist) that `freesbc check` prints says. A port that is not forwarded is the usual cause, and it hides well: registration and the INVITE can still work through a pinhole the client opened.
  2. The sender can reach `advertised` on the transport it signalled with. A firewall that drops that port, a UDP/TCP/TLS mismatch, or a SIP ALG that rewrites or drops the ACK all look the same; switch the ALG off on the router in front of either end.
  3. The advertised address is the one you meant. The `edge proxy listening` line shows `advertised=[...]` and `bind=[...]` side by side.
- `plane=private`: the switch's ACK did not reach `private.ip:5060`. Check that the switch sends in-dialog requests to the address FreeSBC advertised (in the single-IP layout, that its source IP is an `edge.switch` address: any other source is a public read and never takes the private path), and the private socket's ingress rule (a datagram that arrives on the wrong interface is dropped silently by the kernel; see [The private socket's ingress rule](edge.md#the-private-sockets-ingress-rule)).

To confirm on the wire, capture on the FreeSBC host (`tcpdump -ni any udp port 5060`). A 200 OK repeated at 0.5, 1, 2, 4 s with no ACK from that source is this failure.

### RTP silence (`reason=rtp_silence`)

**Fingerprint.** `reason=rtp_silence terminated_by=proxy`, with a `duration` that runs 5 to 6 minutes past the moment the audio stopped (the watchdog polls every quarter of its timeout). FreeSBC BYEs both ends.

**What the watchdog counts.** The timeout is 5 minutes and not a config key. Each direction has its own last-received time, and the call ends when the older of the two is past the timeout, so one side that stops sending is enough even while the other still talks. Two things refresh a direction's last-received time:

- A packet the first-packet latch accepted. On an SDES leg it must also authenticate; the browser's leg of a WebRTC call has no latch, and there an SRTP or SRTCP packet that authenticates refreshes it. An accepted RTCP packet refreshes it exactly like RTP (a receive-only side that sends RTCP receiver reports stays alive, as on hold), though RTCP packets are not counted in the RTP packet/byte metrics.
- On a plain leg, the switch side of a browser call included, a datagram that is not RTP (or not RTCP on the RTCP port) from the very source the latch already holds, such as a STUN binding indication or an empty NAT keep-alive during hold. It is still dropped, not relayed, and counted as `RTPRejected`/`RTCPRejected`, without a WARN.

Nothing else does: not such a datagram from any other source or before the side has latched, not a packet from a source that does not match the latch (both counted as `RTPRejected`/`RTCPRejected`; see the latch refusal below), and not an SRTP or SRTCP packet that fails authentication (counted as `SRTPRxDrops` on an SDES leg). On a browser call nothing refreshes it until the browser's DTLS fingerprint has been verified. So a held endpoint that sends neither RTP nor RTCP is reclaimed, unless it is on a plain leg and its keep-alives keep arriving from the latched source.

The usual causes:

- **One-way media from the start.** Media never latched because the endpoint sends RTP to an address other than the one FreeSBC advertised in the SDP (an RTP forward missing behind 1:1 NAT, a firewall, a NAT that rewrites the source). The `rtp` range must be reachable on `public.bind` for the endpoint and on `private.ip` for the switch.

  Read the `call ended` line, side by side (`stats` calls the public side `A` and the private side `B`): `RTPPacketsRx:0` means FreeSBC accepted nothing from that side. `rtp_*_seed` is the address the side's SDP named (always empty for a browser), `rtp_*_target` where FreeSBC sent its audio, and `rtp_*_port` the local port the side should have sent to. A target that equals the seed does not mean the side latched, because FreeSBC sends to the signalled address until it does. A client whose seed is a private address is normal: it is behind NAT, and FreeSBC sends to its SIP source address instead. While the call is up, `freesbc calls --json` shows the targets and ports.

  For the public side you need not wait for the call to end. When it should be sending (no hold, and a browser leg is up) and nothing was accepted for 10 s, the journal has one WARN per call, and `freesbc_edge_media_never_latched_total` counts it:

  ```
  no RTP accepted from the public side of a call that should have two-way media sip_call_id=... after=10s webrtc=false carrier=false rtp_public_seed=192.168.1.50:40000 rtp_public_target=198.51.100.20:40000 rtp_public_port=20000 rtp_rejected=0 srtp_rx_drops=0
  ```

  `rtp_rejected` above 0 means packets came and the latch refused them (below); `srtp_rx_drops` above 0 means an SDES leg's packets failed authentication (keys, below). Both at 0 usually means that nothing reached the port, but a browser's packets that fail SRTP authentication, oversize datagrams and one or two stray packets from an unknown address are not counted: capture on `rtp_public_port` to be sure.

  `freesbc diag` shows the same counter in `runtime.counters` once it is above zero. It counts all such calls since the process started, so only the WARN tells you which calls they were, and it does not mean that FreeSBC is at fault: often the client sent nothing, or its packets were lost on the way.
- **Hold with no RTP.** An endpoint that holds with `a=inactive` and sends nothing, or a switch that holds without music, leaves a silent direction. After 5 minutes the call is torn down. Keep packets flowing during hold (music on hold on the switch, or an endpoint that sends comfort noise).
- **Silence suppression with no comfort noise.** Disable it, or send CN.
- **A NAT mapping for the media pinhole that expired.** Raise the NAT's UDP timeout.
- **The latch refuses a live stream.** Media stops mid-call (for about a second when the refused source is vouched, longer otherwise) in one direction, `rx` stops advancing on that side while the far end keeps sending, and `RTPRejected` in the `call ended` stats and `freesbc_rtp_packets_rejected_total{plane}` grow at the packet rate (50 per second for a 20 ms codec). While it happens the journal carries, at most once a second per call and ten a second per plane, a WARN:

  ```
  media packets rejected by latch plane=public kind=rtp reason=latched latched=198.51.100.20:20004 latched_rank=exact source=198.51.100.20:20002 source_rank=signalled count=50
  ```

  `latched` is the source the relay is listening to and `source` the one it refuses; `plane=public` is the client or carrier side, `private` the switch. A latch moves to a better-ranked source (`any` < `signalled` < `exact`) at once, so look just before it for the INFO `media latch moved ... from=... to=... from_rank=signalled to_rank=exact fallback=false`: the stream the call started on was replaced by the exact address the SDP named (a few stray packets from that port were enough), and the live stream on another port of the same IP is refused. The refusal is bounded: once the latched source has been silent for 1 s, a vouched source (`signalled` or `exact`, never `any`) takes the latch back and the journal carries a second INFO with `fallback=true`; the counters then stop growing, at about 50 packets for a 20 ms codec. A stream that keeps being refused for longer is either still competing with a live latched source, or is `any`-ranked (a different IP from the SDP's), which never takes a latch by silence. `reason=source` means the IP itself is not accepted (strict mode: not the SDP address; on `kind=rtcp`, also an `any`-ranked RTCP source whose IP is not the one the RTP stream latched to). `reason=invalid` means the datagram is not RTP (or not RTCP on the RTCP port: shorter than a header, not version 2, or an RTCP packet type outside 192-223), from a source other than the latched one; it is dropped before the latch, and the same from the latched source itself (a STUN or empty keep-alive) is counted without a WARN. An `any`-ranked source takes an empty latch only after 3 RTP packets in a row with one SSRC; the packets before are dropped and counted nowhere, so an endpoint whose RTP comes from an address neither its SDP nor its SIP names loses its first 40 ms or so. Nothing is relayed from a refused source, so if neither ever takes the latch the silence watchdog ends the call after 5 minutes; the endpoint sending from the refused port is the one to fix (send RTP from the port its SDP announces, or re-INVITE).
- **SDES-SRTP keys that do not match.** Packets that fail authentication are dropped and do not count, so the call goes quiet and ends here. Look for the `SDES keys not applied` WARN and see [SDES-SRTP on public legs](edge.md#sdes-srtp-on-public-legs).

### A BYE you did not expect (`reason=bye_caller` or `bye_callee`)

FreeSBC relays a BYE; it originates one only for the reasons above. A `bye_*` ending that is not a person hanging up means an endpoint or the switch sent a BYE, most often because a timer on that side ran out. `terminated_by` is the side whose BYE FreeSBC accepted first.

- **Session timers (RFC 4028).** A side that negotiated a session interval must refresh it with a re-INVITE or UPDATE, and BYEs when the refresh fails. FreeSBC forwards both in either direction, so a call that ends at the negotiated interval (look at `duration`: 1800 s, or 90 to 120 s when someone configured it short) with a `bye_*` means the refresh did not complete. A refresh is an in-dialog request, so it fails for the reasons a lost ACK does: the advertised address is unreachable, or the client's NAT mapping expired. Look for a re-INVITE or UPDATE just before the BYE in a capture.
- **Switch limits.** The switch can hang up on its own: a maximum call duration, or a media timeout on the channel (see the checks below). These are independent of FreeSBC's 5-minute watchdog.
- **`bye_unanswered`.** FreeSBC relayed a BYE, the far side never replied (typically a client that vanished), and FreeSBC ended the dialog itself.

#### Checks on the switch

FreeSWITCH (`sofia global siptrace on` shows the traffic on the profile that faces FreeSBC):

- Session timers: the sofia profile's `enable-timer` and `minimum-session-expires`, and per channel `sip_enable_timer` and `sip_session_timeout`. As a test, set `enable-timer` to false; if the drop goes away, a refresh is not completing.
- Media timeouts: the profile's `rtp-timeout-sec` and `rtp-hold-timeout-sec`.
- NAT overrides: the profile must not replace the Contact and Record-Route FreeSBC gave it (for example `ext-sip-ip`); in-dialog requests must go back to FreeSBC at `private.ip:5060`.

Asterisk (`pjsip set logger on`, or `sip set debug on` for chan_sip):

- Session timers: on the PJSIP endpoint, `timers` (`yes`, `no`, `always`, `forced`), `timers_sess_expires` and `timers_min_se`; in chan_sip, `session-timers`, `session-expires`, `session-minse` and `session-refresher`. As a test set `timers=no`.
- Media timeouts: `rtp_timeout` and `rtp_timeout_hold` on the PJSIP endpoint (chan_sip: `rtptimeout`, `rtpholdtimeout`); a channel with no media for that long gets a BYE.
- `external_media_address` and `external_signaling_address` on the transport must not be set to an address that is not FreeSBC's: media and signaling are anchored on FreeSBC either way.

### Order of checks

1. `reason` and `terminated_by` on the `call ended` line, then the matching section.
2. `freesbc diag` for `ack_missed:*`.
3. For `ack_timeout` and `rtp_silence`, verify the forwards (`freesbc check` output) and the advertised address before touching any timer.
4. For a `bye_*` at a round number of seconds, look for a session timer or media timeout on the switch.

## A call never connects

Every admitted out-of-dialog INVITE that ends without a confirmed dialog or a 3xx writes one `invite failed` line (Info, Warn for a timeout) and, unless the caller hung up first, counts in `freesbc_edge_invite_failures_total{leg,direction,class}`:

```
invite failed sip_call_id=... direction=private->public leg=carrier carrier=alpha code=480 reason_phrase="Temporarily Unavailable" sip_reason="Q.850;cause=19" duration=2.4s source=far_end class=4xx
```

- `leg` is the far end the INVITE was sent to: `carrier` or `client` for a call from the switch, `switch` for a call from a carrier or a client. `carrier` is the `edge.carriers` name (`unknown` for a carrier source with no entry), empty for a client call. `direction` is `private->public` or `public->private`, as in the `proxying INVITE` line, and the counter's `direction` is `outbound` or `inbound` as in `freesbc_edge_carrier_requests_total`.
- `source=far_end`: the far end's own final, logged as it sent it (`code`, `reason_phrase`, and its `Reason` headers, joined by ", ", as `sip_reason`; both texts are cut at 256 bytes), even though the switch sees FreeSBC's relay of it. Class `4xx`, `5xx` or `6xx`. A 3xx is not a failure and a 2xx is a call.
- `source=edge`: FreeSBC refused it itself (`freesbc_edge_invite_rejects_total{reason}` has the cause: media, caps, drain, no target, `credential_mismatch`). Admission drops send nothing and have no line.
- `source=timeout`, Warn, class `timeout`: the far end sent no final response (the INVITE's budget ran out, or the transport failed). `code` is the 408 or 503 FreeSBC answered with. Look at the far end's reachability and at `freesbc_edge_invite_rejects_total{reason="timeout"|"upstream_failed"}`.
- `duration` runs from the INVITE being sent to the final; for a refusal before the INVITE was sent, from its arrival.
- `source=cancel` is Debug and uncounted: the caller's own CANCEL ended a ringing call. A 487 the far end sends without a CANCEL from the caller is an ordinary `far_end` failure.

A digest challenge is a far-end 4xx too: a switch that challenges every client INVITE with 407, or a carrier that challenges the switch with 401/407, writes an Info line and a `4xx` count for the challenge, and another for the retried INVITE only if that fails. Filter on `code` when counting real failures.

## A SIP ALG rewrites SIP on UDP 5060

A SIP ALG (application-layer gateway) in a NAT or firewall on the path edits SIP and SDP content on the port it watches, usually UDP 5060, and leaves other ports alone.

Symptoms, all on flows to or from UDP 5060 only:

- The public address in a Request-URI, the top Via of a response or the To header arrives replaced by an internal address of the NAT, so responses do not match their transactions or requests are refused.
- The `m=` port of an SDP answer arrives rewritten, so media goes to the wrong socket (`reason=rtp_silence`, or the `freesbc_rtp_packets_rejected_total{plane}` counter rising with the latch Warn lines).
- Registrations and calls work from some networks and not others.

The ALG's fingerprint is FreeSBC's own advertised address (`public.ip`) replaced, inside the SIP message, by an internal address of the NAT, on flows to port 5060 only: a flow FreeSBC opens to a carrier on 5060 is the same kind of flow to the ALG, whatever FreeSBC's own port is. FreeSBC tolerates the rewrite of the addresses it wrote itself, on carrier and client legs alike:

- A response is matched by the branch FreeSBC put on the request it answers, so a top Via whose sent-by was rewritten is still FreeSBC's. A top Via with any other branch is still refused (RFC 3261 §16.7 step 3).
- FreeSBC's public Record-Route entry carries the flag parameter `fsbc-rr`. An entry or a Route that carries it is FreeSBC's own whatever host and port it now names, and a response from a public party gets the advertised address back in it before it is relayed, so no NAT address reaches the switch's route set.
- A rewritten To or From in a response is replaced by the switch's own, and a rewritten Request-URI on an in-dialog request is replaced by the stored contact.

A response that still cannot be routed back is dropped, and FreeSBC logs `dropped a response that cannot be routed back` at WARN, at most once a minute (with `suppressed_since_last`). The line names the top Via as received (`via_sent_by`, `via_branch`), whether its branch equals the one FreeSBC put on the forwarded request (`branch_matches`) and why (`reason`: `not_ours` when the top Via is neither FreeSBC's advertised address nor carries that branch, `no_via_below` when it was FreeSBC's but nothing was left to route by). Calls that fail on every answer with `not_ours` lines are the cue to look for an ALG.

Confirm it by sending the same payload to 5060 and to another port and comparing what arrives. On the FreeSBC host, capture with `tcpdump -n -i any -A udp port 5060 or udp port 16060` or `sngrep`, then send one OPTIONS or INVITE from outside to `public.ip:5060` and the same bytes to `public.ip:16060` (a second listener, or a throwaway `nc -u` sender towards a test port). If the copy that arrives on 5060 differs and the other is intact, an ALG is rewriting it.

Fix it, in this order of preference:

1. Disable the SIP ALG on the device.
2. Move SIP off the watched port with `edge.listen.udp` (and `edge.listen.tcp` or `tls` if those are affected). This works in both layouts. The NAT must forward the new port unchanged (`freesbc check` prints the forwards), and in the single-IP layout the shared socket is `private.ip:<edge.listen.udp>`, so the switch's outbound proxy (FreeSWITCH `outbound-proxy` and `register-proxy`, Asterisk `outbound_proxy`) must follow it ([Single-IP host behind a 1:1 NAT](edge.md#single-ip-host-behind-a-11-nat)). In the two-address layout the switch side stays on `private.ip:5060`. Peers must be given the new port: carriers and phones registering to `public.ip:<port>`.

## SIP datagrams lost under bursts

Symptom: calls or REGISTERs fail at high rates with no FreeSBC log line, and `nstat -az UdpRcvbufErrors` (or `RcvbufErrors` in `/proc/net/snmp`) keeps rising. Check the startup log for `udp socket receive buffer below request`: the kernel capped the buffer. Raise `net.core.rmem_max` and restart FreeSBC as in [UDP socket buffers](edge.md#udp-socket-buffers). `freesbc_udp_socket_drops_total{socket="public|private|shared"}` on `/metrics` (Linux) names which SIP socket drops, and `freesbc_udp_socket_rx_queue_bytes{socket}` shows its queue at the scrape. Drops with the full buffer granted, at carrier-in rates above about 3500 CPS on 4 vCPU, are GC mark phases keeping the socket's reader waiting for a CPU ([performance.md](performance.md)); in a local test more CPUs, or a higher `GOGC` at a large cost in memory, moved the onset up.
