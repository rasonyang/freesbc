# FreeSBC Design

This document describes FreeSBC as it is implemented in this repository
(module `github.com/freesbc/freesbc`, Go 1.27.5). It describes code that
exists. It contains no roadmap, no tutorial, and no generic protocol
background; where a behaviour is unusual or fragile it is stated as the
current behaviour without a recommendation. Every configuration key, default
and validation rule is in `docs/config.md`. Code is cited by symbol and file,
never by line number, and `internal/doccheck` checks every citation.

---

## 1. What FreeSBC is

FreeSBC is a single-process, single-binary edge session border controller. It
has no database, no external media process, no kernel module and no
clustering layer. All runtime state (dialogs, registrations, carrier
registration tokens, bans, media sessions, port reservations) lives in memory
and is lost on restart.

It is a **stateful SIP proxy**, not a B2BUA, implemented in one package
(`internal/edge`). It sits between three kinds of far end and one switch:

| Far end | Reaches FreeSBC on | Notes |
|---|---|---|
| Registered clients: SIP/UDP, SIP/TCP and SIP/TLS phones, WS/WSS (WebRTC) browsers | the public sockets (`edge.listen`, bound on `public.bind`) | REGISTER is proxied to the switch; a public INVITE is admitted only from a live registration |
| Carriers | the public socket of their transport (UDP, or TCP/TLS: `edge.listen`, or a connection FreeSBC opens to them) | named in `edge.carriers` (directory resolved by `carrierdns.go`) or listed in `edge.carrier_sources`; the switch holds the carrier accounts and uses FreeSBC as its outbound proxy |
| The switch (FreeSWITCH or Asterisk) | the private socket `private.ip:5060`; in the single-IP layout (`private.ip` equal to `public.bind`, behind a 1:1 NAT) that is the public udp listener itself, `private.ip:<edge.listen.udp>` (`Config.PrivateAddr`), and the switch is told apart by its source IP | UDP only; the switch is addressed by literal `IP:port` (`edge.switch`), never by name |

If the config has no `edge` section that validates, `config.Parse` fails
before anything starts; there is no mode in which the process runs without the
edge (`internal/config/validate.go`).

### 1.1 Scope and boundaries

**The scope rule.** FreeSBC does only what is necessary to make one switch on
a private LAN safely reachable from the public internet. Anything the switch
(FreeSWITCH or Asterisk) already does well, FreeSBC does not do. A feature is
in scope only if it passes one of these:

1. Only the edge can see or do it: the public wire before rewrite, TLS/WSS/WebRTC termination, NAT and latching, topology hiding, media anchoring, public-side admission, or FreeSBC's own state (sockets, ports, bindings, bans, reloads).
2. The switch cannot do it well from behind the edge.

Everything else stays on the switch; FreeSBC's contribution is a documented
switch-side example, not a feature. Per-carrier concurrency and CPS limits,
maximum call duration, toll-fraud protection, CDR, call events, RTCP
reporting, config history and a config write API are all on the far side of
this line ([edge.md, "Scope rule"](edge.md#scope-rule), which lists where
each lives on the switch). The boundaries below follow from it.

**Toward public endpoints.** FreeSBC terminates SIP over UDP, TCP, TLS, WS and WSS, and
terminates the media path: RTP, SRTP-over-DTLS, and ICE-Lite. A public
endpoint never learns the switch's address, because every SDP body the edge
emits is *constructed* by `internal/sip/sdp.Build` and is never derived from
the other leg's body.

**Toward the switch (private side).** UDP only, on one fixed socket. The
switch is the authoritative registrar and owns all call logic: dial plans,
forking, media treatment, carrier accounts, line selection and failover.
FreeSBC proxies REGISTER verbatim (including the digest challenge and
response) and never holds a credential.

**Toward carriers.** The switch sends carrier requests to the private socket
with a carrier host in the Request-URI; FreeSBC proxies them to the carrier
on the public side, hiding every private address (§6). Carrier requests
toward the switch go to `edge.switch_carrier_port`, never to the client port.

**Toward media endpoints.** FreeSBC anchors every stream on its own UDP port
pair (or, for a browser leg, one ICE-muxed socket). It never bridges media
end-to-end.

### 1.2 What FreeSBC owns vs delegates

| Owned by FreeSBC | Delegated |
|---|---|
| Plane classification, admission, switch selection, cooldown, RFC 3261 §16 forwarding, proxy dialog state | SIP transaction state machines, retransmission, Timer B/F/J: `emiago/sipgo` v1.6.0 |
| Carrier directory, carrier registration tokens, topology hiding toward carriers | DNS: the Go resolver |
| Port allocation, latching, relay loops, watchdog | SRTP transforms: `pion/srtp/v3`; DTLS handshake and key export: `pion/dtls/v3`; ICE connectivity checks: `pion/ice/v4` |
| SDP codec intersection and body construction | SDP parsing: `pion/sdp/v3` |
| In-memory ban table, rate limiting, scanner signatures | (there is no kernel-level ban enforcement) |
| Config schema, validation, atomic hot-swap | YAML parsing: `goccy/go-yaml`; file-change notification: `fsnotify` |
| Admin HTTP API, WebUI, metric collection | Metric exposition: `prometheus/client_golang` |
| | **All call logic**: the switch decides what a call does; FreeSBC decides only where a message goes and how media is anchored |

### 1.3 Explicit structural properties

- **No transcoding anywhere.** RTP payloads cross the relay byte-for-byte.
  Codec negotiation preserves the offerer's payload-type numbers; an answer
  that renumbers a codec is rejected (`sdp.ErrRenumbered`) rather than
  rewritten.
- **No persistence.** A restart drops every in-flight call, dialog, binding
  and carrier registration token.
- **No clustering.** The switch pool's hash is local; the shared state it
  depends on (the switches' registration store) lives outside FreeSBC.

---

## 2. Architecture and dependency direction

Verified by extracting the non-test imports of every package under
`internal/` and `cmd/`:

```mermaid
graph TD
    cmd["cmd/freesbc"] --> app["internal/app"]
    cmd --> config["internal/config"]
    app --> admin["internal/admin"]
    app --> config
    app --> edge["internal/edge"]
    app --> hep["internal/hep"]
    app --> yamledit["internal/yamledit"]
    admin --> config
    edge --> config
    edge --> hep
    edge --> media["internal/media"]
    edge --> shield["internal/shield"]
    edge --> sip["internal/sip"]
    edge --> sdp["internal/sip/sdp"]
    shield --> config
```

`internal/config`, `internal/hep`, `internal/media`, `internal/sip`,
`internal/sip/sdp` and `internal/yamledit` import nothing from this module (`hep` is the HEPv3 sender
library; `app` builds its `Sender` and `edge` is handed it as a `*hep.Sender`,
§7.1b; `yamledit` edits YAML source bytes in place and knows nothing about
FreeSBC keys; `app` calls it to edit the config file). `internal/sip` does
not import the rest of the module either (its package doc,
`internal/sip/doc.go`): it holds protocol primitives with no policy.

Consequences that hold by construction:

- `media` knows nothing about SIP. It is handed addresses, ports, latch modes
  and SRTP keys; it never parses a SIP message or an SDP body.
- `admin` reads the edge only through the `admin.Deps` closures that `app`
  builds in `adminDeps` (`internal/app/app.go`); it imports `config` alone.
- `config` is read-only after publication.

### 2.1 sipgo workarounds

One deliberate process-wide side effect: `edge.New` calls
`raiseUDPSendLimit` (`internal/edge/edge.go`), a
`sync.Once` raise of **sipgo's** `sip.UDPMTUSize` to 8192, applied only when
it is currently lower. sipgo has no per-user-agent override; the doc comment
of `raiseUDPSendLimit` (`edge.go`) explains why the 1300-byte default is unusable.

Each item below depends on sipgo v1.6.0 behaviour; re-check all of them when
sipgo is upgraded or downgraded:

- `installHEPTracer` (`internal/edge/hepmirror.go`): the HEP mirror taps outbound messages through sipgo's global `sip.SIPDebugTracer`, so nothing else may install a second tracer (§7.1b).
- `provTable` (`internal/edge/prov.go`): replays INVITE provisionals sipgo drops when a final overtakes them (§7.7).
- `listener.Serve` (`internal/edge/edge.go`): listeners bypass sipgo's `ListenAndServe*` helpers and are served through its `Serve*` methods (§4.3).
- `raiseUDPSendLimit` (`internal/edge/edge.go`): raises the process-wide `sip.UDPMTUSize` to 8192 (above).
- `streamConn.writeWS` (`internal/edge/wsping.go`): gates WS frame writes, because sipgo writes a frame's header and payload as two unlocked writes (§7.1a).
- `sipgoHandler` (`internal/edge/sipgolog.go`): rewrites or drops sipgo log records that a remote peer can trigger or that carry its bytes (§7.1).
- Contract tests that fail if sipgo's behaviour changes: every `TestSipgo*Contract*` (log records §7.1, WS frames §7.1a, the malformed-read scan §14.1), `TestSipgoPeerErrorHandlerUnit` (`internal/edge/sipgoerrors_test.go`; §7.1), `TestProvTableSeesTransactionResponsePointers` (`internal/edge/prov_test.go`; §7.7), `TestServerTxDoesNotParkGoroutines` (`internal/edge/txlinger_test.go`; §7.3), `TestUpgradeRefusedMatchesSipgo` (`internal/edge/connstrike_test.go`; §7.1a).

---

## 3. Runtime model

### 3.1 Long-lived objects

Created once, alive for the process lifetime:

| Object | Package | Created at | Notes |
|---|---|---|---|
| `config.Store` | config | `app.Run` (`app.go`) | `atomic.Pointer[Config]` |
| `edge.Server` | edge | `edge.New` (`edge.go`) | binds nothing until `Run`; keeps its startup snapshot as `boot` |
| `edge.topology` | edge | `edge.New` (`edge.go`) | built once from `boot` and the private socket; only its public side set grows (§7.2). The switch nodes are not in it: they are a `switchPool` behind `Server.pool`, replaced by a reload (§7.6) |
| `edge.pubPool` / `privPool` | edge, media | `newMediaPools` (`mediapool.go`) | two `media.PlanePool`s over the one `rtp` range, bound to `public.bind` and the private IP; separate port namespaces |
| `edge.tlsHolder` | edge | `edge.New` (`edge.go`) when `tls:` is set | owns the shared top-level `tls` pair (`atomic.Pointer[tlsSnapshot]`) behind `GetCertificate` for `tls`, `wss` and remote admin HTTPS, plus the cached 10-minute disk-check result (`tlsholder.go`) |
| `edge.carrierDirectory` | edge | `edge.New` (`edge.go`) | carrier name to addresses, plus the carrier source set; refreshed by a goroutine started in `Run` (`carrierdns.go`); its carrier view is swapped by a reload (§6.4) |
| `edge.carrierRegTable` | edge | `edge.New` (`edge.go`) | carrier registration token to binding (`carrierreg.go`) |
| `edge.Location` | edge | `edge.New` (`edge.go`) | client registration binding table |
| `edge.dialogTable` | edge | `edge.New` (`edge.go`) | grouped by Call-ID, matched on Call-ID + both tags |
| `edge.subTable` | edge | `edge.New` (`edge.go`) | SUBSCRIBE dialog records matched on Call-ID + both tags, capped per binding and in all (`subscribe.go`, §7.8a); its removal hook is registered on `Location` by `edge.New` (`edge.go`) |
| `edge.cooldownTable` | edge | `edge.New` (`edge.go`) | `upstreamCooldown`, the passive switch-node penalty (`cooldown.go`) |
| `edge.arrivalMarker` | edge | `edge.New` (`edge.go`) | per-process 128-bit secret behind the arrival header that marks a read on the trusted private socket (§7.1) |
| `edge.enumLimiter`, `warnOnce` | edge | `edge.New` (`edge.go`) | REGISTER enumeration limiter and admission-drop log limiter (`admission.go`) |
| `edge.regGuard` | edge | `edge.New` | the REGISTER credential guard: challenge nonces and branches relayed per source key, attempts already struck (`regguard.go`, §7.4) |
| `media.DTLSIdentity` | media | `edge.New` (`edge.go`) when `edge.listen.ws` or `wss` is set | one self-signed identity per process (`media.ProcessDTLSIdentity`), shared by every WebRTC leg |
| `shield.Shield` | shield | `Server.Run` (`edge.go`) | one instance; bans and the strike (offender) table in process memory only; carrier sources are limited by `shield.carrier_rate_limit` and are never banned |
| `admin.Server` | admin | `app.Run` (`app.go`) | always created; starts the health ticker and optional control socket in every run, and the TCP HTTP/HTTPS listener when an `admin:` section exists at startup |

### 3.2 Per-unit-of-work objects

| Object | Scope | Owner |
|---|---|---|
| `edge.dialog` | one INVITE dialog: Call-ID + caller tag, plus the callee tag once confirmed (several may share a Call-ID; early forks are `earlyFork` entries on it) | `dialogTable`, under `dialogTable.mu` |
| `edge.inviteAttempt` | one forwarded INVITE in a failover series | the dialog's `inFlight` slot |
| `edge.Binding` | one (AoR, Call-ID) client registration | `Location`, under `Location.mu` |
| `edge.carrierBinding` | one carrier registration token | `carrierRegTable`, until the carrier-granted expiry |
| `edge.mediaSession` | one dialog | attached once via `dialog.attach`, only ever closed |
| `media.Session` | one dialog on plain RTP | 2 port pairs = 4 UDP sockets |
| `media.WebRTCLeg` + `media.WebRTCSession` | one browser leg | 1 muxed public socket + 1 private pair |
| `media.SRTPContext` | one direction of one leg | `atomic.Pointer` slots on the session |
| port reservation (`PlanePool.inUse`) | one RTP even port | released by `Session.Close` / `WebRTCLeg.Close` |
| shield ban entry, rate-limit bucket | one source (a UDP socket ban: one IP:port; an IP ban: one IPv4 address or one IPv6 /64; a rate-limit bucket: an IPv4 address or an IPv6 /64, per transport class; its per-socket floor: one IP:port and class) | the `Shield` |
| `*config.Config` snapshot | one publication | immutable once stored |

### 3.3 Goroutine inventory

**Process-level (errgroup members of `app.Run`, `app.go`)**

1. `config.Watch`: always; never fatal (`app.Run`'s wrapper logs whatever
   `Watch` returns and returns nil itself, see `Run`, `app.go`).
2. `edge.Server.Run`: always; its error is fatal (`Run`, `app.go`).
3. `admin.Server.Run`: always started (`Run`, `app.go`). It always starts the
   health tracker's ticker (every 5 s, `healthInterval`, `admin/health.go`),
   starts the local unix control socket serve goroutine when enabled (bind or
   serve errors log WARN and are never fatal), and starts the TCP HTTP/HTTPS
   serve goroutine when `admin:` exists at startup (fatal on bind or serve
   error; `Server.Run`, `admin/server.go`). `Run` cancels and waits for every
   goroutine it started before returning.

`cmd/freesbc`'s `withSignals` (`cmd/freesbc/main.go`) adds one more, which releases signal capture
after the first SIGINT/SIGTERM.

**Edge**

| Goroutine | Started | Exits |
|---|---|---|
| per listener: closer (`<-listenCtx.Done(); ln.Close()`) and `ln.Serve` | `Server.Run` (`edge.go`) | `listenCtx` cancel / serve error |
| registration and carrier-token prune ticker (30 s): `Server.pruneExpiredRegistrations`, `carrierRegTable.prune`, then `publishCarrierRegistrations` | `Server.Run` (`edge.go`) | `listenCtx` cancel |
| carrier directory refresh (`carrierDirectory.Run`) | `Server.Run` (`edge.go`) | `listenCtx` cancel |
| top-level TLS certificate check ticker (10 min, `tlsCheckInterval`, `tlsHolder.run`, `tlsholder.go`; when `tls:` is set, even with no `admin:` or when admin is the only TLS user) | `Server.Run` (`edge.go`) | `listenCtx` cancel |
| per confirmed dialog: media watcher (`<-sess.Done()`, then end the dialog) | `dialog.confirm` (`dialog.go`) | session `Done` closed |
| WebRTC establishment | `Server.startWebRTC` (`edge/media.go`) | `WebRTCSession.Start` returns |
| `ackThenBye` (a 2xx FreeSBC will not relay) / `ack2xx` (its retransmission) | `Server.refuse2xx` (`invite_leg.go`); `ack2xx` also from the re-INVITE relay, `Server.onReInvite` (`indialog.go`) | its 5 s BYE context / after one write |
| background wait for a CANCELled INVITE's or abandoned re-INVITE's final (`lingerForFinal`; at most `maxCancelLingers`) | `drainCancelledInvite` and `abandonReInvite` after the inline `cancelDrain` (`invite_leg.go`) | a final, the transaction's `Done`, or `cancelLinger` (then `Terminate`) |
| `sendCancel` (CANCEL toward a forwarded INVITE branch) | the INVITE paths, `Server.inviteToUpstream` and `Server.inviteToClient` (`invite.go`), `Server.cancelCall` and `Server.abandonAttempt` (`invite_leg.go`), `Server.inviteToCarrier` (`carrier.go`) | its 5 s CANCEL context |
| `sendMiddleBye` (FreeSBC ended a confirmed dialog: media, a timer, a refusal or shutdown; one per end) | `Server.byeBothEnds` (`indialog.go`); at shutdown `Server.byeOnShutdown` (`edge.go`), which waits for them | its 5 s BYE context; at shutdown also `shutdownByeWait` |
| per request: sipgo transaction-layer goroutine running `Server.handleRequest` and the handler; `guard` grows its stack to 16 KiB once on entry (`growStack`, issue #173) | sipgo `sip/transaction_layer.go` | handler return (after the final response; `dialogTable` owns the dialog from then on); since sipgo v1.6.0 `TerminateGracefully` does not wait for the transaction's timers (#170) |
| per INVITE server transaction: `drainAcks` (reads ACKs sipgo matches to it) | `guard` (`edge.go`) | after a 2xx, `ack2xxDrainWait` (8 s) or the transaction's `Done`, whichever is first; otherwise the transaction's `Done` (Timer H or I on UDP; at once on a reliable transport) |
| shield prune loop | `shield.New` (`shield.go`) | `Shield.Close` |
| HEP writer (one per process, owned by `hep.Sender`, not by the edge) | `hep.New` from `app.Run` when `hep:` is set | `closeHEPSender` after `g.Wait()` |

**Media**

Per plain `media.Session`: 4 forward loops (RTP A→B, RTP B→A, RTCP A→B,
RTCP B→A; `relay.go`) plus 1 watchdog = **5
goroutines**. Per `WebRTCSession`: `publicToPrivate`, two `privateToPublic`
(RTP and RTCP) and a watchdog (`webrtcsession.go`), plus the leg's
`demux.readLoop` (`mux.go`), its `establish` goroutine (`webrtcleg.go`,
gone once the handshake ends) and a `<-closed` DTLS closer
(`webrtcleg.go`): up to **7**, excluding pion's internal goroutines.

---

## 4. Process lifecycle

### 4.1 Entry point

`cmd/freesbc` dispatches subcommands through a command table (`registerCommand`, `dispatch`, `cmd/freesbc/cli_dispatch.go`); each command group registers its own entries (`cli_*.go`), and top-level usage (`buildUsage`, `cmd/freesbc/cli_dispatch.go`) is built from the table. Flags come after the command and its verb, before or after positional arguments (`splitFlagsAndPos`, `cmd/freesbc/cli_dispatch.go`). Every subcommand except `run`, `skill` and `hash-password` accepts `--json` anywhere in `argv` (before `--`), switching output to one compact JSON line on stdout for every outcome, flag errors included (`cliWriter`, `cmd/freesbc/cli_output.go`; full contract in `docs/cli.md`). Structured config errors come from `config.Problems` (`internal/config/problems.go`) and use-case errors from `app.Error` / `app.Errors` (`internal/app/apperr.go`).

| Invocation | Behaviour | Exit |
|---|---|---|
| no args | usage to stderr | 2 |
| `-h` / `--help` / `help` | usage to stdout | 0 |
| `check [-c path] [--deploy [--local-addresses]] [--env-file FILE] [--json]` | `app.CheckConfig` (`deploy.go`) → `config.ParseWithEnv` (`loader.go`); prints `"<path>: config OK"` (or JSON `path` and `nat_forwards`). Plain `check` parses and validates only: it opens no certificate or key file, assigns no address and binds no socket, so a missing cert file, an address that is not local, or a port another process holds is found by `run` alone. `--env-file` (`config.LoadEnvFile`, `internal/config/envfile.go`) supplies `KEY=VALUE` variables to `${VAR}` expansion through a lookup function without calling `os.Setenv`. `--deploy` (`app.CheckConfig`, `deploy.go`) also opens what `run` opens through the same helpers (`edge.LoadTLSPair`: top-level `tls` and tls carriers' `client_cert`/`client_key`; `edge.LoadCAPool`: carrier `ca_file`; `hep.TLSConfig`), collects every failure (`check_failed`), prints each leaf's subject, SANs, issuer and not-after (expired is an error, under 30 days a warning) and never a key; `--local-addresses` (only with `--deploy`, else exit 2) adds `edge.CheckLocalAddr` on `public.bind` and `private.ip`. Neither binds a configured port, resolves a name or dials (an unaliased 127/8 address is probed with a bind on an ephemeral port, as `run` does). On Linux `--deploy` also appends one note line per `net.core.rmem_max` / `wmem_max` below the UDP SIP socket request (`udpBufferFindings`, `edge.UDPSIPBuffers`; never an error, exit stays 0). Bind ports in use and reachability stay unchecked. Everything validation can decide from the file (literal switch addresses, socket collisions between the admin listener and WS/WSS) `check` rejects exactly as `run` would | 0 / 1 |
| `run [-c path] [--control-socket PATH\|off]` | `app.Run` under `signal.NotifyContext(SIGINT, SIGTERM)` (`withSignals`, `cmd/freesbc/main.go`); takes no `--json` | 0 / 1 |
| `init [-c path] [--non-interactive] [--dry-run] [--json] [--switch …]` | `app.InitConfig` (`internal/app/init.go`): detects `private.ip` (UDP connect toward the switch), `public.bind` (UDP connect toward the default route) and `public.ip` (echo service, then instance metadata; announced on stderr and skippable), prompts only when stdin is a terminal (`stdinIsTerminal`, `cmd/freesbc/main.go`) and neither `--non-interactive` nor `--json` is set, validates the bytes with `config.Parse` and creates the file `O_EXCL`, mode 0600 (`--dry-run` prints the YAML without writing); refuses an existing file (`file_exists`) and `private.ip == public.bind` | 0 / 1 |
| `config get KEY`, `config set KEY=VALUE...`, `config unset KEY...` (`[-c path] [--env-file FILE] [--json]`; the last two also `[--dry-run] [--confirm-risk CODE,…]`) | `app.ConfigGet`, `app.ConfigSet`, `app.ConfigUnset` (`internal/app/configkeys.go`): read one schema key or edit the file in one locked, validated, atomic transaction (`editConfig`, `internal/app/configedit.go`; steps in [docs/cli.md](cli.md#editing-the-config-file)). The running process takes no part: its watcher sees one rename | 0 / 1 / 2 / 3 / 4 |
| `status`, `reload`, `drain [status\|on\|off]` (`[-c path] [--socket PATH] [--timeout D] [--json]`; `status`, `reload` and `drain on` also `[--wait D]`) | `app.Status`, `app.Reload`, `app.Drain`, `app.DrainOn`, `app.DrainOff` (`internal/app/runtimectl.go`): ask the running process over the control socket (§13.7); they do not parse the config, and `status` and `reload` hash its bytes against `reload.sha256` (§4.4). Contract in [docs/cli.md](cli.md#commands-that-ask-the-running-process) | 0 / 1 / 2 / 5 / 6 |
| `version [--json]` | prints `freesbc <version> <go version> <os>/<arch>` (for example `freesbc v1.2.3 go1.27.2 linux/amd64`) to stdout, or JSON `{version, go, os, arch}` under `--json` (`versionCmd`, `cmd/freesbc/cli_info.go`) | 0 |
| `version` with any argument or unsupported flag (`freesbc version -c x`) | usage error (text to stderr, or JSON envelope under `--json`) | 2 |
| `hash-password` | prints the bcrypt hash (cost `config.MinBcryptCost`) of a password to stdout, for `admin.password_hash`. On a terminal it prompts twice on stderr without echo and the entries must match; otherwise it reads one line of stdin (a trailing `\n` or `\r\n` is stripped, nothing else). An empty password, a mismatch or a password over bcrypt's 72 bytes is an error on stderr. It takes no `-c`, no `--json` and never the password as an argument: any argument but `-h`/`--help` is a usage error | 0 / 1 / 2 |
| `skill` | prints the `SKILL.md` embedded at build time (`skillText`, `cmd/freesbc/main.go`) to stdout, byte for byte: an operating guide for a coding agent that matches the installed binary. It takes no `-c` and no `--json`: any argument but `-h`/`--help` is a usage error. `internal/doccheck` checks its code citations like the docs | 0 / 2 |
| unrecognised flag or positional argument on `run`, `check`, `init` (`freesbc run other.yaml`) | Go's `flag` usage or `unexpected argument` to stderr (or JSON envelope under `--json` where supported; `-h` exits 0), so `app.Run` is never reached (audit P2-APP-007) | 2 |
| anything else | usage to stderr (or JSON envelope under `--json` with command `freesbc`) | 2 |

`-c` defaults to `freesbc.yaml`. A positional argument on `run`, `check` or `init` is a usage error
rather than silently ignored, because the only thing an operator means by one
is a config path, and running `./freesbc.yaml` instead could serve the wrong
config. `main` calls `os.Exit(run(os.Args[1:]))`, where `run` is a thin wrapper
over `runIO` (`cmd/freesbc/main.go`), so argument handling and output are
unit-tested. The logger is a `slog.TextHandler` on stderr at the
default level; there is no log-level flag. `version` is a link-time variable
(`-X main.version=…`), default `"dev"`.

**There is no SIGHUP handler anywhere in the repository.** Reload is
fsnotify-driven exclusively.

### 4.2 Startup order (`app.Run`)

1. `config.LoadSnapshot(path)` (`loader.go`): read the file once, take the
   SHA-256 of those bytes and `config.Parse` the same bytes. Failure returns
   `load config: %w` and the process exits 1. Nothing has bound.
2. `config.NewFileStore(cfg, sum)` (`store.go`) builds the store with both.
   When `public.bind` differs from `public.ip` (`Config.NATMode`), `Run`
   logs one WARN with the advertised address and the forwards the router
   needs (`Config.NATForwards`, `internal/config/nat.go`; the same text
   `check` and `init` print as `NATChecklist`).
3. When `cfg.HEP` is set, build the `hep.Sender` (`newHEPSender`, `app.go`; it
   dials nothing, so a collector that is down is not fatal;
   a bad `hep.tls` file is) and defer its close (`closeHEPSender`), then pass
   it to the edge as `edge.WithHEP`. The deferred close runs after `g.Wait()`,
   so the queue is flushed after the last message (§4.5, §7.1b).
   `edge.New(store, log, edgeOpts...)` (`edge.go`). Keeps
   `store.Current()` as its startup snapshot (`boot`), builds the topology
   from it, raises the process-wide UDP MTU, builds the carrier directory,
   the carrier registration table, `Location`, `Metrics`, the cooldown table,
   the dialog table and the two media pools, and the DTLS identity when
   WebRTC is on. **Binds nothing.** Failure → `edge: %w` before any goroutine
   starts. `testHookEdgeOptions` is empty in production; tests use it to pass
   `edge.WithPrivateAddr`, which replaces `Config.PrivateAddr` (`private.ip:5060`, or the shared socket).
4. Log `"media planes ready"` with the `rtp` range, `public.bind` and
   `private.ip`, in `Run` (`app.go`).
5. `errgroup.WithContext(ctx)`, in `Run` (`app.go`).
6. Start the errgroup members for the config watcher and the edge
   (in `Run`, `app.go`).
7. Always build `admin.Deps` (`adminDeps`), call `admin.New(cfg.Admin, cfg.TLS, …)`
   with the absolute config path (symlinks not resolved), set the control socket
   path from `admin.ControlSocketPath` (`controlsocket.go`) and start the admin
   member (in `Run`, `app.go`). Without `admin:`, no TCP listener, host policy,
   limiter or session table is started, while the health ticker, `/api/tls`,
   `tls_cert_*` conditions and the control socket still run.
8. Log `"freesbc started"`, block on `<-gctx.Done()`, log `"shutting down"`,
   return `g.Wait()` (in `Run`, `app.go`).

Every decision above reads the `cfg` step 1 loaded, never `store.Current()`:
the watcher is already running by step 7, and a reload landing then must not
give one startup two configurations (audit P2-APP-004).

The first non-nil error from a fatal goroutine cancels `gctx`; the other
goroutines see `gctx.Err() != nil` and suppress their own errors, so
`g.Wait()` returns exactly the first error. A clean cancel returns nil from
every member, so `Run` returns nil and the process exits 0.

### 4.3 Listener binding

The edge's listener set, built in `Server.Run` (`edge.go`), is fixed by the startup
snapshot:

| Socket | Address | Present when |
|---|---|---|
| `udp` | `public.bind:edge.listen.udp` | `edge.listen.udp` set |
| `tcp` | `public.bind:edge.listen.tcp` (a TCP socket; may share its number with `udp`) | `edge.listen.tcp` set |
| `tls` | `public.bind:edge.listen.tls`, certificate from the top-level `tls` | `edge.listen.tls` set |
| `ws` | `public.bind:edge.listen.ws` | `edge.listen.ws` set |
| `wss` | `public.bind:edge.listen.wss`, certificate from the top-level `tls` | `edge.listen.wss` set |
| `udp-private` | `private.ip:5060` (`config.PrivateSIPPort`; no key of its own) | always, except in the single-IP layout, where the `udp` socket is the private socket and `udp-private` is not bound |

There are no wildcard binds: validation rejects `0.0.0.0` and `::` for
`public.ip`, `public.bind` and `private.ip`. Public and private are separate
sockets on separate addresses, so they have separate port namespaces, unless
`private.ip` equals `public.bind` (single-IP layout, §12.1): then `udp` is the one
socket and `Server.Run` binds only it, with no private BPF filter.

Both UDP SIP sockets (`udp` and `udp-private`) are opened in `Server.openListener`
(`edge.go`) and sized right after the bind (`sizeUDPSocket`,
`sockbuf.go`): receive buffer `udpSIPReadBuffer` 8 MiB and send buffer
`udpSIPWriteBuffer` (`sockbuf.go`) 1 MiB, fixed constants rather than
config (issue #171; the OS default overflowed under bursts and the kernel
dropped datagrams, `UdpRcvbufErrors`). The receive request was 4 MiB until
issue #235 doubled it as a stopgap: a GC mark phase can keep a socket's single
read loop waiting for a CPU long enough to fill 4 MiB at carrier-in rates
above ~3500 CPS (see `docs/performance.md`). The effective sizes are read back with
`socketBuffers` (`sockbuf_unix.go`; a getsockopt, halved on Linux, which reports double the
grant; unknown elsewhere). A read-back below the
request, or a `SetReadBuffer`/`SetWriteBuffer` error, logs one Warn per socket
and startup continues: the kernel caps the request at `net.core.rmem_max` /
`wmem_max` (Linux) or `kern.ipc.maxsockbuf` (macOS). RTP sockets are not
resized: each carries one stream of about 50 packets per second.

`Run` first checks that `public.bind` and `private.ip` are assigned to a local
interface (`CheckLocalAddr`, `edge.go`; an IPv4 loopback address inside
`lo`'s prefix counts when a UDP bind to it succeeds, so any 127/8 address passes
on Linux without an alias while macOS needs `ifconfig lo0 alias`); plain
`check` does not, `check --deploy --local-addresses` runs the same function.
It then binds **every socket synchronously before serving
any of them** (in `Server.Run`, `edge.go`); on any failure every already-opened
listener is closed and `Run` returns. It then starts one serving goroutine
per socket and waits (`Server.awaitUDPServing`, `edge.go`, bounded by 5 s,
`udpServingTimeout`) until every UDP listener is in sipgo's connection pool:
sipgo pools a UDP listener only inside `ServeUDP`, on that goroutine, and a
request pinned to the listener's address before then (every forward, §7.8)
misses the pool, so sipgo binds a second socket on the same address and fails
with "address already in use", a 503 to the first callers after a restart.
Stream listeners (tcp, tls, ws, wss) need no wait, since nothing is sent pinned to them. A serve
error or the timeout during that wait makes `Run` return it. Only then does
the unexported `ready` channel close, in `Server.Run` (`edge.go`), so `ready` means every
socket can both receive and send. `Server.Ready` (`edge.go`) reports it as
`ready` of `/api/status`; `freesbc started` does not wait for it. The channel
is also the happens-before edge the test harness uses.

The edge installs a transport read filter on the sipgo user agent
(installed in `Server.Run`, `edge.go`, built by `Server.readFilter`,
`edge.go`) before any socket exists; §14 covers
what it enforces. When `hep:` is set it is also where inbound messages are
mirrored to HOMER (§7.1b).

The edge deliberately bypasses sipgo's `ListenAndServe*` helpers and calls
`tl.ServeUDP` / `ServeTCP` / `ServeTLS` / `ln.Serve` directly, because it
serves listeners it wraps itself (`streamListener`, `dialListener`), which
those helpers cannot take. Through sipgo v1.5.0 the wrappers also closed an
internal listener through an unsynchronised variable, which the race
detector flagged on every graceful shutdown; v1.6.0 fixed that.

The topology is built once in `New`, from the configured addresses, and is
never rewritten after binding (there is no wildcard bind whose real local
address could differ from the configured one), so it is read lock-free for
the process's life. Only its public side set can grow, by a reload that brings
the first tcp or tls carrier with no listener (§7.2).

### 4.4 Reload

Reload is driven only by `config.Watch` (`internal/config/reload.go`, `Watch` and `linkTracker`):

- `fsnotify` watches **the parent directory**, not the file, so atomic-rename
  edits that replace the file are seen.
- Events are filtered by `Op & (Write|Create|Rename) != 0` (`Chmod` and
  `Remove` are ignored) and by `linkTracker.affects`: an event on the config
  path itself, or on the file it resolves to, reloads; any other entry in the
  directory reloads only if `filepath.EvalSymlinks(path)` now resolves
  somewhere new. That catches a Kubernetes ConfigMap update, which renames a
  new `..data` link into place and never touches the visible file, and any
  other symlink swap on the way (audit P2-CFG-011). When the path resolves
  into another directory, that directory is watched too, so an in-place edit
  of the target reloads.
- **The startup gap:** once the watch is in place, `Watch` compares the file's
  SHA-256 with the store's and schedules a reload when they differ (or the file
  cannot be read), so a write between startup's load and the watch is loaded.
- **Debounce: 200 ms** (`reloadDebounce`), implemented as a `time.AfterFunc`
  that does a non-blocking send into a buffer-1 `fire` channel.
- On fire: `LoadSnapshot(abs)` (the same one read, hash and parse as at
  startup, the parse behind a last-resort `recover()`, `noPanic`), then the pre-publish hook `prepare` that `app.Run`
  passes, the edge's `Server.PrepareReload` (`edge.go`; `config` still
  imports nothing from this module), behind the same `recover()`. On failure
  or panic of either, log `"config reload failed, keeping previous config"`
  and continue: the running config is untouched and the process never dies
  from a bad reload. `Parse` itself never panics: a go-yaml decoder panic is
  turned into a parse error (audit P3-CORE-001). On success,
  `store.Replace(cfg)`, then the hook's `apply` on the watcher goroutine, one
  reload at a time, and log `"config reloaded"`. A panic in `apply` is
  recovered as well: the snapshot is already published, so it is logged as
  `"config reload published but not fully applied; restart to apply it"`
  and recorded as a published reload that then failed (`config_reload_failed`
  is raised), and the watcher goes on.
- These three log lines carry `sha256`, the hash of the bytes that reload read
  (left out when the file could not be read), which is the audit trail of an
  edit. The `err` of the two failure lines is the text the store keeps, below,
  not the decoder's: it carries no excerpt of the file and no password hash.
- Event-loop errors are logged, never fatal, and the loop always returns nil.
  `Watch` itself can still fail before the loop starts: `filepath.Abs`,
  `fsnotify.NewWatcher`, `w.Add` of the config's directory. Failing to watch
  a symlink target's other directory is only a warning. `app.Run`'s wrapper
  goroutine logs that error and returns nil anyway (`Run`, `app.go`), so a
  watcher that never started silently disables reload for the process's life.

`Store.Replace` stores the new pointer atomically. `Store.Current()` is
lock-free and never nil. Snapshots are immutable by contract: a `*Config`
handed to a `Store` is never mutated, and the compiled fields
(`Edge.switches`, `Edge.carrierNets`, `Edge.carriers`) are populated during
`validate`, before publication.

#### What is hot vs restart-only

Every top-level section is restart-only except `shield`, and so is every
`edge` key except `switch`, `switch_carrier_port`, `carriers` and
`carrier_sources`. The table is
`restartOnly` in `internal/config/restart.go`; keep the two in step.

| Hot | Restart-only (`config.RestartOnlyChanges` key) |
|---|---|
| `shield.max_sessions`, `shield.invite_rate_limit`: `beginDialog` reads `store.Current()` once per out-of-dialog INVITE (`Server.beginDialog`, `invite.go`); the effective session limit is `max_sessions` clamped to the boot `rtp` usable pairs (SIP-socket pairs left out), or half of them in the single-IP layout (`Server.sessionLimit`, `invite.go`) | |
| `shield.rate_limit`, `shield.carrier_rate_limit`, `shield.ban`: the shield reads `store.Current()` on every check (`Shield.AllowRate`, `shield.go`), re-parsing a rate-limit string only when it changes (`Shield.rateLimit`, `shield.go`) | `public` (`ip`, `bind`) |
| `shield.register_ban`, `shield.register_ban_aor`, `shield.admission_ban` and their long stages `shield.register_ban_long`, `shield.register_ban_aor_long`, `shield.admission_ban_long`: `Shield.Strike` and `Shield.StrikeAOR` read `store.Current()` per strike, re-parsing each string only when it changes (`strikeLimits`, `cachedStrikeLimit`, `offenders.go`) | |
| `edge.switch`, `edge.switch_carrier_port`, `edge.carriers` (each carrier's `srtp`, transport and TLS files included) and `edge.carrier_sources`: applied by the watcher's hook, not read from the store. `Server.PrepareReload` (`edge.go`) has nothing to do when neither the switch nodes (`switchEndpoints`, `topology.go`) nor the carrier view differ from the running ones; otherwise it checks the candidate's four keys against `boot` (`config.ValidateReload`, `restart.go`; `validate` on the startup snapshot with those four keys replaced, so a node must not be the private socket and must fit the single-IP rules of the process, and a carrier must fit the listeners and addresses the process has); when the switch nodes change, fails a candidate that also moves the private socket (`config.ValidateSwitchSocket`, `restart.go`: `Config.PrivateAddr` differs from `boot`'s, so the new nodes would be reached from the old socket until a restart); in the single-IP layout fails a literal carrier or a carrier source covering the IP of a node that is retiring once the candidate applies (`Server.checkRetiringCarriers`, `switchreload.go`; the rule `validateSharedSocket` applies to the live nodes, which `ValidateReload` checks); and, when the carriers changed, builds the new view (`newCarrierView`, `carrierdns.go`; it loads every tls carrier's files). Any failure fails the reload. Its `apply` swaps the switch pool first (`Server.swapSwitches`, `switchreload.go`, §7.6), so new carrier names resolve against the new nodes, then adds a missing tcp or tls side (`topology.addCarrierSides`, §7.2) and swaps the carrier view in (`carrierDirectory.swap`, §6.4) | `private` (`ip`) |
| | `rtp` (the media pools read the range from `boot` in `newMediaPools`, `mediapool.go`) |
| | `tls` (file paths are restart-only; file contents at those paths are checked every 10 minutes by `tlsHolder.run`, `tlsholder.go`, and swapped atomically for `tls`, `wss` and remote admin HTTPS) |
| | `edge.listen` |
| | `edge.advertise` (read by `buildTopology` into each public side's `advPort`) |
| | `edge.srtp` |
| | `edge.allow_insecure_sdes` |
| | `edge.allow_register_auth_mismatch` (read from `boot` by `credentialMatches`, `registerproof.go`) |
| | `admin` (`listen`, `password_hash`, `allow_remote`, `allowed_hosts`, `pprof`, and whether the section exists) |
| | `hep` (every key, and whether the section exists: the sender and the process-wide sipgo tracer are set up once at startup, §7.1b) |

Which plane code runs is not a setting: the edge and the admin server always
run (the admin server runs the health ticker and local control socket in every
run, and its TCP HTTP/HTTPS listener when an `admin:` section existed at
startup).

A reload that changes anything in the right-hand column is still published:
its hot settings apply at once. `config.Watch` logs
`"config reload changes restart-only settings; ..."` with the list of changed
keys (`config.RestartOnlyChanges`, `internal/config/restart.go`, audit
P2-CFG-007), diffed against the snapshot current when the watcher started.
The edge never acts on the new values: it keeps the snapshot it was built
from (`edge.Server.boot`) and reads every restart-only setting from it, never
from the store; the admin server likewise holds its startup `AdminConfig` and
`TLSConfig` (`admin.New`, `admin/server.go`).

`Watch` also records its last outcome on the store for the life of the process
(`config.ReloadStatus`, read through `Store.ReloadStatus()`, which returns a
copy; only `Watch` writes it, one whole outcome per lock, so a reader never
sees one reload's hash with another's result):

- the time of the last published reload;
- the sorted `RestartOnlyChanges` list after it (empty once the file is back to
  the boot values);
- `SHA256`, the hash of the file behind the current snapshot, set from startup
  on. A published reload records it after the hook's `apply`, without a second
  `Replace` at startup;
- whether the watcher is running (`Watching`);
- of the last failed reload: its time, `FailedSHA256` (empty when the file
  could not be read), `Problems` (`config.Problems`, password hashes masked,
  `config.MaskHashes`, `problems.go`) and `LastError`, a text built from those
  problems (`reloadFailure`, `problems.go`).

A failure leaves `SHA256` and the list as they were, because the snapshot did
not change; the next success clears the failure members. A reload published but
not fully applied has `SHA256` equal to `FailedSHA256`. Nothing is persisted. `app` hands `Store.ReloadStatus` to
the admin server as `Deps.Reload`; it surfaces as the `reload` object of
`GET /api/status`, two web UI banners and the gauges
`freesbc_config_restart_required` and `freesbc_config_reload_failed`.

### 4.5 Shutdown

A graceful restart first enters drain mode (§7.1, `freesbc drain on --wait` or `POST /api/drain`), waits
until `active_calls` reaches 0 (or a timeout of the operator's choosing) and
only then stops the process; drain is not a shutdown step and nothing exits
the process on its own.

SIGINT/SIGTERM cancels the root context; `app.Run` unblocks at
`<-gctx.Done()` and calls `g.Wait()`. `cmd/freesbc` (`withSignals`) stops
capturing signals the moment the first one arrives, so a **second**
SIGINT/SIGTERM gets Go's default action and ends the process even when the
graceful shutdown hangs (audit P2-APP-008). There is no single deadline at
the app level; each component bounds its own steps as below.

**Edge** (`Server.Run`, `edge.go`): `s.dialogs.close()` → `s.byeOnShutdown()`
→ `listenCancel()` → each listener's closer closes its socket → `wg.Wait()`
(which also waits for the prune ticker, the carrier directory goroutine and the
TLS certificate check goroutine) →
`s.dialogs.closeAll()`, which ends every dialog left and therefore closes
every media session. Closing the dialog table first is what keeps an INVITE
handler that is still in flight (sipgo runs handlers on their own goroutines,
which `Run` does not wait for) from allocating media after shutdown began or
leaking it (audit P2-EDG-027): `begin` refuses a new dialog (the INVITE is
answered 503 + `Retry-After: 30`, `drainRetryAfter`, reason `shutting_down`),
the allocation paths check `dialog.open()` first, and `attach` closes a
session it can no longer hand to a live dialog.

`byeOnShutdown` (`edge.go`) then ends every confirmed call with reason
`shutdown` (`terminated_by=proxy`) and sends a BYE to both of its ends with
`byeBothEnds` (`indialog.go`), the same proxy-originated BYE the media
watchdog and `ack_timeout` send, while the listeners and stream connections
are still open, so each BYE leaves by the socket or connection its end is
reached on. It returns once every BYE is answered or has failed, or after
`shutdownByeWait` (`edge.go`, 2 s), whichever comes first: a fixed bound, not
scaled with the number of calls, since every BYE goes out at once. An end
that has not answered by then is left to its own timers. Early dialogs get no
CANCEL: `closeAll` ends them without a word to either end, as before, and
also a call answered during the wait (it was early when the BYEs went out).
Nothing waits for calls to finish (that is drain's job). A second
SIGINT/SIGTERM during the wait ends the process at once, as above.
`defer sh.Close()` on the shield (and the sipgo client and user agent) fires
after all of this.

**Admin**: on `ctx.Done()`, `Server.Run` (`admin/server.go`) drains in-flight
HTTP requests on both the TCP listener (if any) and the control socket server
(if bound) under a fresh **5 s** timeout (`adminShutdownTimeout`,
`controlsocket.go`). After the control server shuts down, it removes its socket
file only if `os.SameFile` confirms the path still points to the inode this
process bound (`Server.bindControlSocket`, `controlsocket.go`). It then cancels
the health ticker and waits for every goroutine it started before returning.

**HEP sender**: when the mirror is on, `closeHEPSender` runs after `g.Wait()`
(a `defer` in `app.Run`), so every component has stopped sending first. It
flushes the queue for at most 3 s and then drops what is left
(`hep.Sender.Close`, counted in `freesbc_hep_packets_dropped_total`).

**Shield.Close**: cancel the prune loop and wait for it. Bans are in memory
only, so none survive the process.

Exit codes (`codeExitTable`, `cmd/freesbc/cli_output.go`; full table in
[docs/cli.md](cli.md#exit-codes)): `0` on a clean shutdown or success, `1` on
any fatal component error, bad config or failed check, `2` on a usage error,
and `3`–`6` (`conflict`, `blocked`, `unreachable`, `not_applied`) for
mutations and runtime commands.

---

## 5. Configuration

`docs/config.md` documents every key, default, validation rule and reload
class. This section is the mechanism.

`config.Parse` (`internal/config/loader.go`) runs four steps in order:

1. `unmarshalStrict`: `yaml.UnmarshalWithOptions(data, &c, yaml.Strict())`;
   **unknown keys are errors**, formatted with line numbers via
   `yaml.FormatError`. A panic inside go-yaml is recovered and reported as a
   parse error.
2. `expandEnv`: `${VAR}` is expanded in every string field of the decoded
   struct. It runs after unmarshal, so parse errors never echo a secret, and
   expanded values are never written back to disk. It records what it
   substituted (`envRedaction`) so `validate` can keep expanded values out of
   its error messages.
3. `withDefaults` (`schema.go`): `public.bind`, `rtp`, `shield.*`.
4. `validate` (`validate.go`): collects every problem and returns them
   joined, one per line. It does no locality check and opens no file;
   `edge.Run` checks that the bind addresses are local, and certificate files
   are opened at bind.

`config.Store` (`store.go`) publishes immutable `*Config` snapshots through an
atomic pointer. Code reads `store.Current()` at the point of use, once per
unit of work. `config.Watch` is the only caller of `Store.Replace`; the
running process never writes the file: the operator or `freesbc config`
edits it and the watcher reloads it (§4.4). The edge reads restart-only values from its `boot` snapshot and the
shield reads its hot values per check. Custom scalar types (`Duration`,
`PortRange`, `RateLimit`) are in `internal/config/types.go`.

## 6. SIP processing — carrier path

The carrier path is the edge plane's third kind of far end, next to registered clients and the switch. It carries SIP between the switch (FreeSWITCH or Asterisk, on the private LAN) and carriers (on the public internet), in both directions. FreeSBC is a stateful proxy on this path too, not a B2BUA: Call-ID, tags and CSeq pass through, the Request-URI is never rewritten on the way to a carrier, and FreeSBC holds no carrier credential. What differs from the client path is topology hiding (§6.6): nothing sent toward a carrier names a private address.

Carrier traffic uses the fixed private socket `private.ip:5060` toward the switch and, toward the carrier, the transport of its `edge.carriers` entry: UDP (the public UDP listener, `edge.listen.udp`, required by a `udp` carrier), TCP or TLS. For a `tcp` or `tls` carrier FreeSBC dials the connection itself (§6.10); the matching `edge.listen.tcp|tls` is needed only for the carrier's own inbound connections (`validateCarriers`, `internal/config/validate.go`).

Code lives in `internal/edge`: `carrier.go` (classification, `inviteToCarrier`, `optionsToCarrier`), `carrierdns.go` (directory), `carrierclamp.go` (which DNS-answer addresses the directory refuses), `carrierreg.go` (registration table and `registerToCarrier`), `carrierconn.go` (outbound tcp/tls connections), `hide.go` (topology hiding), plus the carrier branches in `invite.go`, `indialog.go`, `admission.go`, `arrival.go` and `forward.go`.

### 6.1 Classification of switch-originated requests

A request that arrives on the private socket without a To tag is classified by its Request-URI alone, never by registration state (`classifySwitchRequest`, `internal/edge/carrier.go`). In order:

1. The Request-URI, or the topmost Route that does not name FreeSBC (`firstForeignRoute`, `carrier.go`), carries an `fsbc` URI parameter: `targetClient`. Whether the token is live is the client path's business (an unknown token is a 404 there).
2. The Request-URI host[:port] equals an `edge.carriers` entry: `targetCarrier`, with the carrier's name. The match key is `carrierKey` (`carrier.go`): host lower-cased without a trailing dot, literal IPs in canonical form, port defaulting to 5060. The map is the `uris` of the carrier snapshot the request took (`carrierView`, `carrierdns.go`; §6.4), and the handler goes on with that snapshot.
3. The Request-URI names one of FreeSBC's own signaling addresses (`topology.isSelf`, `internal/edge/topology.go`): `targetSelf`.
4. Anything else: `targetNotFound`. FreeSBC is never an open relay for the switch.

Routes naming FreeSBC itself are skipped (loose routing): `stripOwnRoutes` (`forward.go`) removes every leading Route that matches `isSelf` before a request is forwarded. There is no registration-based fallback (no AoR lookup).

What each handler does with the result:

| Method | `targetClient` | `targetCarrier` | `targetSelf` | `targetNotFound` |
|---|---|---|---|---|
| INVITE | `inviteToClient` | `inviteToCarrier` (`carrier.go`) | 404 | 404 (`invitePrivate`, `carrier.go`) |
| REGISTER | 404 | `registerToCarrier` (`carrierreg.go`) | 404 | 404 (`onRegister`, `edge/register.go`) |
| OPTIONS | 200 locally (an unknown token → 404) | `optionsToCarrier` (`carrier.go`); 503 while draining | 200 locally; 503 while draining | 404 (`onOptions`, `edge.go`) |
| SUBSCRIBE | `subscribeToClient` (`subscribe.go`); a token naming no binding → 404 | 405 | 404 | 404 |
| BYE, INFO, NOTIFY, MESSAGE | `directionFor` by token (no binding → **481**; a MESSAGE → **404**, both in `onInDialog`, `indialog.go`) | 405 | 404 | 404 (`onInDialog`, `indialog.go`) |
| REFER | 481 (no To-tag) | 481 | 481 | 481 (`onInDialog`, `indialog.go`) |
| any other method (PUBLISH) | 405 (`onNoRoute`, `edge.go`) | 405 | 405 | 405 |

An OPTIONS with a To tag is answered locally without classification or drain check (`onOptions`, `edge.go`). A switch request that has a To tag takes the in-dialog path (§6.7), where the dialog record, not the Request-URI, decides the direction.

### 6.2 Inbound path: carrier to switch

An out-of-dialog INVITE that arrives on a public listener goes through admission (`admitPublicInvite`, `internal/edge/admission.go`), in this order:

1. Its exact transport and IP:port is a live client registration (`Location.HasSource`): `srcClient`. A registration wins over a carrier source, so a client behind a carrier's address is never sent down the carrier path.
2. Its source is a carrier source on the right transport: `srcCarrier`, with the carrier's name. A resolved `edge.carriers` address counts only when the request arrived over that carrier's own transport (`carrierFor(src, network)`), so a tls carrier's IP over UDP is not admitted; an `edge.carrier_sources` entry matches by IP on any public transport.
3. Otherwise `srcDrop`: silent drop, counted as `freesbc_edge_admission_drops_total{reason="invite_not_admitted"}` (`onInvite`, `internal/edge/invite.go`).

The carrier source set for the shield (`carrierSnapshot.isSource`, `internal/edge/carrierdns.go`, IP only, so a carrier is rate-limited by `carrier_rate_limit` and never banned on any transport; its per-socket rate floor is `carrierSnapshot.isAddress`, an exact resolved address on the carrier's own transport, never these IP-only prefixes) is `edge.carrier_sources` plus the host prefix of every literal-IP carrier plus every resolved address of the DNS-name carriers (§6.4). `carrierFor` (`carrierdns.go`) names the carrier: an exact IP:port match against a resolved address wins; otherwise the first entry (sorted by name) with that IP; otherwise a source inside `carrier_sources` that matches no entry is named `unknown`.

`inviteToUpstream` (`invite.go`) serves both clients and carriers; a non-empty carrier name selects the carrier behaviour:

- Destination: the chosen node's carrier address, `<node IP>:<edge.switch_carrier_port>` (default: the node's own `edge.switch` port), never the client port (`endpoint.carrierAddr`, `topology.go`; the port is set in `buildTopology` (`topology.go`) and `inviteToUpstream`, `invite.go`). Client traffic never goes to the carrier port, so the switch may run an unauthenticated profile there.
- Node choice (in `inviteToUpstream`, `invite.go`): when the Request-URI carries a carrier-registration token that names a live binding (§6.8), the call goes to that node only, with the Request-URI replaced by the switch's original Contact (`out.Recipient = pinned.contact`, in `inviteToUpstream`, `invite.go`), so the switch can identify the call by its registration line (Asterisk `line=yes`, FreeSWITCH `${sip_gateway}`). There is no failover in that case. With no token, or an unknown or expired one (logged at WARN), the node is chosen by the hash-user pool over the lower-cased Request-URI user, i.e. the DID (`carrierHashUser`, `carrier.go`; Request-URI user, else To user, else Call-ID), with the same cooldown-ordered retry as the client path, and the Request-URI is left unchanged.
- FreeSBC appends `X-FreeSBC-Carrier: <name>` after `prepareForward` (`forward.go`), in `inviteToUpstream` (`invite.go`); `unknown` for a carrier-source address that matches no entry. The same stamp is added to ACK, re-INVITE and other in-dialog requests from a carrier (`stampCarrier`, `carrier.go`), which also counts them in the metric.
- The Contact toward the switch is FreeSBC's private address, the Record-Route is the usual RFC 5658 double pair, and the SDP is built from scratch with a private anchor port (the standard upstream offer, `buildUpstreamOffer`). Responses go back through `respToCarrier` (§6.6).
- Carriers are exempt from the per-source early-call cap `maxEarlyPerSource` (`invite.go`). `shield.carrier_rate_limit` bounds them instead, and the shield never scanner-bans a carrier source (`Shield.CheckScanner`, `internal/shield/shield.go`). The predicate is the live directory snapshot (in `Server.Run`, `edge.go`).
- A request from a carrier source that matches no dialog record and is not an INVITE (an ACK or BYE for a call whose record is gone) takes the in-dialog fallback: hashed by the DID to a node's carrier address, with the same Request-URI restoration and stamp (`directionFor`, `indialog.go`; `restoreCarrierRURI`, `hide.go`). `carrierFallback` (`carrier.go`) is the test: a carrier source that is not an exact live registration address.

A public OPTIONS from an admitted source (live registration, carrier source or a live dialog's To tag; otherwise dropped silently as `options_not_admitted`), including a carrier's keepalive, is answered locally and never reaches the switch (`onOptions`, `edge.go`); while draining (§7.1) an out-of-dialog one from a carrier source (not also a live registration) is **503** + `Retry-After: 30`.

```mermaid
sequenceDiagram
    participant C as Carrier (public)
    participant F as FreeSBC
    participant S as Switch (private)
    C->>F: INVITE sip:<token or DID>@public.ip (from a carrier source)
    Note over F: admit, pick node, allocate public+private anchor,<br/>SDP built from scratch
    F->>S: INVITE to node:switch_carrier_port<br/>X-FreeSBC-Carrier: name, Contact: private.ip:5060
    S-->>F: 180 / 200 (Record-Route private.ip)
    F-->>C: 180 / 200 (Contact public.ip, no private Record-Route)
    C->>F: ACK / BYE (Route: public.ip)
    F->>S: ACK / BYE (to carrier port, stamped)
```

### 6.3 X-FreeSBC-* headers

Every header whose name starts with `x-freesbc-` (any case) is internal. Only FreeSBC adds them, and only on the private side:

- On arrival (`arrivalMarker.take`, `internal/edge/arrival.go`) every occurrence is stripped from a request before a handler sees it, public or private. The request is cloned when it carries one, because sipgo's own goroutines still read the original. The only one believed is the `X-FreeSBC-Arrival` marker that the read filter inserts on the trusted socket (`arrivalMarker.stamp`, `arrival.go`); it is the first occurrence compared in constant time, and it also is stripped.
- On every forwarded request (`prepareForward`, `forward.go`) and every relayed response (`relayResponseHide`, `forward.go`) `stripInternalHeaders` runs again, so a switch that echoes one cannot pass it to a public peer. What FreeSBC adds for the switch (`X-FreeSBC-Carrier`, the `carrierHeader` (`carrier.go`) constant) is added after that.

### 6.4 Carrier directory

`edge.carriers` is both the allowlist of destinations the switch may use and the source of the carrier source set. `carrierDirectory` (`internal/edge/carrierdns.go`) resolves it:

- A literal-IP entry is static: one address, the entry's port.
- A DNS-name entry without a port resolves through SRV ordered by priority and RFC 2782 weight (`orderSRV`, `carrierdns.go`), then A/AAAA per target (the SRV name is `_sip._udp`, `_sip._tcp` or `_sips._tcp` for a udp, tcp or tls carrier, `srvName`); with no SRV record it falls back to A/AAAA on the carrier's default port, 5060 (5061 for tls; `Carrier.DialPort`). An entry with an explicit port skips SRV and resolves A/AAAA only (RFC 3263 §4.2; `carrierDirectory.resolve`, `carrierdns.go`).
- Resolution runs on the public side only; the switch is never asked and the private leg does no DNS.
- Every address of an answer, A/AAAA or SRV target, passes the carrier address clamp (`carrierAddrPolicy.refuses`, `internal/edge/carrierclamp.go`) in `carrierDirectory.hostAddrs` (`carrierdns.go`), before the targets are joined and the first address is taken: unspecified (and `0.0.0.0/8`), multicast and the IPv4 broadcast, loopback, link-local, FreeSBC's own addresses (`public.ip`, `public.bind`, the private SIP socket's address) and the IP of every switch node in the current pool, live or retiring (`Server.isSwitchIP`, `topology.go`, §7.6), are refused always; RFC 1918, ULA and CGNAT unless `public.ip` is itself private or CGNAT (`config.PrivateOrCGNAT`, `internal/config/validate.go`, the same condition as `publicDestPolicy`, `edge/mediapool.go`). Loopback is lifted only when `public.ip` or `public.bind` is loopback, the rule `newMediaPools` (`edge/mediapool.go`) applies to `AllowLoopback`; there a loopback answer also skips the own and switch checks, since a single-host lab shares 127.0.0.1 between FreeSBC, the switch and the carrier. There is no config key. A refused address is neither a destination nor a carrier source; it is logged at WARN with the carrier, the address and its class once, then at Debug while later answers still carry it (`carrierDirectory.logRefused`, `carrierdns.go`). An answer the clamp empties is a failed lookup whose error names each refused address and class (`refusedError`, `carrierclamp.go`), so the last good set is kept and `carrier_dns:<name>` (§13.6) is raised. Literal-IP entries are never clamped. A reload that changes the switch nodes passes every cached answer through the clamp again (`carrierDirectory.reclamp`, `carrierdns.go`), so an address that is now a node's stops being a destination and a source at once; an entry it empties is failing until its next lookup.
- A good answer is cached `carrierDNSTTL` (`carrierdns.go`) = 300 s; a failed or empty one `carrierDNSNegTTL` = 10 s; one query is bounded by `carrierLookupTimeout` = 3 s. A failed refresh keeps the last good set (`carrierDirectory.refresh`, `carrierdns.go`), logged at WARN once per failure run. A failure at startup is not fatal: the carrier is unresolved, its INVITEs are dropped by admission and requests for it get 503, until a lookup succeeds.
- `carrierDirectory.Run` (`carrierdns.go`), started from `Server.Run` (`edge.go`), refreshes once at start and then every 5 s checks which entries have expired. Each refresh publishes an immutable `carrierSnapshot` through an atomic pointer, so admission and the shield read it without locking.
- What the two keys say is a `carrierView` (`carrierdns.go`): the carrier list sorted by name and a map of it by name, the Request-URI map of §6.1, `edge.carrier_sources`, and each tls carrier's `tls.Config` (`carrierTLSConfig`, `carrierconn.go`). `newCarrierView` (`carrierdns.go`) builds it in `edge.New` and in each reload that changes either key (§4.4), and every snapshot embeds the view it resolves, so one load gives a request the config and its resolution in step. A request takes the snapshot once and passes it down (`onInvite`, `invite.go`; `onRegister`, `edge/register.go`; `onOptions`, `edge.go`), so it is classified, routed and given its SRTP policy (`legSRTPPolicy`, `edge/sdes.go`) by one view, and a dialog keeps what it got; the dial in `requireFlow` (`forward.go`) reads the snapshot current when it sends. A reload's view is published at once by `carrierDirectory.swap` (`carrierdns.go`): the cache of a DNS-name carrier whose whole `config.Carrier` value is unchanged is kept, that of one that changed or left is dropped, so its old addresses stop being a destination and a source at once, and a lookup for it still in flight is discarded when it returns (`carrierDirectory.apply`, `carrierdns.go`). The swap then wakes `Run`, which resolves the new DNS-name carriers at once rather than at the next tick; until that lookup returns, a request to such a carrier gets 503, as at startup. Nothing live is torn down (§6.10 for connections; a removed carrier's registrations expire on their own).
- A request to a carrier goes to the first resolved address only (`carrierDest`, `carrierreg.go`). There is no failover across SRV targets or addresses inside FreeSBC; line selection and failover belong to the switch. The order of a resolved set is re-drawn at each refresh (weighted-random within a priority), so the first address can change every 300 s for a name with several equal-priority targets.

### 6.5 Outbound path: switch to carrier

The switch uses FreeSBC as its outbound proxy and addresses the carrier in the Request-URI. After classification (§6.1) the request is forwarded to the carrier's first resolved address from the public UDP socket.

**INVITE** (`inviteToCarrier`, `carrier.go`): a single attempt, shaped like `inviteToClient`.
- No resolved address, or no public UDP side: 503. An offer with no SDP body: 488 (FreeSBC would otherwise be the offerer toward the carrier).
- `beginDialog(planePrivate)`, `d.setCarrier(name)`: the dialog records the carrier (`dialog.setCarrier`, `dialog.go`).
- Media is anchored on both legs. `buildPublicOffer(d, body, false)` builds the offer for the carrier on a public anchor port; the switch is answered from a private anchor port. Both SDPs are FreeSBC's own (`internal/sip/sdp.Build`). The carrier leg is always the plain RTP relay (`calleeCarrier`, `invite_leg.go`).
- The Request-URI is the switch's, unchanged. The Contact is FreeSBC's public address with the From user (built in `inviteToCarrier`, `carrier.go`).
- Failure to send is 503; a transaction timeout is 408. A CANCEL from the switch cancels the carrier INVITE like any proxied call.

**REGISTER** (`registerToCarrier`, `carrierreg.go`): see §6.8. The Request-URI, Authorization and Call-ID are untouched; the digest the switch computed covers them. `401`/`407` challenges and the retried REGISTER pass through untouched (in `registerToCarrier`, `carrierreg.go`): the switch holds the account and FreeSBC holds no credential.

**OPTIONS** (`optionsToCarrier`, `carrier.go`): while draining (§7.1) answered **503** + `Retry-After: 30` locally and not forwarded; otherwise proxied to the carrier with hiding, the answer relayed back; 503 when unresolved, 504 on timeout (32 s).

Every other out-of-dialog method gets 405 (table in §6.1). The send address of every forwarded request is the carrier's resolved address and the sending socket is the public UDP listener.

### 6.6 Topology hiding

Topology hiding covers every public leg: carriers (issue #96) and registered clients (issues #166, #167). No public party sees `private.ip`, an `edge.switch` address or the switch's identity. The rules live in `hide.go` and one set serves both kinds of far end; the two differ only in the header allowlist, which applies to clients alone (a carrier legitimately receives the switch's dialplan headers, such as `P-Charge-Info` or an account `X-` header, and a blanket strip would break billing). A request toward a public party is built by `prepareForwardFor` (`hide.go`): `prepareForward` first, then `hideToPublic` (`hide.go`), with `hideKind` `hideCarrier` or `hideClient` (`prepareForwardHidden` (`hide.go`) is the carrier shorthand).

**Request toward a public party** (a carrier's out-of-dialog REGISTER, INVITE, OPTIONS and every in-dialog request of a carrier dialog that leaves on the public side; a switch-originated INVITE, SUBSCRIBE, MESSAGE or NOTIFY to a client and every in-dialog request toward a client):

| Header | Rule |
|---|---|
| Via | Every Via the switch added is removed; the only one is FreeSBC's public Via (`hideToPublic`, `hide.go`). `annotateVia`'s `received=` therefore never reaches a client either. The switch's own Vias are kept in the original request and restored on the response (below). |
| Record-Route | All removed; only FreeSBC's public entry is added, and only when the request opens a dialog (`recordRoute` true: INVITE, SUBSCRIBE; `hideToPublic`, `hide.go`). |
| Route | FreeSBC's own entries were stripped by `prepareForward`. On an out-of-dialog request every remaining Route is removed, since switch-preloaded routes may be private. On an in-dialog request the remaining Routes are the route set learned from the far end's own Record-Routes and are kept (`hideToPublic`, `hide.go`). |
| Contact | FreeSBC's public address when present (`hideToPublic`, `hide.go`); the INVITE's is built in `inviteToCarrier` and `inviteToClient`; a carrier REGISTER carries the rewritten binding (§6.8). |
| From, To | The URI host is rewritten to `public.ip` (port dropped) when it is `private.ip` or the IP of a switch node, live or retiring (`maskIdentity`, `hide.go`; `isSwitchHost`, `hide.go`; §7.6). User, parameters and tags are kept. A carrier domain or any other host is left alone. |
| P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID, Diversion, History-Info, Referred-By, Refer-To, Call-Info, Alert-Info, Error-Info | The same host rewrite, applied to every `sip:`/`sips:` URI in the value by regexp (`identityHeaders`, `hide.go`; `uriHostRe`, `hide.go`). The host stops at `?`, so the `Replaces` escaped in a Refer-To URI is untouched. A `Replaces` header carries only a Call-ID and tags and needs no masking. |
| Every other header (clients only) | Removed unless it is in `clientHeaderAllowlist` (`hide.go`, applied by `filterToClient`, `hide.go`): the RFC 3261 core and the headers a client acts on (Contact, Record-Route, Route, Content-*, Expires, Allow, Supported, Require, RSeq, RAck, authentication headers, Event and Subscription-State, Refer-To, Referred-By, Replaces, Session-Expires, Min-SE, Retry-After, Reason, Privacy, Accept*, Date, Subject, Call-Info, Alert-Info, Diversion, History-Info, P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID and similar). Server, User-Agent, Warning, Organization, every `X-` header and every other `P-` header are dropped. |
| X-FreeSBC-* | Removed (§6.3). |
| Call-ID | Untouched: the switch's Call-ID reaches the far end (its host, if any, is the switch's business; see `docs/edge.md`). |
| Body | Rebuilt from scratch; no body carries a foreign address. |

Max-Forwards is decremented as on any proxied request; a zero Max-Forwards is 483.

**Response to the switch** (`respToSwitch`, `hideResponse`, `hide.go`): the far end's answer to a request the switch sent, from a carrier or a client. FreeSBC's public Via is popped (an empty Via list is allowed here, `popOwnVia`, `forward.go`); then the switch's original Vias are restored from the request FreeSBC kept (`orig`), so its transaction matches and its branch is its own; From and To addresses are restored to the originals (tags stay as answered), undoing the identity masking. Nothing is stored beyond the original request, which the relay loop already holds for the life of the transaction. The Contact is FreeSBC's private address (`relayInviteResponse`, `invite_leg.go`). For an INVITE's 1xx/2xx, FreeSBC's private Record-Route is inserted right after the public one the far end echoed, or at the end of the list if it dropped it (`addPrivateRecordRoute`, `hide.go`; call site `relayInviteResponse`, `invite_leg.go`). The switch, as UAC, reverses the list, so its route set starts at `private.ip:5060` and its in-dialog requests reach the private socket.

**Response to a client** (`respToClient`, `hideResponse`, `hide.go`): the switch's answer to a request a client sent (INVITE, REGISTER, SUBSCRIBE, MESSAGE and every in-dialog request). Every Record-Route that names the private socket, or a switch IP other than a FreeSBC public listener, is removed, so FreeSBC's private entry (which the switch echoes) and any entry the switch adds never reach the client; the client's own proxies' entries stay (`hideRecordRoutesToClient`, `hide.go`). From, To and the identity headers get the host rewrite of the table above. A Contact, on any response that has one (a 2xx or 3xx to BYE, INFO, NOTIFY, REFER, MESSAGE, UPDATE or a re-INVITE included), is FreeSBC's public address; a REGISTER response is the exception, because its Contact list is the client's own bindings, which `restoreContact` puts back (`restoreContact`, `edge/register.go`). Finally `filterToClient` applies the allowlist, which is what drops Path, Service-Route and P-Associated-URI from a REGISTER 200 and the Server, User-Agent and Warning headers from everything. A digest challenge (WWW-Authenticate, Proxy-Authenticate) and the client's Authorization pass verbatim: the realm may name the switch's domain, but the digest the client computes covers it, so rewriting it would break the credential. Keep the realm a name that is safe to show (a domain, not the switch's IP).

**Identity restored toward the switch.** A far end echoes the masked From and To in its own in-dialog requests (a client's BYE, a carrier's re-INVITE). So that the switch sees its own URIs, `restoreIdentity` (`hide.go`) maps each of the two tags back to the real address the record kept: the dialog's `callerURI` and `calleeURI` (`dialog.uriForTag`; `calleeURI` is updated from the switch's 2xx To, `setCalleeURI`, `dialog.go`, called from `relayInviteResponse`, `invite_leg.go`; the early dialog's per-tag To, `setForkTo`, `dialog.go`, called from the same function) and the subscription's `subURI` and `notURI`. It runs from `restoreToSwitch` (`indialog.go`) for re-INVITE, ACK and every other in-dialog request, and from `forwardInSubscription` for a request on a subscription. `restoreURI` (`hide.go`) rewrites an address only when the record's host is a switch address, the user is the same and the host is `public.ip`, so a host the far end legitimately chose is never touched. A request with no record (a dialog already gone) is forwarded as received.

**Client legs** follow the same rules (issues #166, #167). `inviteToClient` and `subscribeToClient` build their request with `prepareForwardFor` (`hide.go`) and `hideClient`, in `inviteToClient` (`invite.go`) and `subscribeToClient` (`subscribe.go`), and the leg's response mode is `respToSwitch`, set in `inviteToClient` (`invite.go`); a client-originated INVITE uses `respToClient`, in `inviteToUpstream` (`invite.go`), so does REGISTER, in `pumpRegister` (`edge/register.go`), a public MESSAGE, in `onMessage` (`edge/message.go`), and a SUBSCRIBE (`relaySubscribe`, `subscribe.go`). The client's response to a switch-originated INVITE or SUBSCRIBE gets FreeSBC's private Record-Route inserted as for a carrier, so the switch's route set still starts at `private.ip:5060`. In-dialog routing needs nothing else: FreeSBC matches a dialog on Call-ID and both tags, `stripOwnRoutes` removes whichever of its own Routes a request carries, and the Request-URI is retargeted to the far Contact.

**Carrier-originated request that goes to the switch** keeps the normal double Record-Route toward the switch (it is a private-side message; nothing is hidden from the switch). **The response to the carrier** (`respToCarrier`, `hideResponse`, `hide.go`) has any Record-Route naming the private socket removed and its Contact, if present, replaced by the public address, so no private address leaves in a response either.

`hideLeg` (`hide.go`) selects the mode per request: toward a public party, `hideCarrier` for a request whose dialog (or, with no record, whose source) is a carrier's and `hideClient` otherwise, each with response mode `respToSwitch`; from a public party, no request hiding and `respToCarrier` or `respToClient` the same way.

### 6.7 In-dialog requests on a carrier dialog

A dialog is matched on Call-ID plus both tags (§7.7). `dialog.carrier` is set for both directions (`inviteToCarrier`, `inviteToUpstream`). ACK, CANCEL, BYE, re-INVITE, PRACK, UPDATE, INFO and NOTIFY in a carrier dialog take the same hiding rules because they leave through `prepareForwardFor` (`hide.go`) and `relayResponseHide` (`forward.go`): `onAck` (`indialog.go`), `onInDialog` (`indialog.go`), `onReInvite` (`indialog.go`). The same handlers hide a client dialog (`hideClient`). The Request-URI of a forwarded in-dialog request is the far end's own Contact (`retargetInDialog`, `indialog.go`). The metric `freesbc_edge_carrier_requests_total` counts requests toward the carrier (`noteOutbound`, `hide.go`) and toward the switch (`stampCarrier`, `carrier.go`).

The media-ended BYE FreeSBC sends on its own behalf (`sendMiddleBye`, `indialog.go`) masks the From and To hosts the same way whenever its target is on the public side, a carrier or a client; toward the switch it carries the real pair from the dialog record (`byes`, `dialog.go`).

Carrier-originated in-dialog requests are restored toward the switch (`restoreToSwitch`): the carrier echoes the masked host it was given, and the switch gets its own address back wherever the dialog record knows it. Responses restore the original form on requests the switch originated (`respToSwitch`).

### 6.8 Carrier registration token

The switch REGISTERs its gateway at a carrier through FreeSBC (`registerToCarrier`, `carrierreg.go`). The carrier must later send inbound calls to a Contact that reaches FreeSBC, and FreeSBC must know which switch node registered it and what the switch's own Contact was.

- The switch node is the `edge.switch` node at the request's source address, else the first live node by name whose IP equals the source's (`switchPool.switchNodeFor`, `carrierreg.go`). A node a reload removed (§7.6) is named only for an un-REGISTER (`Expires: 0` or the wildcard, `requestedExpires`, `edge/register.go`), whose `2xx` only removes, so the carrier stops sending to its Contact; any other REGISTER from it is answered 503.
- The Contact toward the carrier becomes `sip:<user>@public.ip:<port>;fsbc=<token>` (plus `;transport=tcp|tls` for those carriers; the port is the carrier transport's listener port, else its default, `carrierSide`) (`carrierContactURI`, `carrierreg.go`). Its header parameters (`expires`, `q`) are kept; only the address changes. A wildcard `Contact: *` with `Expires: 0` goes upstream as is; a wildcard that is not a lone un-REGISTER is 400.
- The token is `base32(sha256(node || "\n" || contact))` truncated to 26 characters, lower-cased (`carrierToken`, `carrierreg.go`). It is deterministic, so a FreeSBC restart does not strand the Contact the carrier holds: the switch's next refresh recreates the same token. It is an identifier, not a secret: anyone who can guess a node name and a Contact can compute it, so in principle it can be brute-forced to learn the switch's Contact; the carrier path admits only carrier sources.
- On a `2xx` the binding `token → {carrier, node, original Contact, expiry}` is stored for the expiry the carrier granted (`GrantedExpires`, `internal/sip/register.go`, matched on this token's Contact). A `200` to `Expires: 0`, or a granted expiry of 0, removes it; a wildcard un-REGISTER removes every binding of that node at that carrier (`removeNode`). Challenges and failures change nothing. The response's Contact is restored to the switch's original with the granted expiry (`restoreContact`, `edge/register.go`).
- The table (`carrierRegTable`, `carrierreg.go`) is in memory and is separate from the client `Location`: a client token is random and names a public client, a carrier token is derived and names a switch registration, and neither lookup resolves the other's token. Expired bindings are not found by `lookup` and are reclaimed by a 30 s ticker (`Server.Run`, `edge.go`, `carrierRegTable.prune`, `carrierreg.go`).
- On a carrier request (`carrierRURI`, `carrierreg.go`) a token that names a live binding on a live node of the switch pool selects that node and restores the Contact (§6.2). A binding on a node a reload removed is treated as unknown from the reload on: that node can bridge no new call (§7.6), so the request is hashed over the live nodes. Because the table is memory only, a request that arrives after a restart and before the switch's next REGISTER refresh finds no binding and is treated as addressed to the DID.

```mermaid
sequenceDiagram
    participant S as Switch
    participant F as FreeSBC
    participant C as Carrier
    S->>F: REGISTER sip:carrier (Contact: sip:gw@switch)
    F->>C: REGISTER (public Via, Contact: sip:gw@public.ip;fsbc=T)
    C-->>F: 401 (challenge)
    F-->>S: 401 (untouched, Vias restored)
    S->>F: REGISTER + Authorization
    F->>C: REGISTER + Authorization
    C-->>F: 200 (Contact fsbc=T; expires=3600)
    Note over F: store T -> {carrier, node, sip:gw@switch, now+3600}
    F-->>S: 200 (Contact: sip:gw@switch)
```

### 6.9 Observability and admin

- Metrics: `freesbc_edge_carrier_requests_total{carrier,direction,method}` (`direction` is `inbound` for carrier to switch, `outbound` for switch to carrier; `Metrics.CarrierRequest`, `internal/edge/metrics.go`, exported by `collector`, `internal/admin/metrics.go`) and `freesbc_edge_carrier_registrations{carrier}`, the live registration count per configured carrier with zeros included (`SetCarrierRegistrations`, `edge/metrics.go`; `publishCarrierRegistrations`, `carrierreg.go`). Admission drops count in `freesbc_edge_admission_drops_total`.
- The carriers' resolution state and the switch's carrier registrations are listed by `GET /api/carriers` and `GET /api/carrier-registrations` (§13.3).
- The call list names the ends of a carrier call as `carrier:<name>` and `switch:<ip:port>` (`dialogTable.calls`, `dialog.go`).
- The redacted config view shows `edge.carriers` (`redactCarriers`, `internal/admin/redact.go`).

### 6.10 Stream transports to and from carriers

A `tcp` or `tls` carrier is a destination FreeSBC resolved from `edge.carriers`, so it is the one stream peer FreeSBC dials (a client's flow is never dialed, §7). Every request to a carrier passes `requireFlow` (`forward.go`): when sipgo's pool holds no connection to the destination and the destination is a resolved address of a carrier of that transport (`carrierTarget`), `carrierConns.ensure` (`carrierconn.go`) opens one.

sipgo v1.6.0 (like v1.4.3) dials a stream destination itself, but with one process-wide `tls.Config` and the destination host it was given (the IP, here), so it cannot carry a per-carrier server name, root set or client certificate. FreeSBC therefore dials, handshakes and verifies the connection (`carrierTLSConfig`: `MinVersion` TLS 1.2, `ServerName` the configured host, `RootCAs` from `ca_file` when set, else the system roots, `Certificates` from `client_cert`/`client_key`; no skip-verify), wraps it in the `streamConn` every accepted connection gets (§7: write deadline, message framer and read deadlines, per-IP and global caps, metrics) and hands it to sipgo through a `dialListener` served beside the public listeners (`Run` appends `carrierConns.listeners()`). `newCarrierConns` (`carrierconn.go`) builds both, tcp and tls, so the first stream carrier a reload brings needs no new goroutine. sipgo's own `Serve` loop then pools it under the carrier's address and reads it, so responses reach the transaction layer and the carrier's requests on it reach the ordinary handlers. The sipgo user agent's own TLS config trusts nothing (`edge.go`), so a dial sipgo makes itself in a race with a closing connection fails closed. A lost connection leaves the pool through sipgo's read loop and the next request dials again, unless a reload removed or moved the carrier: `carrierSnapshot.carrierTarget` (`carrierconn.go`) then no longer names the address, so the request fails and nothing is dialed; such a connection is no carrier source either, so the idle timeout closes it once no dialog uses it. Dials to one address are serialised. Shutdown closes the pool (`UserAgent.Close`) and the unread `dialListener` queue. Certificates are loaded with the carrier view (§6.4), so a bad `ca_file` or client pair fails startup or the reload; a dial uses the TLS config of the snapshot that named the carrier, and an open connection keeps its handshake.

The leg's `side` is the carrier transport's public side (`carrierSide`): the listener's, or, for a tcp/tls carrier with no listener, a synthetic side at the default port marked `outbound` (§7.2), whose Via carries `;alias` (RFC 5923). Via, Record-Route and Contact therefore name `TLS`/`;transport=tls`, and the usual double Record-Route covers the udp switch leg.

Inbound admission (§6.2) uses the transport the request arrived on (`req.Transport()`), which is the carrier's for both an accepted connection and one FreeSBC dialed. A carrier source is exempt from the stream idle timeout (`streamBusy`) and shares the per-IP cap of 256. Limits: a TLS 1.3 server that rejects FreeSBC's client certificate after the client handshake has completed is noticed only when the connection fails, so the call times out (408) rather than being refused at once; a request from FreeSBC to a carrier call whose carrier connected to a listener and has since disconnected has no address to dial and fails.

## 7. SIP processing — edge plane (proxy)

The edge plane is a **stateful SIP proxy, not a B2BUA**: Call-ID, From/To
tags and CSeq pass through untouched. It does not use sipgo's dialog
sessions at all; it owns its own `dialogTable`. The switch (FreeSWITCH, or Asterisk)
remains the authoritative registrar and FreeSBC never holds a credential.
Besides registered clients and the switch there is a third kind of far end,
a carrier (§6).

### 7.1 Planes, listeners and direction dispatch

| Side | Transports | Trust |
|---|---|---|
| Public | `udp`, `tcp`, `tls`, `ws`, `wss`, each on `public.bind` and the port set by `edge.listen` | untrusted; full shield treatment |
| Private | `udp` only, the one socket `private.ip:5060` (`config.PrivateSIPPort`); in the single-IP layout that is the public `udp` socket at `private.ip:<edge.listen.udp>` (`Config.PrivateAddr`), and only an `edge.switch` source IP is private | trusted; exempt from the shield |

`side` (`internal/edge/topology.go`) carries `plane`, `transport`, advertised
IP and port, and `laddr` —
the pinned local socket address, set for UDP sides only.
A tcp, tls, ws or wss client is
inbound-only, so its outbound path is the client's own pooled connection and
`laddr` stays zero. FreeSBC never dials a client: `requireFlow`
(`forward.go`) fails a request toward a stream client whose connection is not
in sipgo's pool, because sipgo would otherwise dial the destination (RFC 5626
§5.3: a NAT'd client has no dialable address). `side.uri()` and
`side.recordRoute()` carry `;transport=tcp|tls|ws|wss`, and `side.via()`
names the transport (`SIP/2.0/TLS`), so a leg's Via, Record-Route and Contact
describe the transport it uses; the double Record-Route covers a transport
change between legs. The Request-URI toward a TLS client is `sip:` with
`;transport=tls`, not `sips:`, since `sips:` would require TLS on the
switch leg as well.
`side.via(branch)` adds an empty `rport` parameter on **UDP only** (RFC
3581). `side.recordRoute()` always carries `lr`.

**Read filter** (`Server.readFilter`, `internal/edge/edge.go`, the size
cap of `fsip.ReadFilter(fsip.MaxReadSize, nil)`, then its own `accept` with
the read's arrival computed once and the addresses taken from the
`*net.UDPAddr`/`*net.TCPAddr` without a string round trip): a UDP datagram or
WebSocket frame larger than **24 KiB** is dropped before the parser. The cap
does not apply to a tcp or tls read (`fsip.IsByteStream`): there a read is an
arbitrary chunk of the byte stream, so a message may arrive split over several
reads or several to one, and dropping a chunk would desynchronise sipgo's
stream parser. The stream connection bounds the message instead (§7.1a). The cap sits below sipgo's 32 KiB
read buffer (`TransportBufferReadSize`), which bounds every read, so it can
fire: an oversized datagram or WebSocket frame arrives truncated to 32 KiB
and is dropped here rather than parsed as a partial message
(`MaxReadSize`, `internal/sip/readfilter.go`). The edge has two kinds of socket, told
apart by the **local** address of the read (`fsip.SameListener`'s rule
against the private socket, applied to the read's `*net.UDPAddr` without a
string round trip, `sameListenerAddr`; a TCP, TLS or WS/WSS read on the same
port number is a public read, which is what lets `edge.listen.tcp` sit on 5060 beside the
private UDP socket):

- The **private socket** (`private.ip:5060`, UDP): trusted. Only a switch
  IP (`switchPool.fromUpstream`, the IP of any node in the pool the read
  takes, live or retiring, §7.6) may speak on it;
  any other source is dropped. On Linux the socket also carries a BPF
  ingress filter (`privateSocketFilter`, `privatefilter_linux.go`): only a
  datagram that arrived on the interface owning `private.ip`, or on
  loopback, is queued. Linux's weak host model would otherwise deliver a
  datagram addressed to the private IP and sent into the public NIC here,
  with a spoofed switch source (issue #90). The filter is a no-op off Linux
  and reads `skb->dev->ifindex`, so VRF, asymmetric routing, tunnels and a
  runtime interface change are dropped (docs/edge.md).
- The **shared socket** (single-IP layout, `Server.shared`: the private
  socket address equals the public udp listener's, i.e. `private.ip` equals
  `public.bind` and `edge.listen.udp` is set, on any port: the socket is
  `private.ip:<edge.listen.udp>`, `Config.PrivateAddr`). One socket serves both
  sides, so the local address cannot tell them apart and `trusted` adds the
  source: a UDP read there is `arrPrivate` only if its source IP is a
  switch node's (`fromSwitch`, `switchPool.fromUpstream`), and every other
  source is a **public read** in the full sense of the next item (banned
  check, rate token, malformed scan, admission), not a drop. `trusted`
  is the only place that returns `arrPrivate`, `accept` checks the source
  for any non-public arrival again, and a stream read on the same port stays
  public. No BPF ingress filter is attached (`openListener` applies it to
  `udp-private` only), because public traffic arrives on the same NIC. This
  is a trust model change: it rests on the source IP, which a forged
  datagram reaching the socket carries. The deployment text is
  [edge.md, "Single-IP host behind a 1:1 NAT"](edge.md#single-ip-host-behind-a-11-nat).
- Every **public listener** (UDP, TCP, TLS, WS, WSS): accepted unless the source is
  banned (`shield.Shield.DropBanned(addr:port, transport)`: `BannedFrom`,
  which also matches a UDP per-socket ban, plus one
  `freesbc_shield_drops_total{reason="banned"}` per dropped read; a banned
  stream source has its connection closed on that read) or its rate-limit bucket is
  empty (`shield.Shield.AllowRate`, one token per datagram or WS/WSS frame, from a bucket per
  source IP and transport class with a per-socket floor for a vouched source, §14.1; a
  tcp/tls connection is charged per message it starts, §7.1a, see below). The public plane has no
  source allowlist — phones, browsers and carriers have no single fixed
  address, and the filter cannot tell a request from a response. There is
  **no switch exemption**: the switch does not use a public listener, so a
  public read from its address is a public read.

Who may push an out-of-dialog INVITE or a REGISTER into the switch is
decided after parsing, per request type: INVITE admission (§7.5) and the
REGISTER enumeration limit (§7.4), both in `edge/admission.go`.

One REGISTER check does run in the read filter, after the ban and rate
checks: a public **UDP** REGISTER carrying credentials is scanned raw
(`sip.ScanRegister`, `internal/sip/regscan.go`) and handed to the
credential guard (`registerReplayRead`, `edge/regguard.go`, §7.4), because a
credential retry on the branch FreeSBC has just challenged is a
retransmission to sipgo, which answers it with the cached 401 and never runs
a handler. If that strike bans the source, the datagram is dropped. Every
other read pays only a 9-byte prefix compare.

**Arrival marker** (`edge/arrival.go`). sipgo hands a handler only a
message's *source*, never the local socket it arrived on; only the read
filter sees the socket, and a filter may replace the bytes. So when the
filter accepts a UDP **request** on the private socket (the first non-CR/LF
line does not start with `SIP/`; responses, keep-alives and empty reads are
left alone) it returns a **new** byte slice — sipgo's read buffer is never
written to — with one header line inserted directly after the request line,
using the line terminator that request line uses:

    X-FreeSBC-Arrival: <32 hex chars of a per-process secret>;private

The secret is 128 bits from `crypto/rand`, drawn once in `edge.New`. Public
reads are never stamped. The marker is one of the `X-FreeSBC-*`
headers only FreeSBC adds `internalHeaderPrefix` (`arrival.go`);
the carrier path adds `X-FreeSBC-Carrier` (§6).

`guard` reads and strips the marker **first**, for every request on every
transport, before shield, metrics or handler `arrivalMarker.take` (`internal/edge/arrival.go`). Every
`X-FreeSBC-*` header — the marker itself and any forged one, whatever its
case — is removed (sipgo's `RemoveHeader` is exact-name, so the headers are
found first by an ASCII case-insensitive prefix match on each name, which
allocates nothing; one scan finds the marker and anything to strip). The arrival is trusted only when the first occurrence equals the
`private` value exactly (`crypto/subtle.ConstantTimeCompare`);
anything else — no header, a wrong secret, a client forging the header on a
public listener — is **public**, and is still stripped, so the header can
never be forwarded or echoed. A request that carries the header is *cloned*
and stripped on the copy: the original is shared with sipgo's server
transaction, whose `100 Trying` timer reads its headers from another
goroutine, so editing it in place is a data race. The handler receives
`inbound{src, arr}` (`arr` is `arrPublic` or `arrPrivate`) as its
third argument, so no handler re-derives the plane.

Trust is therefore keyed on the **local socket alone** (with one separate
private socket; the single-IP layout adds the source IP, see §7.1). There is no table
of "known switch source addresses": a datagram that reaches a public
listener from the switch's own address and port — spoofed or not — is a
public datagram and gets no exemption (issue #10, audit P2-EDG-003 and
P2-EDG-021). `switchPool.fromUpstream` (source IP in the switch pool) is
only the source-IP gate the filter applies on the private socket; it
decides nothing on its own. The marker's secret is the trust anchor: it
lives in process memory, is never logged or sent, and a leaked secret would
let a public sender claim the private socket. On the shared socket the
marker is stamped only for a switch source IP.

The private direction switch every handler uses is `inbound.private` (`edge.go`),
`arr == arrPrivate`: the request reached the private
socket.

**`guard`** (`Server.guard`, `edge.go`) wraps every handler: it first grows the
handler goroutine's stack once (`growStack`, a 12 KiB frame entered while the
stack is still shallow, so the runtime copies it straight to 16 KiB instead of
growing it several times deep inside the INVITE, ACK and BYE paths; issue
#173), then reads and strips the arrival
marker (above); a `recover()` that logs the panic, counts
it (`freesbc_sip_handler_panics_total`) and answers 500 **only when the
transaction has not already had a final response** (the handler is given a
`finalTracker` wrapping the server transaction, which records that);
`fsip.SourceAddrPort(req)` (an unparseable source is **silently dropped**
before shield, metrics and handler); then, only for requests that did *not*
arrive on the private socket (`arr == arrPublic`),
`shield.CheckScanner(...)` (the ban re-check and the scanner verdict; the rate token was already charged by the read filter) with a silent return on `Drop` (when the source is banned, its TCP/TLS/WS/WSS connection is also
closed, `closeStream`); then the structural caps (`Server.requestOverCap`,
`structcap.go`; §14.1), a silent return when the request is over one; then
`metrics.RequestIn(method, transport)`, so a request the shield or a cap
dropped is not counted. `RequestIn` folds the method into the methods sipgo
names (INVITE … PUBLISH) and the transport into UDP/TCP/TLS/WS/WSS, each with
one `OTHER` bucket, into a fixed counter table (`edge/metrics.go`): a client
cannot add a label value by inventing a method (P2-EDG-002).

A source the shield has **banned** is also dropped by the edge read filter,
before parsing: sipgo answers some messages itself before any handler runs
(a stateless 400 to a malformed request, a 200 to a CANCEL matching a
transaction), so `guard` alone could not keep a ban silent. The filter
applies the ban to every public read and exempts nothing on it; the private
socket is never shield-checked, in the filter or in `guard`. It asks
`shield.Shield.DropBanned(addr:port, transport)`, which is `BannedFrom` plus
the count: each read it drops is one `freesbc_shield_drops_total{reason="banned"}`
(issue #249). Such a read never reaches `guard`, so `CheckScanner` cannot count
it; `CheckScanner` still counts a request parsed before its source was banned,
and every other caller (the stream accept in `streamListener.prepare`, `guard`'s
stream-close check after a `CheckScanner` drop) uses the side-effect-free
`BannedFrom`, so each read counts once. A banned stream source has its
connection closed on that read, so a ban also ends connections opened before
it.

The same filter charges the **rate limit**, before parsing:
`shield.Shield.AllowRate(src, transport)` takes one token from the source's
bucket (`shield.carrier_rate_limit` for a carrier source, else
`shield.rate_limit`; per source IP and transport class, with a per-socket floor
for a vouched source, §14.1) for every public read, and a refusal drops the
read silently and counts it as `freesbc_shield_drops_total{reason="rate"}`. sipgo calls the filter once
per UDP datagram and once per WS/WSS frame (`Read` returns one frame per call,
sipgo `sip/transport_ws.go`), so a read costs the same as a message. A tcp or tls read
is a chunk, and an empty bucket cannot drop one without desynchronising the
stream, so those are charged by the connection instead (§7.1a). The charge sits
here, not in `guard`, so a malformed flood cannot reach the parser for free
(issue #133); `guard` charges nothing, so a parsable request costs exactly one
token end to end. A response read (a carrier's or a client's reply) and a
keepalive CRLF are reads too and cost a token.

**Unparsable messages.** sipgo logs a parse failure at Error with the whole
message as `data`, so every logger handed to sipgo is wrapped in
`sipgoHandler` (`internal/edge/sipgolog.go`). A record whose message is
`failed to parse` is rewritten: `data` is replaced by its length, the parser's
error text is replaced by a reason class (`incomplete`, `too_large`,
`malformed`), because sipgo builds it from the rejected bytes, the record goes
to Debug, `freesbc_sip_parse_failures_total{transport}` is incremented, and one
Warn per minute (global, because sipgo's record does not carry the source
address) reports the latest failure and how many were folded in. The transport
label comes from the `caller=Transport<UDP>` attribute sipgo's per-transport
logger adds. The wrapper also refuses to forward any `data` attribute added
through `With`. Matching on the message is a sipgo v1.6.0 workaround
(`TestSipgoParseFailureLogContract` fails if the string changes).

A failed WebSocket upgrade is handled the same way: for any ws or wss
connection whose first request is not a valid upgrade, sipgo logs `Fail to
upgrade` at Error and closes it, and `streamConn.readUpgrade` only buffers the
request, so any host can drive that line on ws, and any host past the TLS
handshake on wss. `sipgoHandler` rewrites it to Debug (`websocket upgrade
failed; connection closed`, attributes `transport` and `error`, which is
gobwas/ws's fixed reason or an I/O error, never request bytes), increments
`freesbc_sip_upgrade_failures_total{transport}` and issues one Warn per minute
from a second state of the same shape as the parse one, so the two budgets are
independent. If that close fails, sipgo logs `Closing connection failed` at
Error (on wss a peer that resets after its request makes `tls.Conn.Close`
return the failed close_notify); it is rewritten to Debug with `transport` and
`error` and adds no count or Warn, because the failure before it earned both.
sipgo's Debug `non-websocket header:` records, which carry request header
names and values (enabled by `sip.SIPDebug`, which the HEP mirror sets), are
dropped. `TestSipgoUpgradeFailureLogContract` and
`TestSipgoUpgradeCloseFailureLogContract` fail if a message, level or
attribute name changes. The record is never a strike, because it carries no
source address; the edge strikes such a request itself before sipgo reads
it (`upgradeRefused`, §7.1a).

Six other sipgo Error records are reachable by an unauthenticated remote peer
on public listeners, and three of them embed request or response text
(issue #317): `Read error` and `Failed to pong keep alive`
(`TransportTCP.readConnection`, sipgo `sip/transport_tcp.go`; TLS embeds it),
`Got TCP error` (`TransportWS.readConnection`, sipgo `sip/transport_ws.go`;
WSS embeds it), and `Server tx failed to handle request`, `Failed to send
stateless 400 for malformed request` and `Client tx failed to handle response`
(`TransactionLayer.handleRequestBackground`, `rejectMalformedRequest` and
`handleResponseBackground`, sipgo `sip/transaction_layer.go`). The three
transaction records carry attacker-controlled text because sipgo logs
`req.StartLine()` and builds its error and reason strings with `Request.Short`
or `Response.Short`. `sipgoHandler.handlePeerError` (`sipgolog.go`) rewrites
all six to Debug (`sip transport error from a remote peer` for the stream
kinds with `kind`, `transport` and the socket `error`; `sip transaction error
from a remote peer` for the transaction kinds with `kind` and a fixed-enum
`cause` — `make_key`, `get_connection`, `mtu`, `no_connection` or `other` —
dropping `error`, `req` and `reason` completely), increments
`freesbc_sip_peer_errors_total{kind}` (`stream_read`, `keepalive_pong`,
`request_tx`, `stateless_400`, `response_tx`, every kind exported from zero),
and emits at most one Warn per minute from its own `peerErr` state.
`TestSipgoPeerErrorLogContractRequestTx`,
`TestSipgoPeerErrorLogContractStateless400`,
`TestSipgoPeerErrorLogContractResponseTx`,
`TestSipgoPeerErrorLogContractStreamReadTCP`,
`TestSipgoPeerErrorLogContractStreamReadWS`,
`TestSipgoPeerErrorLogContractKeepalivePong` and
`TestSipgoPeerErrorHandlerUnit` (`internal/edge/sipgoerrors_test.go`) fail if
any message, level or attribute name changes. The Warn sipgo emits on TLS/WSS
peer resets (`connection pool not clean cleanup`) carries no request text and
is left unchanged.

**Drain mode.** `Server.SetDraining` (`edge.go`) flips a `drainState`
(`drainState` (`drain.go`): an atomic flag read lock-free on every INVITE, plus a mutex
that guards the `since` time) and the gauge `freesbc_edge_draining`
(`Metrics.SetDraining`). `beginDialog` takes a `carrierCall` flag and checks
drain first, in `beginDialog` (`invite.go`), before `dialogTable.begin`, the rate token and
any media: while draining, a new carrier call is answered **503** with
`Retry-After: 30` from `drainRetryAfter` (`invite.go`) through `rejectBusy` and
counted as `freesbc_edge_invite_rejects_total{reason="draining"}`
(`rejectDraining`). Carrier calls are carrier to switch (`inviteToUpstream`
with a carrier caller) and switch to carrier (`inviteToCarrier`); client to
switch (a registered source, which wins over a carrier source as in
admission) and switch to client (`inviteToClient`) pass `carrierCall=false`
and are admitted. A public INVITE that admission (§7.5) drops silently is
still dropped silently, since admission runs first. `onOptions` (`edge.go`)
reports drain too, for an out-of-dialog OPTIONS only: **503** +
`Retry-After: 30` to a carrier source (not also a live registration; a source admission drops gets silence first), to a
switch OPTIONS naming FreeSBC itself and to a switch OPTIONS naming a carrier
host (answered locally, not proxied). Client OPTIONS, a live client token and
in-dialog OPTIONS are unchanged. These are not INVITE rejects and have no
counter of their own (`freesbc_sip_responses_total` sees the 503). The
INVITE 503 is the guarantee; the OPTIONS 503 only lets a trunk or the switch
see the node leave.
Nothing else changes: re-INVITE and every other in-dialog request, BYE,
CANCEL, ACK, PRACK/UPDATE, REGISTER, client OPTIONS, SUBSCRIBE/NOTIFY/MESSAGE/REFER
and RTP are handled as usual, so existing calls and bindings live on and end
normally. The state is runtime only (never in config, not persisted, a
restart starts not draining) and there is no automatic exit when the calls
reach zero: the operator polls `GET /api/drain` (§13.3) and restarts. The edge
logs each actual change at Info (`edge drain entered` / `edge drain left`).

**Global call admission control.** `beginDialog` (`invite.go`) is the one
place every out-of-dialog INVITE passes after its cheap validation and before
any media is allocated: `inviteToUpstream` (client and carrier to switch,
`invite.go`), `inviteToClient` (switch to client) and `inviteToCarrier`
(switch to carrier, `carrier.go`). `onReInvite` never reaches it. It reads one
`store.Current()` snapshot. The session cap is checked and taken inside
`dialogTable.begin` (`dialog.go`): under `t.mu` it compares `t.sessions`
with the limit and increments in the same critical section that appends the
record, and `dialog.end` decrements in its single state transition
(`dialog.end`, `dialog.go`), so every teardown path (BYE, CANCEL, failure, watchdog,
backstops, shutdown) releases the slot. A full table answers **503** with
`Retry-After: 5` from `rejectBusy` (`invite.go`; `rejectSessionCap`). Then, if
`shield.invite_rate_limit` is set, `Limiter.Allow` (`internal/shield/ratelimit.go`; a global token
bucket with burst `n`, parameters passed per call so a reload applies at once)
is charged once; when it refuses, the
just-opened early dialog is ended before the response (no media was attached,
and an early dialog is never counted as a call ended) and the peer gets
**503** with `Retry-After: max(1, ceil(interval/n))` (`rejectInviteRate`). A
retransmission reaches the existing server transaction, not the handler, so it
is charged once. The check applies to admitted peers only: an unknown public
source was already dropped silently by admission (§7.5). The reject is logged
at WARN at most once per 10 s per reason (`capWarner`), else DEBUG. The count
is the gauge `freesbc_edge_sessions` (`Metrics.SetSessions`, updated with the
table counter) and the "edge proxy listening" line carries the effective
`max_sessions` and `invite_rate_limit`, plus `advertised` and `bind` (each
public listener as `transport://addr`: `public.ip` against `public.bind`).

**Unanswered calls per source.** Media is anchored before the switch has
authenticated the caller, so `inviteToUpstream` admits at most
`maxEarlyPerSource` (`invite.go`; **64**) calls per public source IP that
have media and no answer yet `admitEarly` (`invite.go`); one more is
refused **503** before anything is allocated. Carrier sources are exempt
(`shield.carrier_rate_limit` bounds them instead). The count is per IP so a flood spread over many source ports is
bounded too, and the slot is released when the INVITE handler returns
(answered or not).

### 7.1a Stream connections

`internal/edge/stream.go`. sipgo's tcp, tls, ws and wss transports accept
every connection and read it for ever: no cap, no deadline, and for ws/wss the
TLS handshake and the HTTP upgrade run inline in the serial accept loop, where
one stalled client blocks every later one. The edge therefore hands sipgo its
own listener (`streamListener`) and bounds every stream transport the same way.

- **Accept.** A goroutine accepts raw connections and prepares each on its own
  goroutine; only a ready connection reaches sipgo's `Accept`. Preparation
  refuses (silently, by closing; counted in
  `freesbc_edge_stream_refused_total{reason}`) a banned source (`banned`), a
  connection over `streamMaxConnsPerIP` (256, an IPv6 source by its /64,
  `ip_cap`) or `streamMaxConns` (10000, `global_cap`), and a source out of
  rate tokens (`rate`: a connection costs the source one `shield.rate_limit`
  or `carrier_rate_limit` token, so a flood of connections or TLS handshakes
  meets the same budget as a flood of requests). It then completes the TLS
  handshake (tls, wss) and, for ws/wss, receives the whole HTTP upgrade
  request, each within `streamHandshakeTimeout` (10 s); a failure is
  `closed{handshake}` (an upgrade request with no end within
  `streamUpgradeMax`, 8 KiB, is `closed{malformed}`).
- **Connection strikes (`connstrike.go`, issue #404).** A connection that fails
  before it can carry SIP is a strike against its source in
  `shield.admission_ban` (`Server.connectionStrike`, §14.1): a TLS handshake
  that fails after the peer sent a byte (`sawBytesConn` tells it from a
  connection that sent nothing), a ws/wss upgrade request that ends early,
  stalls or outgrows `streamUpgradeMax` (`readUpgrade`), and a complete one
  that sipgo will refuse. That last verdict is sipgo's own: `upgradeRefused`
  runs the upgrader sipgo's `TransportWS.Serve` runs (gobwas/ws, whose options
  there never refuse) on the buffered request with its answer discarded, and
  the connection is then handed to sipgo unchanged, so sipgo still answers
  the HTTP error, closes, and counts `freesbc_sip_upgrade_failures_total` as
  before. A connection on which the peer sent nothing (a TCP health check, a
  port scan, a TLS client that closes after its handshake) never strikes, nor
  do `slow` and `oversize` closes of an established connection. sipgo's
  `Fail to upgrade` record carries no source, so it never strikes.
- **Same-host proxy (`forwarded.go`).** A ws/wss connection whose source is a
  local address (loopback or an interface address, `localAddrSet`, snapshotted
  in `New`) is a reverse proxy on the same host, and `prepare` defers its
  per-source admission: it takes only a global slot (`streamTable.acquireTotal`)
  and does the TLS handshake and `readUpgrade`; `streamListener.bindClient`
  then takes the client from the upgrade request's `X-Forwarded-For`
  (`upgradeClientAddr`: the rightmost entry that is not local, a non-address
  entry ending the walk with no result) and applies the ban check, the
  per-source cap (`streamTable.bindIP`) and the connection token to it, or to
  the socket address when there is no usable header. A forwarded connection is
  entered in `Server.fwd` (`forwardTable`, a leaf lock) under its transport and
  real `IP:port`, and `streamConn.Close` removes it and releases the slot under
  `streamConn.slotIP`, the address it was counted under. Every per-source
  protection reads the client through `Server.clientIP` / `clientAP`
  (read-filter ban and rate, `guard`'s scanner verdict, `admissionStrike`,
  `malformedStrike`, the REGISTER strikes and `regGuard`, `enumLimiter`, the AoR
  lock exemption, `admitEarly`, `Location.HasIP`, which counts
  `Binding.ClientIP`); the connection's identity (sipgo's pool, `Binding.Source`,
  dialog routes, `requireFlow`, the subscription cap, the HEP mirror) stays on
  the real socket, and so does the shield's per-socket floor
  (`Shield.AllowRateFor`) and every carrier test. A non-local source's header is
  ignored. `withLocalAddrs` is the test seam for what counts as local. A
  connection strike (above) on such a connection runs after `bindClient` for
  a refused upgrade, so it strikes the forwarded client
  (`streamConn.clientAddr`); a local connection that named no client (no
  usable header, a failed TLS handshake, an incomplete upgrade request, whose
  header is not trusted) strikes no one.
- **Carrier connections.** A connection FreeSBC dials to a tcp/tls carrier and
  one accepted from a carrier source (a resolved carrier address or
  `edge.carrier_sources`) is counted against `streamMaxCarrierConns` (1024),
  not `streamMaxConns`, so public junk filling the 10000 cannot block a
  switch-to-carrier call or a carrier's own connection. Both are still bounded
  per source IP by `streamMaxConnsPerIP`. A failed `Accept` that is not a
  shutdown is logged at Error and retried with a pause growing from 5 ms to
  1 s, so the listener cannot die while the process runs.
- **Message bounds.** `streamConn.Read` feeds the bytes to a framer that only
  follows message boundaries: for SIP (`sipFramer`) the header block up to the
  empty line and `Content-Length` (or `l:`) bytes of body, with CRLFs between
  messages as RFC 5626 keep-alives; for WebSocket (`wsFramer`) the upgrade
  request and then the frame lengths. A message over `fsip.MaxReadSize`
  (24 KiB; a header block with no end, a larger `Content-Length`, a frame
  payload over it) closes the connection (`closed{oversize}`), as do a
  `Content-Length` that is not a number or two that disagree (`malformed`).
  Each message that starts costs a rate token, as does each keep-alive read;
  an empty bucket closes the connection (`closed{rate}`) rather than dropping
  a chunk. On ws/wss the read filter charges one token per message read, but
  sipgo reads every frame of a fragmented message, and steps over control
  frames, inside one read; so `wsFramer` also charges one token per continuation frame
  and per control frame (ping, pong, close), which rate-limits a fragment
  flood and a ping flood. The framer never parses SIP: sipgo's parser still
  parses.
- **Deadlines.** The read deadline is set before each read. While a message is
  arriving it is `streamMessageTimeout` (15 s) from the message's first byte,
  not reset by later bytes, so a client trickling a header cannot hold the
  connection (`closed{slow}`). The 15 s restarts whenever a new message begins, so
  pipelined traffic whose reads never end on a boundary is not one slow
  message. Between messages it is `streamIdleTimeout`
  (60 s); when it expires the connection is closed (`closed{idle}`) unless it
  is in use (`streamBusy`): a live registration binding made over it
  (`Location.HasSource`), a dialog routed to it, early or confirmed
  (`dialogTable.usesRemote`), or a carrier source. An in-use connection is re-armed and lives as long as the
  binding or dialog, so a phone refreshing its registration every few minutes
  keeps its connection and a registered flow is never reaped for being quiet.
  Keep-alive bytes (CRLF, WebSocket control frames) do not defer that:
  `streamConn` records when the last SIP message (WebSocket data frame)
  started and closes a connection that is not in use once none has started
  within the idle timeout, whatever else arrives. Every write has a
  `streamWriteTimeout` (10 s) deadline, so a client that
  stops reading cannot pin a transaction goroutine. A policy close returns
  `io.EOF` to sipgo, which logs it at Debug.
- **WebSocket keep-alive (`wsping.go`, issue #408).** A vanished browser leaves
  a half-open connection that the idle timeout spares while it holds a
  binding, so the switch would keep ringing a dead agent. Every accepted ws
  and wss connection (a carrier source's too; never tcp, tls or a dialed
  carrier connection) is therefore pinged every `wsPingInterval` (30 s,
  `stream.go`), and closed (`closed{no_pong}`) when no pong has been read
  `wsPongTimeout` (10 s, `stream.go`) after a ping, whatever it carries:
  `streamConn.Close` then drops its bindings as for any close, so the
  switch's next INVITE for that client gets a 404 at once. One goroutine per
  connection (`streamConn.keepalive`, counted in `streamTable.pinging`)
  starts when the 101 response has been written in full (`wsOut.sawResponse`
  follows the upgrader's writes; a refused upgrade never starts one) and
  ends when `streamConn.Close` closes `wsOut.done`. `wsFramer` counts the
  pong frames sipgo reads (`wsOut.pongs`); any pong read after a ping
  answers it, and it costs a rate token like every control frame. Two sipgo
  behaviours shape the write side. `WSConnection.Write` (sipgo
  `sip/transport_ws.go`) writes each frame through gobwas/ws's `WriteFrame`
  as two `Write` calls, the header then the payload, with no lock, so a ping,
  or another transaction's frame, could land between them. Every frame sipgo
  writes is a final text frame, and nothing else is written on the
  connection after the 101. `streamConn.Write` therefore holds a header
  (`wsFrameHeader`: exactly one unmasked frame header with the FIN bit set,
  which no ASCII byte has, so a SIP message of any length is never taken for
  one) with the write gate until
  its payload arrives and writes both at once (`streamConn.writeWS`), and
  `streamConn.writePing` takes the same gate, so one frame is on the wire at
  a time. A writer waits for the gate at most `streamWriteTimeout`.
  `WSConnection.Read` (sipgo `sip/transport_ws.go`) steps over a control
  frame's header but not its payload, and a pong echoes its ping's data, so
  the ping (`wsPing`, `wsping.go`) is empty. `TestSipgoWSFrameContract`
  guards both behaviours.
- **Close.** `streamConn.Close` runs once: it frees the connection's slot and
  calls `Location.RemoveBySourceOn(transport, remote)`, which drops the
  bindings made over it, and not a UDP binding with the same IP:port (and their subscriptions, through the `Location` removal hook). A
  REGISTER over a new connection from the same device (same AoR and Call-ID)
  re-indexes the existing binding under the new source, so the old
  connection closing afterwards removes nothing.
- **Keep-alive.** sipgo answers a double CRLF with a single CRLF on tcp and tls
  (sipgo `sip/transport_tcp.go`, after the read filter) and ignores a single CRLF. The
  framer sees these as keep-alives, not messages, and a CRLF-only read is
  never a parse failure.
- **Metrics.** `freesbc_edge_stream_connections{transport}` (gauge),
  `freesbc_edge_stream_refused_total{reason}` and
  `freesbc_edge_stream_closed_total{reason}`; every label is always exported.

Known sipgo behaviour: the pool also keys an accepted connection by the
listener's own address, and a policy close followed by sipgo's own close logs
sipgo's `TCP ref went negative` at Warn (harmless, as for UDP).

### 7.1b HEP mirror to HOMER

With a `hep:` section the edge ships a copy of every SIP message it receives
or sends, on every socket, to a HOMER collector (`docs/homer.md`). Call-ID
passes through the proxy, so the client, switch and carrier legs of a call land
in one HOMER call flow. The mirror is `hepMirror` (`internal/edge/hepmirror.go`),
built in `New` from the `hep.Sender` that `app` passes in with `edge.WithHEP`
(`New`, `edge.go`); on a server without one `s.hep` is nil and every call is a
no-op. Capture never blocks and never fails a message: `hep.Sender.Send` only
queues, and a full queue drops the copy (`freesbc_hep_packets_dropped_total`).

- **Inbound** is taken in the read filter (`Server.readFilter`, `edge.go`), right after the
  size cap, the private-source check, the ban and the rate token have accepted
  the bytes (`base`) and BEFORE `marker.stamp`. A flood the shield drops is
  therefore not mirrored, and the per-process `X-FreeSBC-Arrival` secret never
  leaves the process. It sees the private socket too (the switch's requests).
  `hepMirror.inbound` (`hepmirror.go`) copies what it keeps, because the
  filter's `data` is sipgo's read buffer. A tcp or tls read is a chunk, so it
  is split into complete messages by Content-Length `nextStreamMessage`
  (`hepmirror.go`); a message split over two reads is not mirrored. A UDP
  datagram or WS/WSS frame is one message.
- **Outbound** has no hook in sipgo v1.6.0. The only tap is the package-level
  `sip.SIPDebugTracer`, called from the UDP, TCP and WS connection writes and
  only while `sip.SIPDebug` is true. `New` installs it once per process
  `installHEPTracer` (`hepmirror.go`, `sync.Once`, only when a sender was
  passed); both globals are unsynchronised, so they are written before any
  server runs. `SIPTraceWrite` (`hepmirror.go`) sees every send:
  retransmissions, stateless replies, relayed responses and the CANCEL/BYE the
  edge generates. `SIPTraceRead` is a no-op: it fires before the read filter,
  so it would mirror what the shield is about to drop, unstamped. `SIPDebug`
  also turns on a few extra Debug logs in sipgo's WS transport.
- **Routing by local address.** The tracer is process-wide and carries no
  server identity, so it finds the mirror through `hepRoutes`, a `sync.Map`
  keyed by the local `netip.AddrPort` of the socket that wrote. `Run` registers
  every public listener's bind address and the private socket before it can
  send (`Server.Run`, `edge.go`) and removes them when it returns; a dialed carrier
  connection registers its ephemeral local address in `carrierConns.dial` and
  removes it when the `streamConn` closes (`stream.go`, `unroute`). Several
  servers in one process (tests) therefore never see each other's traffic.
  sipgo reports a TLS connection as "TCP" and WSS as "WS"; the HEP protocol
  field is only 17 (UDP) or 6 (everything else), and the local port tells the
  sockets apart.
- **Fields.** Source and destination are the two ends of the socket that
  carried the message; the local end equal to `public.bind` is reported as
  `public.ip`, with a listener's `edge.advertise` port in place of the
  port it binds (`hepAdvPorts`, keyed by protocol and port), since they
  differ only behind NAT and the ladder should match the SIP headers. The
  correlation ID (0x11) is the Call-ID, found by a small allocation-free
  scan of the header section (`callIDOf`, long and compact form); a
  message with no Call-ID is not mirrored, since HOMER cannot place it and a
  malformed flood must not become collector load. Capture ID and node
  name come from the `Sender`.
- **`hep.redact_auth`** (default on) masks the value of `Authorization` and
  `Proxy-Authorization`, folded lines included, in the mirrored copy only
  `redactAuthHeaders` (`hepmirror.go`); the forwarded message is never
  touched.

The sender's own behaviour (bounded queue of 4096, one writer goroutine,
reconnect with backoff for tcp and tls, no auth key because HOMER 11 ignores
it) is in `internal/hep`'s package doc.

### 7.2 Topology snapshot

`topology` is built once in `edge.New` (`buildTopology`,
`internal/edge/topology.go`); every handler reads it without a lock. It holds
the public sides keyed by transport (one per
non-zero `edge.listen` port, advertising `public.ip` and the
`edge.advertise` port, else the listen port; the UDP side's outbound pin
`laddr` stays the bound socket), a synthetic public side for each tcp or tls
carrier transport with no listener (§6.10), the private side
(`private.ip:5060`), and the two advertised media addresses (`public.ip` and
`private.ip`).

The switch nodes are a `switchPool` (`topology.go`) instead, which a reload
replaces (§7.6): the endpoint map with a **sorted** name list (map iteration
order must never leak into routing), the nodes a reload removed that are
still in use (retiring), and the IPs of both. Each endpoint records the
node's signalling address and its carrier port (`edge.switch_carrier_port`,
else the node's own port); nodes are named by their literal `IP:port`.

The public side set is the only part written after `New`: an atomic pointer
to a map that is replaced, never written in place (`topology.publicSides`,
`topology.go`). A reload that brings the first tcp or tls carrier of a
transport with no listener stores a copy with that side added before the
carrier is published (`topology.addCarrierSides`, `topology.go`, called from
the `apply` of `Server.PrepareReload`, §4.4, on the watcher goroutine, its
only writer after `New`). A side is never removed: a live dialog of a carrier
a later reload removes still resolves its side through it.

Switch nodes are **literal IP:port**, checked by `config` validation
(`internal/config/validate.go`): a name would make routing and failover
depend on a resolver at call time, and a poisoned resolver could redirect the
private leg. The only DNS in the edge plane is the carrier directory on the
public side (§6); a switch is never resolved.

`isSelf(uri)` compares host and port only, ignoring parameters, defaulting a
missing port to **5060** (`topology.isSelf`, `topology.go`); `isSelfVia` defaults instead to
`fsip.DefaultPort(transport)`: 5060 for UDP/TCP, 5061 for TLS, and the
RFC 7118 §5 HTTP ports for WebSocket, 80 for `ws` and 443 for `wss`.
`firstForeignRoute` (`carrier.go`) is the topmost Route that is not
`isSelfRoute`.

A NAT SIP ALG may rewrite FreeSBC's own address inside a message on a flow to
port 5060 (`docs/troubleshooting.md`), so the address alone is not enough to
recognise a Route, a Record-Route or a Via as FreeSBC's. A public side's
Record-Route carries the flag parameter `fsbc-rr` (`recordRouteMarker`,
`side.recordRoute`, `topology.go`), a name that is not the `fsbc` routing
token, which `tokenOf` looks up by exact key. `isSelfRoute` (`topology.go`) is
`isSelf` or a URI carrying the marker, whatever its host and port; it is used
for Route stripping (`stripOwnRoutes`, `firstForeignRoute`), the teardown cut
(`OwnRecordRoute`) and `isPublicURI`, never for a Request-URI (`classifySwitchRequest`
keeps `isSelf`) or a Via. A public party can forge the marker, but each use
only strips or cuts an entry from a route set or, in `restoreOwnRecordRoutes`
(`hide.go`, run for `respToSwitch` before the switch's Vias are put back),
replaces the entry with FreeSBC's own advertised one: it can drop that
party's own hop and never makes FreeSBC follow a foreign route. A marked
entry naming a transport with no public side is removed. A Via is recognised
by `isSelfVia` or by the branch FreeSBC put on the forwarded request
(`popOwnVia`, `topBranch`, `forward.go`), so a rewritten sent-by is accepted
only on a response to a request FreeSBC sent; a caller that has no forwarded
request would pass an empty branch and keep the exact check, and none does.
A dropped response is logged at WARN once a minute (`logUnroutable`, `forward.go`), from the response as received: the top Via's sent-by and branch, whether that branch is the forwarded request's, and a `reason` of `not_ours` or `no_via_below`.

### 7.3 Method dispatch

Registered handlers: `REGISTER`, `INVITE`, `ACK`, `CANCEL`, `BYE`, `INFO`,
`NOTIFY`, `SUBSCRIBE`, `REFER`, `MESSAGE`, `PRACK`, `UPDATE`, `OPTIONS`, and
a no-route handler for any other method, all registered in `Run` with
sipgo's `srv.On*` and `OnNoRoute` and dispatched by sipgo's own
`Server.handleRequest`. Since sipgo v1.6.0 its closing `TerminateGracefully`
leaves a UDP transaction that has sent a final response to sipgo's own
timers (J, L, H/I) and returns at once (`Terminate` when there is no final or
the transport is reliable), so a finished transaction parks no goroutine
(issue #170; before v1.6.0 the edge carried its own dispatcher for this, and
`TestServerTxDoesNotParkGoroutines` now guards the upstream behaviour).

| Method | Handling |
|---|---|
| REGISTER | from a public source: proxied to a switch node (§7.4). From the private socket: a carrier registration if the Request-URI names a carrier (§6), else **404** |
| INVITE with `Require: 100rel` | no special case: `Require` passes unchanged and the call is classified like any INVITE (§7.5) |
| INVITE, no To-tag | dispatched by arrival and classification (§7.5) |
| INVITE, To-tag present | `onReInvite` (§7.9) |
| ACK | stateless forward (§7.8) |
| CANCEL | only orphan CANCELs reach the handler (§7.8) |
| PRACK, UPDATE | `onPrackUpdate` (`prack.go`): **481** with no To-tag or no dialog the tags name (early forks included); a PRACK with SDP that answers no owed offer → **488**; otherwise `onInDialog` (§7.8, §7.9a) |
| BYE, INFO, NOTIFY | `onInDialog` (§7.8); NOTIFY whatever its `Event`, matched against the subscription table first (§7.8a). A NOTIFY with no To-tag from a public client → **481**; so is a public NOTIFY, REFER or MESSAGE that names no dialog or subscription (never hashed upstream, in `onInDialog`, `indialog.go`). An out-of-dialog one from the switch is classified like an out-of-dialog INVITE (§7.5): a client token goes on (a token that names no live binding is **481**), a carrier destination → **405**, anything else → **404**. A NOTIFY with a To-tag from the switch that `directionFor` cannot route is forwarded by Call-ID alone to that dialog's client, tags unchecked (`relaxedNotifyDirection`, §7.8); **481** only when no dialog with a public route has the Call-ID |
| OPTIONS | public: answered only for an admitted source (live registration, carrier source or a To tag naming a live dialog), anything else dropped silently as `options_not_admitted`; an admitted one is answered locally with **200 OK** + `Allow`; never forwarded to the switch, because relaying every phone's keepalive would multiply its load. From the private socket an out-of-dialog OPTIONS is classified first: a carrier destination is proxied to the carrier (§6), an unknown destination or a client token with no live binding → **404**; FreeSBC itself or a live client token → 200. While draining (§7.1) an out-of-dialog OPTIONS from a carrier source, to FreeSBC itself or to a carrier host (not proxied) is **503** + `Retry-After: 30` |
| SUBSCRIBE | `onSubscribe` (`subscribe.go`, §7.8a) |
| REFER | `onInDialog`: **481** with no To-tag or no dialog, **603** on a carrier dialog (never forwarded), else forwarded unchanged (§7.8a) |
| MESSAGE | `onMessage` (`edge/message.go`, §7.8a) |
| PUBLISH, anything else | `onNoRoute` (`edge.go`): public requests are admitted by `admitPublicLocal` (`admission.go`; live registration, carrier source or a To tag naming a live dialog), anything else dropped silently as `method_not_admitted`; an admitted public request or any request from the private socket → **405** + `Allow: INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, INFO, NOTIFY, SUBSCRIBE, REFER, MESSAGE, REGISTER` |

Every locally generated response and every relayed response is sent to
`req.Source()` — symmetric response routing (RFC 3581), so a response reaches
a phone behind NAT.

**Advertised extensions** `sanitizeExtensions` (`internal/edge/extensions.go`). Every
request `prepareForward` builds and every response `relayResponseHide` relays
has its `Allow` cut down to the methods above that the proxy carries
`allowedMethods` (`edge.go`); the header is rewritten only when
something is dropped, and one left empty is removed. `Supported`,
`Require`, `RSeq` and `RAck` pass unchanged: reliable provisional responses
(RFC 3262) and UPDATE (RFC 3311) are end to end, and Call-ID, tags and CSeq,
by which a PRACK or UPDATE is matched, pass through anyway. FreeSBC never
makes a provisional reliable itself; its own 100 Trying stays unreliable.
A PRACK or UPDATE without a body is forwarded like any in-dialog request; one
with SDP is an offer or answer and is rebuilt like an INVITE body, because
the edge builds every SDP body itself (§8.8; §7.9a).

### 7.4 REGISTER proxying and binding lifecycle

`registerTimeout = 32 s` bounds **one whole attempt series**, not one
attempt: on UDP a silent node is indistinguishable from a slow one, so N
per-node budgets would multiply the worst-case REGISTER latency by N.

Per REGISTER:

1. A REGISTER from the private socket never reaches this path (see the
   table in §7.3). Then, if the source is
   over the **enumeration limit**, drop it silently: no response, and
   nothing is forwarded (`enumLimiter.blocked`, `internal/edge/admission.go`). The
   limiter (`enumLimiter`, `internal/edge/admission.go`) counts, per source key (an IPv4
   address; an IPv6 /64, as the shield's rate limiter keys it), the
   **distinct AoRs** whose REGISTER the switch answered with a final **403
   or 404** (`countsAsEnumeration`), in a fixed window of **10 minutes**
   (`enumWindow`) opened by the first such rejection. A 401/407 challenge or
   any other code does not count. At **10** distinct AoRs (`enumMaxAORs`)
   the source's REGISTERs are dropped until the window ends. The rejection is
   recorded in `pumpRegister` when the final is relayed
   (`pumpRegister`, `internal/edge/register.go`). The table is an LRU of at most **4096** sources
   (`enumMaxSources`), each holding at most 10 AoR strings; a new source past
   the cap evicts the least recently rejected one, so a flood of sources
   never stops tracking. The thresholds are constants, not config. Then
   reject if the transport has no configured public side (488).

   **Credential guard** (`edge/regguard.go`, issue #181). The enumeration
   limit never sees a registrar that challenges (401) every guess, so failed
   credential attempts are struck against their source in the shield
   (`Shield.Strike(src, "register")`, threshold `shield.register_ban`,
   default `10/10m`, hot, and its long stage `shield.register_ban_long`,
   default `20/1h`). `pumpRegister` calls `registerOutcome` on every
   final, before relaying it: a **2xx to a request that carried a matching
   credential clears** the source's strikes (`credentialMatches`,
   `registerproof.go`; a credential-less, mismatched or query 2xx clears
   nothing); a
   **401, 403, 404 or 407** to a REGISTER carrying `Authorization` or
   `Proxy-Authorization` is a strike, unless the new challenge says
   `stale=true`; and the nonces of a 401/407 challenge are remembered for
   the source key, with the challenged Via branch. An attempt is countable
   only when its nonce is one FreeSBC relayed to that source key within
   15 min (`regNonceTTL`): a forger never sees the challenge sent to the
   address it claims, so forged datagrams can neither strike a victim nor
   fill the ban table. Each attempt (branch and `fsip.DigestIdentity` key)
   counts once, so a retransmission is not a second strike. A request from
   the source of a live binding with the same AoR and Call-ID (a refresh),
   and a carrier source, never count. An exchange the registrar never
   answered (the synthesised 503/504) never counts: at the edge it is a
   switch outage, and banning would only prolong it. Over UDP a credential
   retry that reuses the challenged branch within 40 s (`regReplayWindow`,
   sipgo's Timer J plus a margin) is absorbed by sipgo's transaction, so the
   read filter counts it (§7.1). Reliable transports end the server
   transaction with its final, so a reused branch there reaches this path.
   Over either stage's threshold `Strike` bans the source key for `shield.ban` (reason
   `register`; WARN `shield banned source for repeated failures`, with the
   crossing `stage`, once per stage window) and every further strike while a stage is over
   extends it. An IPv6 source
   is counted and banned by its /64 (one strike key, one ban entry), so an
   attacker rotating inside its /64 holds one entry. The guard keeps at most 16384 source keys
   (`regGuardSources`, LRU, 4 nonce and 8 branch hashes and 16 struck
   attempts each); the shield's offender table at most 16384 (source key,
   reason) entries (`offenderCap`, LRU, pruned on the shield tick). Each
   entry holds two `strikeStage`s, a short and a long fixed window that each
   open at their own first strike and reset independently; every strike
   counts in both enabled stages (`strikeLimits` returns the pair, a long
   `off` leaves only the short stage, the short key is the master switch: a
   short `off` counts nothing at either stage). No relation between the two
   values is validated. Nonces
   are stored as FNV-1a hashes and never logged.

   **Per-AoR strikes** (issue #187, `shield.register_ban_aor`, default
   `10/10m`, hot, `off` disables, plus its long stage
   `shield.register_ban_aor_long`, default `20/1h`). A distributed low-and-slow brute force
   spreads refused credentials for one AoR over many source IPs, each under
   `register_ban`. `registerStrike` therefore also calls `Shield.StrikeAOR`
   with the request's normalised AoR (`user@host`, lower case, the To
   address as `fsip.NormalizeAOR` builds it) right after the per-source
   strike, so exactly the same counting rules apply (nonce relayed to that
   source key, no refresh of a live binding, no carrier source, never an
   unanswered exchange). The table (`aorTable`, `shield/aorstrikes.go`) is an
   LRU of at most 16384 AoRs (`aorCap`), keys cut at 384 bytes, two fixed
   windows (a short and a long `strikeStage`) from the first strike,
   each resetting on its own, pruned on the shield tick. When it is
   full, a new AoR evicts the least recently struck unlocked entry among
   the last 64 (`aorEvictScan`), so a flood of distinct AoRs cannot push
   a lock out early, and falls back to the least recently struck entry
   when all of those are locked, so the cap always holds. The strike that
   crosses either stage's threshold locks the AoR for `shield.ban` (one WARN
   `shield locked AoR ...` naming the AoR, the crossing `stage`, its count
   and window); a lock is not extended by later strikes, stages stop resetting
   while it is open, and it ends by itself, resetting both stages. While locked,
   `onRegister` (`aorLockedFor`, after the enumeration check and the AoR
   derivation, before the Contact is read and any switch node or breaker
   is consulted) drops a REGISTER for that AoR silently, counted
   `freesbc_edge_admission_drops_total{reason="register_aor_locked"}`,
   unless its source IP key holds a live binding of the AoR (any port) or is
   a carrier source. The drop is deliberately not an admission strike (a
   retrying real user would lose their whole IP, §14.1). A 2xx for the AoR
   to a request with a matching credential (`registerOutcome`) clears both counts and lifts the lock. Setting the key
   to `off` stops both counting and dropping at once. The AoR entries are
   listed in `GET /api/shield/offenders` with reason `register_aor` and the
   AoR as `source` (a locked entry reports its lock end as `remaining`). Trade-off: an attacker can lock a legitimate AoR by
   failing on purpose from many addresses (a new device or a re-register
   after expiry is dropped until the lock ends); the exemption for a live
   binding and the 2xx clear limit the damage, `off` removes it.
2. `aorOf(req)` derives the AoR from the **To** header (RFC 3261 §10.2) and
   rejects with **400** when the user or host is empty, the user part
   contains any of `` @ \t\r\n<>;,"``, the user exceeds 128 characters, the
   host contains any of `` \t\r\n<>;,"``, or the host exceeds 255 characters.
3. `requestedExpires`: the Contact `expires` parameter wins over the
   `Expires` header (§10.2.1), each read as delta-seconds
   (`fsip.DeltaSeconds`: digits only, so a negative or signed value is
   ignored; above 2**32-1 clamped, §20.19); `0` marks an un-REGISTER;
   **absent everywhere returns zero with `unregister = false`**
   (`requestedExpires`, `internal/edge/register.go`), letting the response decide. If
   the 200 OK carries
   no expiry either, `GrantedExpires` returns that zero and `recordBinding`
   treats `granted <= 0` as a **removal** (`recordBinding`, `internal/edge/register.go`), so a
   registrar that grants no expiry leaves FreeSBC with no binding and no way
   to deliver inbound calls.
   A `Contact: *` (wildcard) is accepted only alone and with an expires of
   `0`; anything else is **400** (§10.3 step 6) and never forwarded.
4. Token: reuse the existing binding's token when one exists for this
   (AoR, Call-ID), else mint a fresh 12-byte CSPRNG token. The token must
   stay stable for the registration's whole lifetime, because the switch
   stores the Contact and uses it as the Request-URI of every future inbound
   call.
5. Walk `upstreamOrder(user)` (`edge/topology.go`) under the single shared
   budget. A node that answered nothing is penalized for the constant
   `switchCooldown` (`edge.go`; 30 s), so the phone's next REGISTER skips
   it in the dial order, and the attempt feeds the node's REGISTER circuit
   breaker `cooldownTable.RegisterUnanswered` (`cooldown.go`): after
   `registerBreakerThreshold` (3) consecutive unanswered attempts the breaker
   opens and `RegisterAllow` (`cooldown.go`, checked in `onRegister`, `edge/register.go`)
   refuses the node, so it is not dialed at all, for 30 s, then 1 m, then 5 m
   on each failed probe. Past the window one probe is admitted at a time; any
   response (a 401 included) closes the breaker and resets the backoff. When
   every node is refused, the edge answers 503 + `Retry-After: 30` itself
   (`onRegister`, `edge/register.go`, `freesbc_edge_register_breaker_rejects_total`).
   Alternatives are still tried first; the breaker only stops the retry of a
   dead node. The WARN is limited to one per node per 30 s plus one at each
   opening (`registerUnanswered`, `edge/register.go`).

Per attempt: `prepareForward(..., recordRoute=false)`; replace the Contact
with `registeredContact(user, token)` and carry the requested lifetime as the
one `Expires` header (a wildcard is forwarded as `*`, see below); forward
with `TransactionRequest`; pump responses.

| Header | Treatment on REGISTER |
|---|---|
| Request-URI | **unchanged** — the phone computed the digest over it |
| Contact (request) | replaced with `sip:<user>@private.ip:5060;transport=udp;fsbc=<token>` (`registeredContact`, `edge/register.go`), with none of the client's header parameters (its `expires` goes up as `Expires`, next row); a wildcard `*` un-REGISTER is forwarded as `*`, because it names every binding of the AoR, other devices' included |
| Expires (request) | when the Contact is replaced and `requestedExpires` found a lifetime (the Contact `expires` parameter, else the `Expires` header), every `Expires` header, in any case, is replaced by one carrying it (`onRegister`, `edge/register.go`; `SetHeader`, `internal/sip/header.go`). A Contact-parameter un-REGISTER (`Contact: <...>;expires=0` and no `Expires` header) is therefore forwarded with `Expires: 0`, and the registrar removes the binding FreeSBC removes. A REGISTER with no lifetime anywhere is forwarded with none, so the registrar's default applies; a wildcard un-REGISTER and a Contact-less query keep their `Expires` as sent |
| Contact (2xx) | when the request carried a Contact: **every** Contact removed and the client's own URI restored with `expires=<granted>` — sip.js treats a Contact mismatch as a failed registration. After a wildcard un-REGISTER every Contact is removed and none restored. A REGISTER with no Contact (a binding query) has the registrar's Contact list relayed verbatim (`pumpRegister`, `internal/edge/register.go`) |
| Via | top Via annotated with `received`/`rport`; FreeSBC's own Via prepended |
| Route | leading Route values naming FreeSBC stripped |
| Record-Route | **not added** |
| Path | never read, never written — there is no Path handling in the package |
| From/To/Call-ID/CSeq/Authorization | forwarded verbatim |

`transport=udp` is forced on the registered Contact because the switch copies
the stored contact into the Request-URI of an inbound INVITE, and a leftover
`transport=ws` would make it try to open a WebSocket back to the SBC.
Credentials, challenges and nonces are never logged.

**Failover rule**: the next node is tried whenever the attempt produced **no
final response** (`onRegister`, `internal/edge/register.go`). A node that answered only
provisionally and then died is still failed over — unlike the INVITE path,
where `responded` alone stops the series (`inviteToUpstream`, `invite.go`). The cooldown
penalty, by contrast, is applied only when the attempt produced **zero**
responses. **Any** final response — accept, challenge, or rejection — is a
real judgement and ends the series. A 401/407 from a node reached after failover is expected,
because the pool members share a registration store. After the loop:
**504** if the budget expired, else **503**.

**Binding expiry always comes from the response**, never the request:
`fsip.GrantedExpires` prefers the `expires` parameter of **this binding's**
Contact — the one carrying its `fsbc` token, since the 200 lists every
binding of the AoR (§10.3 step 8) and another device's lifetime must not be
taken for this one — then the response's `Expires` header, then the
requested value. Values are delta-seconds as above, so the result is never
negative. `granted <= 0` or an un-REGISTER removes the binding; a wildcard
un-REGISTER removes **every** binding of the AoR.

`Location` holds `byToken` and `byAOR` under one `RWMutex`, with
**compile-time** caps: `defaultMaxBindings = 20000` total and
`defaultMaxPerAOR = 10`. `Put` prunes **only that AoR** (a REGISTER is the
hottest path, and sweeping the whole table would make one registration's cost
grow with the table), refreshes in place when (AoR, Call-ID) already exists —
reusing the token — and otherwise enforces the two caps, returning
`ErrTooManyBindings`. Expired bindings are invisible to `ByToken`/`ByAOR`
before any prune runs; the 30-second prune ticker
(`Server.pruneExpiredRegistrations`, `edge.go`) reclaims memory and republishes
`freesbc_active_registrations` from `Location.Count`.

```mermaid
stateDiagram-v2
    [*] --> Active: recordBinding -> Location.Put (2xx with granted > 0)
    Active --> Active: refresh (same AoR+Call-ID) keeps Token, updates Source/ExpiresAt
    Active --> Removed: un-REGISTER or granted <= 0 -> Location.Remove
    Active --> Removed: Contact * un-REGISTER -> Location.Remove for every binding of the AoR
    Active --> Removed: WebSocket close -> Location.RemoveBySource
    Active --> Expired: ExpiresAt passed (invisible to lookups)
    Expired --> Removed: Location.Prune / pruneAORLocked
    Removed --> [*]
```

**What a 2xx must prove** (`bindingProof`, `credentialMatches` and
`rejectBinding`, `internal/edge/registerproof.go`, issue #303). A binding is
admission state (its source may place INVITEs), so `recordBinding` records or
refreshes one only when the REGISTER had a Contact (`bindingInput.hasContact`)
and either (a) carried an `Authorization` or `Proxy-Authorization` whose digest
username equals the To user, case-insensitive (`fsip.RegisterHead.User`, read
by `fsip.DigestIdentity` in the same pass that keys the attempt), or (b)
refreshes a live binding of the same AoR and Call-ID held by the same source
key (`refreshesBinding`, `regguard.go`). The registrar's 2xx is the proof that
the digest was valid, so the nonce need not be one FreeSBC relayed. With
`edge.allow_register_auth_mismatch` (restart-only, default false) any
credential satisfies (a) regardless of its username; the Contact requirement
and the no-credential rule still apply. Otherwise the 2xx is relayed to the
client unchanged but no binding is recorded: the request is counted in
`freesbc_edge_register_binding_rejected_total{reason}` (`no_contact`,
`no_auth`, `auth_aor_mismatch`, exported from zero) and logged at WARN
`registration binding not recorded` (Debug for `no_contact`, a query) with the
AoR, transport, source, reason and, for a mismatch, the digest username (never the response, the nonce or a
hash). A Contact-less REGISTER is a query (RFC 3261 §10.2.1): it is judged first and
neither adds nor removes a binding, whatever Expires it carries. Un-REGISTER,
`granted <= 0` and the wildcard path are removals and are not judged. Strike clearing in `registerOutcome` follows case (a) only, so a
credential-less refresh (b) refreshes the binding and clears nothing.

Transitions: `recordBinding` (`internal/edge/register.go`) performs the insert and
the removals; `Location.Put` (`location.go`) is the refresh-in-place
path; `Binding.Expired` (`location.go`) is the predicate that hides an
expired entry from `ByToken`/`ByAOR`; `Location.Prune` (`location.go`)
and `pruneAORLocked` delete expired entries; `RemoveBySource`
(`location.go`) is called from the WebSocket close hook.

`Location` keeps three indexes over one set of bindings: `byToken`, `byAOR`
and `bySource` (keyed by `Binding.Source`). Every insertion goes through
`Put` and every removal through `deleteLocked`, which maintain all three; a
refresh from a new source re-indexes the binding under it. `bySource` serves
`RemoveBySource` (no full scan) and `HasSource(transport, src)`
(`location.go`), the INVITE admission lookup (§7.5), which ignores
expired bindings exactly as `ByToken` does. There is no eviction: a full
table refuses a new binding (`ErrTooManyBindings`).

`Binding.Source` is the **transport source of the REGISTER**, never the
Contact host: the far side of the client's NAT pinhole for UDP, and the
pooled connection key for TCP/TLS/WS/WSS. A browser's own Contact typically
names a `.invalid` host, which is exactly why it is replaced; a TCP or TLS
phone's Contact is likewise never dialed.

On the close of a stream connection, `streamConn.Close` calls
`Location.RemoveBySource(ap)` and updates the registration gauge: a stream
registration is reachable only through its own connection (RFC 5626 flow
semantics), so keeping the binding would make FreeSBC accept calls it cannot
deliver.

### 7.5 INVITE classification

`onInvite` (`internal/edge/invite.go`) dispatches on the **arrival**
`guard` passed in (§7.1), then on the request:

1. **Admission** `admitPublicInvite` (`internal/edge/admission.go`),
   for an INVITE with no To-tag that did not arrive on the private socket
   — that is, a public out-of-dialog INVITE. It runs first, before
   anything that could answer a scanner. The source is, in order:
   - exactly the transport, IP and port of a live registration binding
     (`Location.HasSource`, an O(1) lookup in the `bySource` index that
     ignores expired bindings) → a **client** call. A WebSocket client's
     INVITE arrives on the connection that registered, whose remote address
     is what its binding records. A registration wins over a carrier
     source, so a client behind a carrier's address is never sent down the
     carrier path;
   - inside a carrier source (resolved `edge.carriers` addresses plus
     `edge.carrier_sources`, held by the carrier directory, §6) → a
     **carrier** call, with the carrier's name;
   - anything else → dropped **silently** (`dropSilently`): the handler
     returns without responding, and sipgo's `Server.handleRequest` then
     calls `TerminateGracefully`, which for a transaction with no final
     response is `Terminate` — it stops `Timer_1xx` (the 200 ms automatic
     "100 Trying"), removes the transaction and sends nothing, so there is
     no response for Timer G to retransmit. A retransmitted INVITE opens a
     fresh transaction and is dropped the same way.

   The switch is not a clause here: it speaks only on the private socket,
   so a public INVITE from its address is judged like any other. The check
   keys on the transport source only, never on From or any identity header.
2. To-tag present → `onReInvite` (§7.9).
3. Arrival on the **private socket** → `invitePrivate`
   (`internal/edge/carrier.go`), which classifies by Request-URI alone
   `classifySwitchRequest` (`carrier.go`; details in §6):
   1. the Request-URI, or the topmost remaining Route, carries an `fsbc`
      token → `inviteToClient` (`invite.go`): the binding is found by
      the token (`bindingForRequest`; there is no address-of-record fallback,
      and an unknown or expired token is **404**);
   2. the Request-URI host[:port] equals an `edge.carriers` entry →
      `inviteToCarrier` (§6);
   3. anything else → **404**. FreeSBC is never an open relay for the
      switch.
4. Otherwise a public INVITE that passed admission → `inviteToUpstream`
   (`invite.go`), for a client call or a carrier call alike. A client
   call goes to the node its From user hashes to, at the node's client port
   (`edge.switch`). A carrier call goes to a node chosen by the Request-URI
   user (or pinned by a carrier registration token) at the node's carrier
   port, stamped `X-FreeSBC-Carrier` (§6).

Every path opens its record with `beginDialog` (`invite.go`), which
answers **503** while draining (§7.1), **482** for a merged request and
**503** + `Retry-After` once shutdown has begun (the dialog table is closed,
§4.5).

An offerless INVITE (empty body) is forwarded as it is in every direction;
the offer is the callee's first SDP (§7.9a).

### 7.6 Upstream ordering, failover, cooldown

`hashUpstreamUser(user)` (`internal/edge/topology.go`) is FNV-1a 64 over the **lower-cased** user part —
SIP user parts are case-insensitive, and a phone that REGISTERs as "Alice"
and calls as "alice" must reach the switch holding its binding. Each node
name (`IP:port`) is hashed once with FNV-1a 64 when the pool is built
(`newSwitchPool`, `topology.go`).

`upstreamDialOrder(user, available)`:

```
userHash := hashUpstreamUser(user)
for each node: score[node] := finalizer(userHash XOR nodeHash[node])
ranked := nodes sorted by (score desc, name asc)
pool, cooled := orderByAvailability(ranked, available)
order := pool ++ cooled
```

The finalizer is the splitmix64 finalizer (`upstreamScore`, `topology.go`).
So: the highest-scoring node first, then the rest of the available pool in
score order, then every cooling node in score order at the tail
(`upstreamDialOrder`, `internal/edge/topology.go`). `orderByAvailability`
(`topology.go`) preserves input
order and, **when every name is cooling, returns the whole set as
available** — a cooldown is a suspicion, not a verdict — so the order is then
the full score order.

`hashUserFor(req)` (`invite.go`) picks the From user part, falling back
to the To user part and then the Call-ID. From is the caller's identity, so
a user's calls land on the same switch its REGISTER landed on (`aorOf`
hashes the same user). A carrier's call hashes the lower-cased Request-URI
user instead, the DID `carrierHashUser` (`carrier.go`).

`cooldownTable` (`internal/edge/cooldown.go`) is keyed by **name, never by
address** (the node's `IP:port`): `Available` is a lazy
expiry check with no sweeper, `Penalize` sets `now + switchCooldown` (30 s), `Recover`
deletes. The same table holds the REGISTER circuit breaker (§7.4 step 5):
unlike the cooldown, which only reorders, an open breaker stops REGISTERs
being dialed to the node. It is REGISTER-only; the INVITE path keeps the
cooldown alone. There is deliberately **no active probing** — no OPTIONS keepalive —
because a carrier's edge would drop or penalize unsolicited health checks.

INVITE failover to the next upstream node happens when the INVITE could not
be sent at all (`TransactionRequest` failed: the node is penalized and the
next one tried), or when the pump returned
`final == nil && !finalised && !responded && clTx.Err() != nil`
(`inviteToUpstream`, `invite.go`). `!responded` is an
invariant, not a heuristic: a node that answered had its answer negotiated
and its media relay started, so a second attempt would apply a second answer
and start the relay twice. A 486 is the callee's own judgement and is never
retried.

**Reload.** `Server.pool` is an atomic pointer to the current `switchPool`; a
request loads it once (`Server.switches`, `topology.go`) and takes its dial
order and every node's endpoint from that one pool (`inviteToUpstream`,
`onRegister`), so a reload during a failover series cannot leave an attempt
without a destination. A reload of `edge.switch` or `edge.switch_carrier_port`
stores a new pool (`Server.swapSwitches`, `switchreload.go`, from the `apply`
of `Server.PrepareReload`, §4.4): new out-of-dialog requests hash over the
new node list at once; rendezvous hashing moves only the users of a removed
or added node (to their next-ranked node, or onto the added node), which the
shared registration database absorbs; a dialog or subscription keeps the route it
recorded and never migrates, and a live call keeps the carrier port it was
sent to. The cooldown table is keyed by name, so a node that stays keeps its
cooldown and breaker state. A removed node is in no dial order any more but
**retires**: its IP stays in the pool, so the read filter still trusts it
(§7.1), topology hiding still masks it (`isSwitchHost`, `hide.go`) and the
carrier clamp still refuses it (§6.4). A carrier registration it made pins
nothing any more: `carrierRURI` hashes a call to it over the live nodes
(§6.8). It starts nothing new, or every call it placed would keep it in use
(so it places no new call and transfers or forwards none either): a request
from an IP that is no live node's (`Server.fromRetiringNode`,
`switchreload.go`) is answered 503 by `invitePrivate` (`carrier.go`, counted
as `no_target`), `subscribeToClient` (`subscribe.go`) and `onInDialog`
(`indialog.go`, a request with no To tag other than a NOTIFY), and a carrier
REGISTER other than an un-REGISTER by `switchNodeFor` (`carrierreg.go`); its
in-dialog requests, responses, ACK, CANCEL and OPTIONS keep-alive are
unchanged, except that a subscription on it is never extended:
`forwardInSubscription` (`subscribe.go`) answers a refresh from
either end 481 without relaying it, so the subscriber subscribes afresh
over the live nodes, and an unsubscribe or a NOTIFY is relayed but moves
the record's deadline only earlier (`subTable.refresh`). What holds the
node therefore ends: a call when it ends, a subscription at its deadline.
In the single-IP layout a reload that puts a literal carrier or a carrier
source on its IP fails while it retires
(`Server.checkRetiringCarriers`, §4.4). `Server.sweepRetiring`
(`switchreload.go`), on `Run`'s 30 s prune tick and only while a node
retires, drops a retiring node once `switchRetireGrace` (`inviteTimeout`,
5 min: the longest an INVITE series that took the old pool can dial it) has
passed since it left and nothing has referred to it for `cancelLinger`
(32 s, since the sweep that first found it unused: a call's transactions
can outlast its dialog, as a cancelled INVITE held by `lingerForFinal`, a
BYE retransmitted after a lost 200 or the ACK of a 487 do). A node is in
use when a live dialog (`dialogTable.privateIPs`, `dialog.go`: the confirmed
route's private remote, or `dialog.earlyPrivate` while early) or
subscription (`subTable.privateIPs`, `subscribe.go`) has its IP, unless a
live node has that IP too. It then forgets the node's cooldown and breaker
state (`cooldownTable.forget`, `cooldown.go`). A node re-added before that
is live again. `Server.poolMu` serialises the reload's store with the
sweep's, and guards when each node was first found unused, which a reload
clears.

### 7.7 Dialog record

A dialog is identified the RFC 3261 §12 way: **Call-ID + the caller's tag +
the callee's tag**. `dialogTable` groups records by Call-ID
(`byCallID map[string][]*dialog`) and every lookup but one then matches
tags:

- `lookup(callID, fromTag, toTag)` (`dialog.go`) finds a
  **confirmed** record whose tags the request names in either orientation;
  From = caller's tag and To = callee's tag means the request is from the
  caller, the reverse means it is from the callee. A request missing either
  tag names no dialog.
- `early(callID, fromTag)` (`dialog.go`) finds the **in-flight**
  record a CANCEL applies to: same Call-ID and the INVITE's From tag
  (RFC 3261 §9.1), so a CANCEL that merely guessed a live Call-ID cannot end
  someone else's call.
- `begin(req, callerPlane, limit)` (`dialog.go`) returns a `beginResult`
  and takes the session slot (`t.sessions`, see §7.1) in the same critical
  section that appends the record; it refuses —
  the handler answers **482 Loop Detected** — when an **early** record with
  the same Call-ID and caller tag exists (a merged request, §8.2.2.2), and
  refuses every INVITE once shutdown has closed the table (`beginDialog`,
  `invite.go`, then answers **503**), and with `beginFull` once
  `shield.max_sessions` records hold a slot (503 + `Retry-After`, §7.1). A confirmed record with the same
  identifiers is left alone: the new INVITE opens a record beside it. An
  INVITE can therefore never tear down another call by reusing its Call-ID.
- `newestRoutedByCallID(callID)` (`dialog.go`) is the one lookup
  that ignores tags. It returns the most recently created record carrying
  the Call-ID whose route has a `publicRemote` (records are appended in
  creation order, so it walks `byCallID` from the end). Only `confirm`
  writes a route, so an early record never qualifies and the choice is in
  effect the newest confirmed dialog. Its only caller is the relaxed NOTIFY
  routing of §7.8 (issue #84).

`dialog` (`dialog.go`) holds the Call-ID, both tags, the plane the
caller's in-dialog requests arrive on (`callerPlane`), the state, the
in-flight attempt, the route (`dialogRoute` (`dialog.go`): the two endpoints' transport
source addresses and their own Contact URIs), the media
session (attached once, then only closed), the `cancelled`/`callerGone`
flags, the caller's From and To URIs and the highest CSeq each endpoint has
used (what a BYE FreeSBC originates is built from), the early forks, the
relayed 2xx, the set of refused 2xx tags, the offer-slot state below, and
**one `sdpOrigin` per leg**
(`origin [2]sdpOrigin`, indexed by plane). Each leg's id is fixed for the
session's life and its version goes up by exactly one per body that leg is
sent (RFC 3264 §8), so an endpoint sees 1 → 2 across a re-INVITE rather than
jumps caused by bodies built for the other leg. A call that involves a
carrier also records the carrier's name (`carrier`, set once right after the
record is created by `setCarrier`, `dialog.go`): it is what routes the
dialog's later requests through the carrier rules of §6 (`hideLeg`,
`hide.go`). The record also keeps the real caller and callee From/To
addresses (`callerURI`, `calleeURI`, `uriForTag`, plus per-fork To for the early dialog), which `restoreIdentity`
puts back toward the switch when a public party echoes the masked form. It is
also what the admin call list shows (`dialogTable.calls`
(`dialog.go`): `carrier:<name>` and `switch:<ip:port>` as the two ends of a
carrier call). **Every mutable field of the `dialog` record is guarded by the
table's mutex**; the attached `mediaSession` guards its own `codecs` and
`applied` fields with its own mutex (`edge/media.go`).

**Offer state.** Three fields keep two offers from ever being in flight in
one dialog (all under the table mutex). `dialog.updateOffers` and `dialog.reInviteOffers`
(`dialog.go`) count the UPDATE and re-INVITE offers FreeSBC has forwarded
and not yet seen answered; `beginUpdateOffer` (`dialog.go`) refuses
(**491**, §7.9a) when either is non-zero, and `beginReInviteOffer`
(`dialog.go`) when an UPDATE offer is pending. `dialog.owed` (`dialog.go`) is
the `owedAnswer` (`offerless.go`) of a delayed-offer exchange: the callee's
parsed offer, who offered and who answers, the early fork it rode on (nil for
an offer in a 2xx), the INVITE CSeq its ACK must carry, the `release` of the
re-INVITE's offer slot and the backstop `timer`. At most one is outstanding,
and while it is both `beginUpdateOffer` and `beginReInviteOffer` refuse.
`end` stops the timer.

**Forks (early dialogs).** While the record is early, every response of the
forwarded INVITE is attributed to a fork by its To tag (`fork`,
`dialog.go`). An `earlyFork` (`dialog.go`) holds that fork's own
answer body, the codecs it agreed, the media address it signalled, its
own `o=` identity and **its route** (`route`, `routed`; `setForkRoute`,
`dialog.go`, written when the first response with a To tag is relayed,
before it goes out). The fork route is what lets a PRACK or UPDATE in an
**early** dialog be matched and routed: `lookupEarly` (`dialog.go`)
matches the caller's tag plus a routed fork tag, `routeFor` (`dialog.go`)
gives `retargetInDialog` the fork's contacts, and `directionFor` consults it
for those two methods only. A re-INVITE, BYE, INFO or NOTIFY still needs a
confirmed record. An UPDATE answered in an early dialog updates the fork
(`noteForkUpdate`, `dialog.go`; the last body the caller saw, the
callee's media address and codecs, and the media follows this fork), so the
later 18x and the 2xx restate that body; `originFor` (`dialog.go`) gives
bodies toward the caller the fork's `o=` identity. The first body a fork sends is negotiated against the
**original** offer `negotiateFork` (`edge/media.go`); a later body on the
same fork is answered with the same bytes again; a body on another fork is
negotiated afresh. The anchored media follows whichever fork answered last
(`followFork` → `pointMedia`, `edge/media.go`), re-arming the latch when
the address moves; a 2xx from a fork re-points it to that fork. A body-less
2xx on a fork that never answered reuses the answer the media is following
(a far end whose 183 and 200 carry different To tags); with no answer at all
it cannot be anchored. There is still **one media session per record**, so
early media from two forks at once shares one anchor.

```mermaid
stateDiagram-v2
    [*] --> dialogEarly: begin(callID, callerTag)
    dialogEarly --> dialogEarly: response on fork (To tag)
    dialogEarly --> dialogConfirmed: confirm(calleeTag, route) before relaying the 2xx
    dialogEarly --> dialogEnded: endUnlessUp / end
    dialogConfirmed --> dialogEnded: end
    dialogEnded --> [*]
```

Transitions: `confirm` (`dialog.go`) runs **before the 2xx is
relayed** (`relayInviteResponse` → `commit`, `invite_leg.go`), so
the ACK the caller sends the instant it sees the 2xx always finds the
record. It records the callee's tag and the route, adopts the confirming
fork's `o=` identity for the caller's leg, drops the fork table, and refuses
when the state is not early, **no media was ever anchored**, or the call has
been cancelled. `endUnlessUp` (`dialog.go`) ends only a still-early
dialog and is deferred by every INVITE path; `end(reason)` (`dialog.go`)
is the single exit for a BYE, the media watchdog, shutdown and a failed
INVITE. `end` is idempotent — the state transition under the table mutex
elects the one caller that does the work, and so the one whose `endReason` is
recorded — and removes exactly this record from its Call-ID's list.

`confirm` releases the lock before touching metrics, then starts **one
goroutine per call**: `<-sess.Done()`, then `d.end(reason)` with the reason
the session reports (`endReasonOf` over `Session.Cause()`, below), and
`onMediaEnd` when that `end` was the one that ended the dialog (see below). That goroutine's
only exit is the session's `Done` channel, so it cannot outlive the call.

**Provisionals a final overtakes (sipgo workaround, #213).** sipgo starts one
goroutine per response, so a 180 or 183 read just before a 200 can reach the
INVITE client transaction after it, which is then Accepted (or Completed) and
drops the 1xx (RFC 6026 §7.2); `Responses()` never carries it. The transport
layer's `OnMessage` handler `provTable.observe` (`prov.go`, installed after
`sipgo.NewUA` in `Server.Run`, `edge.go`) runs in the read goroutine in wire
order (after the transaction layer has started each response's goroutine, so it may not have recorded a final yet) and sees the same `*sip.Response` the transaction later hands over. For
each INVITE client transaction registered before its request is sent
(`provTable.register`; `invite.go` upstream and client legs, `carrier.go`) it
keeps up to 32 responses. When `pumpInvite` (`invite_leg.go`) reads a final response it first relays, through the same path as a channel
response, every recorded provisional with a lower sequence (all of them, when the final is not recorded yet: nothing read after it can be) that it has not
already read from the channel `provTable.before` (`prov.go`), so 180 then 200, 183 with
SDP then 200 and 180 then 486 reach the caller in order, and a 183's fork
answer is recorded before the 2xx. A 1xx that arrived after the final has a
higher sequence and is never replayed. sipgo sends on `Responses()` under the
transaction's FSM lock, so a 1xx it accepted always precedes the final on the
channel; the pump returns after a final, so no 1xx is relayed after one.
Re-INVITE relays and forked 2xx after the first (`watch2xx`) are not covered.
Remove it when sipgo delivers responses to one transaction in arrival order
(upstream: emiago/sipgo#306, fixes proposed in #307 and #354, not merged).

**2xx retransmissions and late forks (Timer M).** The INVITE client
transaction is **not** terminated after a 2xx: sipgo keeps it in the RFC 6026
Accepted state until Timer M (64·T1) and passes every later 2xx to the
`OnRetransmission` hook `watch2xx` (`invite_leg.go`) installs. A
retransmission of the confirmed dialog's own 2xx is relayed again — the same
response, never re-negotiated — so one lost 200 on the caller's leg does not
fail the call (RFC 3261 §13.3.1.4, §16.7 step 10). A 2xx from **another**
fork, after the record is confirmed, is a second dialog with no media anchor:
FreeSBC ACKs and BYEs it once `refuse2xx` (`invite_leg.go`) and only
re-ACKs its retransmissions (`dialogHook.reject` remembers the tag). The same
applies to a 2xx FreeSBC cannot anchor and to one that races a CANCEL.

**No callback keeps an ended dialog alive (issue #228).** A server or client
transaction lives until its terminate timers (about 32 s), and a stopped
`time.Timer` stays in the runtime's timer heap, with its closure, until the
heap is cleaned up. So the callbacks registered on them (`OnCancel`,
`OnRetransmission`, the ACK and owed-answer backstops, a `lingerForFinal`
goroutine) capture a `dialogHook` (`dialog.go`), not the `*dialog`, `inviteLeg`
or `owedAnswer.release` bound to it. `dialog.end` calls `release`, after which
`hook.dialog()` is nil: a CANCEL or timer then does nothing, and a late 2xx is
ACKed and BYEd from the far side alone (the refused tags live on the hook).
Otherwise the record, its media session and its forks would stay reachable for
those 32 s and the memory held would scale with the call rate
(`TestEndedDialogNotRetainedByTransactionHooks`).

`count()` counts only confirmed dialogs; that is what `ActiveCalls`
(`edge.go`) reports. `freesbc_active_sip_dialogs` is a separate mechanism
over
the same set: the `Metrics.dialogs` gauge moved by `DialogStarted`/
`DialogEnded` (`edge/metrics.go`) in `confirm`/`end`, sampled
through `Snapshot().ActiveDialogs` and `ProxyStats.ActiveDialogs` (`admin/server.go`).

An `inviteAttempt` (`dialog.go`) holds the request **as forwarded** (so a
CANCEL carries the same top-Via branch) and the **series** cancel function
(never a per-attempt one). `track` deliberately overwrites per attempt, and
the stale entry deliberately survives between two attempts so a CANCEL
arriving in that window still ends the series. `cancelSeries` removes and
returns it, so exactly one caller ever cancels (see the CANCEL paragraph in
§7.8 for `sent`/`cancelled`).

**There is no SIP-level dialog expiry timer.** A confirmed dialog is
reclaimed automatically only through its media session's `sess.Done()`: by
the media silence watchdog, or for a browser leg by an established leg's
ICE Failed (`CloseICEFailed`) or an establishment or relay failure. When
media ends the dialog (silence, ICE failure, a WebRTC leg that fails to
establish or certificate verification, or a relay fault), `end()` reports it
and the watcher calls the table's `onMediaEnd` — `byeBothEnds`
(`indialog.go`, wired in `New`, `edge.go`) —
which sends **each endpoint a BYE on behalf of the other** (RFC 3261 §15):
From/To and tags from the record, the Request-URI the endpoint's own
Contact, the CSeq one above the highest the other endpoint used, out the
same pinned socket `prepareForward` would use. A BYE toward a carrier or a
client masks the switch's address in From/To the way §6 describes
`sendMiddleBye` (`indialog.go`). Otherwise both would keep a silent call and the switch's
own later BYE would get 481. An early dialog is bounded by
`inviteTimeout` (`invite.go`; `5 * time.Minute`).

**A missing 2xx ACK (`ack.go`).** When `relayInviteResponse` relays the 2xx
of an initial INVITE it records the ACK the caller's plane owes
(`armAckTimer`, `dialog.ack`: plane, INVITE CSeq) and, unless an owed answer
already has its own backstop (`armOwedTimer`, §7.9a), starts a timer of
`ackBudget()` (32 s, the 64·T1 horizon of RFC 3261 §13.3.1.4; the `ackWait` test seam).
`onAck` clears the record when the ACK of that plane and CSeq arrives. A
miss is noted once per transaction (`noteAckMiss`, `ackOwed.counted`) in
three ways: the callee's BYE arrives while the ACK is still owed (the
callee's own 64·T1 fires just before ours; RFC 3261 §15 allows no other BYE
before the ACK) and the ACK is still missing after `byeAckGrace` (500 ms;
the ACK and the BYE are independent flows that can cross, and an ACK that
lands within the grace makes the BYE an ordinary `bye_*`), which is
`ack_timeout` terminated by the callee and is checked before the relayed BYE's outcome, since a caller whose ACK is lost
often misses the BYE too; the timer fires, which is `ack_timeout`
terminated by the proxy followed by `byeBothEnds`; or `owedExpired` fires
with the ACK also owed, which stays `answer_timeout` but is counted. A miss
increments `freesbc_edge_ack_missed_total{plane}`, logs at Debug, and logs
at WARN for the first miss of a plane and then at most once per
`ackMissWarnEvery` (1 min) with a `suppressed` count and the advertised
URI the ACK should have reached (`ackMissTracker`). Re-INVITE 2xx ACKs are
not watched.

**Why a call ended.** `end(reason)` takes an `endReason` (`dialog.go`), a
closed set that is both the `reason` log value and the label of
`freesbc_edge_calls_ended_total` (every label exported from the start, zero
included):

| Reason | Who calls `end` |
|---|---|
| `bye_caller`, `bye_callee` | the BYE path in `onInDialog` (`indialog.go`), for any final `byeEndsDialog` accepts; the side is the BYE's plane against `dialog.callerPlane` |
| `bye_unanswered` | the same path when `forwardAndRelay` failed: the far side never answered the relayed BYE, the requester got a 200 and FreeSBC re-sent the BYE statelessly |
| `rtp_silence` | the media watcher, the session closed by its silence watchdog (`media.CloseSilence`) |
| `dtls_failure` | the media watcher, a browser leg that failed to establish or whose peer was not verified (`media.CloseLegFailed`: ICE, DTLS or fingerprint) |
| `ice_failed` | the media watcher, an established browser leg whose ICE agent entered Failed (`media.CloseICEFailed`): the selected pair and candidates are gone and media cannot resume |
| `media_fault` | the media watcher, any other close the dialog did not ask for (a relay goroutine panicked, `media.CloseFault`) |
| `reinvite_refused` | `onReInvite`, a re-INVITE 2xx whose answer cannot be anchored |
| `ack_timeout` | `onInDialog` when the 2xx sender's BYE arrives while the caller's ACK is owed (terminated by the callee), or `ackExpired` (`ack.go`), the 32 s backstop (terminated by the proxy); see above |
| `answer_timeout` | `owedExpired` (`offerless.go`), the 32 s backstop for an answer owed to a delayed offer (§7.9a) |
| `answer_unusable` | the answer to a delayed offer in an ACK or PRACK, or the 2xx answer to an UPDATE, cannot be anchored |
| `shutdown` | `byeOnShutdown` (`edge.go`) for a confirmed call, which also sends both ends a BYE; `closeAll` for one answered during its wait (§4.5) |

`internal/media` reports why a session closed without knowing about SIP:
`Session.Cause()` and `WebRTCSession.Cause()` return a `media.CloseCause`
(`CloseRequested`, `CloseSilence`, `CloseLegFailed`, `CloseICEFailed`,
`CloseFault`) that the winning close stores before `Done` fires, so a later
`Close` cannot rewrite it. `WebRTCSession.Fail` is the close the edge uses
when it rejects a leg's peer itself. `end` logs `"call ended"` at Info for a confirmed dialog only,
with `sip_call_id`, `reason`, `terminated_by` (`caller`, `callee` or
`proxy`: the side that sent the BYE for `bye_caller`, `bye_callee` and
`bye_unanswered`, the callee for an `ack_timeout` caused by its BYE, the
proxy for every timer, media, refusal and shutdown reason; `endBy` names it
where the default of `end` is wrong), `duration` (since `confirmedAt`),
`webrtc`, `carrier` and the media `stats`, and counts the reason; an early dialog that
`endUnlessUp` ends is neither logged nor counted. `byeBothEnds` logs the same
`reason` ("ending the call; sending BYE to both ends").

**Why an INVITE was refused.** A final response the edge itself sends to an
out-of-dialog INVITE goes through `rejectInvite` (`invite.go`), which
counts an `inviteReject` (`invite.go`) in
`freesbc_edge_invite_rejects_total{reason}` before answering. The set is
fixed and every label is exported from the start:

| Reason | Response | Where |
|---|---|---|
| `early_cap` | 503 | `maxEarlyPerSource` reached for a client source (§7.5) |
| `draining` | 503 + `Retry-After: 30` | `beginDialog`: drain mode is on and the call is a carrier call (§7.1); sent by `rejectBusy`, before a slot, a rate token or a port is taken |
| `shutting_down` | 503 + `Retry-After: 30` (`beginDialog`); 503 (`rejectMedia`) | `beginDialog` once the table is closed (§4.5), sent by `rejectBusy`; `rejectMedia` for `errShuttingDown` (a handler that began before the close) |
| `loop_detected` | 482 | `beginDialog`, the INVITE merges with a call in progress |
| `no_public_side` | 488, 480, 503 | no listener for the INVITE's transport, or for the client's or carrier's leg |
| `webrtc_disabled` | 488 | a call to a ws/wss client with no DTLS identity |
| `no_target` | 404, 503 | a switch INVITE naming no client token or carrier, or from a switch node a reload removed (§7.6), a client with no binding, a carrier with no resolved address |
| `too_many_hops` | 483 | Max-Forwards exhausted |
| `media_failed` | 488 | no common codec, a renumbered answer, an unparsable or unanchorable body (`rejectInviteMedia`, `invite_leg.go` for an answer that cannot be anchored) |
| `port_exhausted` | 503 | `media.ErrPortsExhausted` |
| `upstream_failed` | 503 | `giveUp`: every switch or carrier attempt failed |
| `timeout` | 408 | `giveUp`: the INVITE's own budget ran out |
| `session_cap` | 503 + `Retry-After: 5` | `beginDialog`: `shield.max_sessions` calls already hold a slot (§7.1); sent by `rejectBusy`, which counts like `rejectInvite` |
| `invite_rate` | 503 + `Retry-After` | `beginDialog`: `shield.invite_rate_limit` exhausted (§7.1) |
| `credential_mismatch` | 403 | `onInvite`: a registration source's credential names a username no live binding at its transport and source has proved (§14.1); before any slot, token or port |

Only the handler's own refusal counts. A silent admission drop stays in
`freesbc_edge_admission_drops_total`; a response relayed from the far side is
not the edge's; a re-INVITE refusal (`rejectMedia` from `onReInvite`) is not
an INVITE reject; the 487 a caller's own CANCEL earns is sipgo's. A
retransmitted INVITE is matched to the existing server transaction by sipgo
and never reaches the handler again, so each INVITE is counted once. PRACK/100rel
and delayed offers pass end to end (§7.9a), so there is no 420 or offerless
488 to count.

**Why an INVITE never connected.** Every out-of-dialog INVITE that ends
without a confirmed dialog writes one `invite failed` line and counts in
`freesbc_edge_invite_failures_total{leg,direction,class}`, through
`Server.inviteFailed` (`invitefail.go`) and the `inviteFlow` the handler
makes on arrival; its `done` flag makes the first report the only one. The
report is made where the outcome is known: `pumpInvite` for a far-end final
of 4xx to 6xx, read from the response as received (`relayResponseHide`
works on a clone, so the `Reason` header hiding strips is still there),
`rejectInvite` for a final the edge generates (`source=edge`, the class from
its code), `giveUp` when there was no final at all (`source=timeout`, Warn,
class `timeout`, `code` the 408 or 503 sent), and `bridgeCancel` for the
caller's own CANCEL (`source=cancel`, Debug, not counted). `leg` is the far
end the INVITE was heading for, `direction` follows
`freesbc_edge_carrier_requests_total`, and `duration` runs from the INVITE
being sent (from its arrival when it never was). A 3xx and a 2xx are not
failures. `reason_phrase` and `sip_reason` come from the far end and are cut
at 256 bytes; no SDP or credential is logged. A session or rate cap refusal
(`rejectBusy`) logs at Debug while its own WARN is rate-limited.

### 7.8 Forwarding mechanics

`prepareForward(req, from, to, dest, recordRoute)` (`forward.go`)
implements RFC 3261 §16.6 in order:

1. `req.Clone()` — the inbound request stays intact for the response path.
2. `annotateVia` (`forward.go`): add `received=<host>` when the top Via's
   host differs from the real source, and fill `rport=<port>` **only when the
   client asked for it** by sending an empty `rport` parameter.
3. `stripOwnRoutes` (`forward.go`): remove **leading** Route values
   naming FreeSBC (`isSelfRoute`: its address, or the `fsbc-rr` marker), in a loop — after a transport change there are two of
   them (the double Record-Route pair); then `sanitizeExtensions` trims
   `Allow` (§7.3) and `stripInternalHeaders` removes any
   `X-FreeSBC-*` header (§6). Whatever FreeSBC itself stamps for the switch
   is added after `prepareForward` returns.
4. Max-Forwards: fail with `errMaxForwards` (→ **483 Too Many Hops**) when
   the request **arrived** with 0 (RFC 3261 §16.3 step 3); otherwise replace
   the header with a fresh one holding the value minus one, so a request
   that arrives with 1 leaves with 0. It is replaced, not decremented in
   place, because sipgo's `Clone` shares the header pointer with the
   original and every failover attempt re-forwards that original. When the
   header is absent, append `Max-Forwards: 70`.
5. When `recordRoute`: **RFC 5658 double Record-Route** — prepend the
   origin-facing value, then the destination-facing value, so the
   destination-facing one ends up on top. A UAS builds its route set from
   the request's list in order (§12.1.1); a UAC from the response's list in
   reverse (§12.1.2).
6. Prepend our own Via with a fresh branch.
7. Set transport, destination, and `Laddr` from the pinned side.

Record-Route is added on the initial INVITE in every call direction
(public → switch, switch → client, switch → carrier) and **not** on
REGISTER, ACK, BYE/INFO/NOTIFY or re-INVITE. The pair is a private-side
message only: toward a public party `hideToPublic` (and
`hideRecordRoutesToClient` on a client's response) reduce it to FreeSBC's
public entry (§6.6, issue #166).

**Public legs (carriers and clients).** A request that goes to a carrier or a
client takes the same steps and then `hideToPublic` (`prepareForwardFor`,
`hide.go`): the switch's Vias, Record-Routes, foreign Routes, private
identity hosts and `X-FreeSBC-*` headers do not leave, and a client also loses
every header outside the allowlist. `hideLeg` (`hide.go`) decides per
request from the dialog's carrier, and the matching response rewrite is
`respHide` (`hide.go`). The rules are in §6.6; they apply to every
in-dialog request (ACK, BYE, re-INVITE, PRACK, UPDATE, INFO, NOTIFY) because
those handlers all go through `prepareForwardFor` / `relayResponseHide`.

Every outbound request uses `noBuild` (`forward.go`), a no-op
`sipgo.ClientRequestOption`: passing *any* option suppresses sipgo's default
request-building pass, which would otherwise add its own
Via/From/To/Call-ID/CSeq. A proxy must send exactly the headers it
assembled.

**Response relay** (`relayResponseHide`,
`forward.go`): clone the response, pop our own Via (failing the relay
if the top Via is neither FreeSBC's advertised address nor carries the branch
of the request FreeSBC forwarded (`topBranch`), or popping would leave none; a response to the
switch on a carrier leg may be left with none, because its own Vias are put
back, `popOwnVia`, `forward.go`), run `sanitizeExtensions`, strip
`X-FreeSBC-*`, apply the carrier-leg rewrite for the mode, run the caller's
`adapt`, set the destination to the original request's source, count it, and
respond. A send failure is logged, not returned. `errResponseDropped` is a
shared sentinel that means "keep pumping". `forwardAndRelay`
(`forward.go`) is the whole loop for a non-INVITE request: send it,
pump every response back, return the final one.

**100 Trying is never forwarded** `Forwardable` (`sip/request.go`):
the server transaction generates its own, and a switch that sends 100 with a
single Via would make it unroutable.

**ACK** is forwarded **statelessly** with `WriteRequest` (`onAck`,
`indialog.go`), because a 2xx ACK is a separate end-to-end transaction
and sipgo refuses an ACK in `TransactionRequest`. An ACK whose top Via
matches a live INVITE server transaction (every non-2xx ACK, which reuses the
INVITE branch, and the 2xx ACK of a client that reuses it too) goes to
sipgo's transaction, never to the ACK handler. `guard` therefore starts
`drainAcks` (`edge.go`) for every INVITE: it reads `tx.Acks()` until the
transaction ends, so sipgo parks no goroutine and logs no `ACK missed`. After
a non-2xx final the ACK is absorbed (Debug log; the edge's own client
transaction ACKs the far end's hop), after a 2xx it runs through
`guard(onAck)` like any ACK. After a 2xx the drainer stops at
`ack2xxDrainWait` (8 s) instead of Timer L (32 s, #170): a branch-reusing
2xx ACK follows the 2xx by one round trip, and one later than 8 s reaches no
handler (sipgo logs `ACK missed`). An ACK that cannot be routed is dropped with no
response. An ACK body is only
ever the answer to an owed offer (§7.9a): `takeOwed` matches the answerer's
plane and the INVITE's CSeq, and the body is rebuilt for the far end and kept
`dialog.lastAck` (`dialog.go`) so a retransmitted ACK for the same CSeq, sent
when the first never reached the callee, is restated with the same body and
the media is not touched again (it is cleared when the next offer exchange
starts); any other ACK body is dropped. `ackMu` makes a duplicate ACK that
arrives at once wait for the first. An ACK cannot be refused, so an owed answer
that is missing or unusable is forwarded without a body and the call is ended
with a BYE to both sides. Every ACK also clears the 2xx ACK watch of its plane
and INVITE CSeq (`clearAck`; see "A missing 2xx ACK" in §7.7).

**CANCEL.** When sipgo matches a CANCEL to a live INVITE server transaction
it writes 200 to the CANCEL, then feeds it to the INVITE server
transaction's state machine, whose cancel action fires the `OnCancel` hook
(registered by `bridgeCancel`, `invite.go`, for `inviteToUpstream`,
`inviteToClient` and `inviteToCarrier`) **while holding
the transaction's FSM lock**; only after the hook returns does the FSM send
the **487** toward the requester itself (sipgo v1.6.0:
`TransactionLayer.handleRequest`, sipgo `sip/transaction_layer.go`;
`ServerTx.actCancel`, sipgo `sip/transaction_server_tx_fsm.go`). The hook therefore does no
network I/O: it calls `cancelCall(d, cancelByCaller)` (`invite_leg.go`),
which **synchronously** marks the record cancelled (`cancelSeries`,
`dialog.go`) — from that instant `confirm` refuses, so a 2xx racing the
CANCEL is ACKed and BYEd, never relayed after the 487 — takes the in-flight
attempt, and hands the CANCEL to a goroutine (`sendCancel`,
`invite_leg.go`). `sendCancel` builds the CANCEL from the **forwarded**
request so it carries that branch, sends it on a **5 s** context, and
cancels the series context as soon as it is on the wire (which is what
releases the media promptly instead of waiting on the forwarded INVITE's
transaction timer).

An attempt is **tracked before its INVITE is sent** (`track`,
`dialog.go`), so no CANCEL can fall between the send and the
bookkeeping. A CANCEL that takes an attempt whose INVITE is not on the wire
yet does not send its CANCEL (it would overtake the INVITE, be answered 481,
and leave the INVITE ringing); `markSent` (`dialog.go`) tells the
sender, which CANCELs the moment the INVITE is out. `track` refuses once
the series is cancelled, so no later attempt starts.

The `onCancel` (`indialog.go`) handler only ever sees an **orphan**
CANCEL: it looks up the early record by Call-ID **and From tag**
(`dialogTable.early`) and answers **200** if there was an attempt to cancel
and **481 Call/Transaction Does Not Exist** otherwise, because answering 200
would tell the sender its request was cancelled when nothing was. RFC 3261
§16.10 would have a proxy with no response context forward such a CANCEL
statelessly; FreeSBC deliberately does not. Every INVITE it forwards has a
record here, so an orphan CANCEL that matches none has nothing downstream to
cancel, and relaying it would let any source that knows a Call-ID inject
CANCELs toward the switch.

Once the series context is cancelled, `pumpInvite` does not simply return: it
calls `abandonAttempt` (`invite_leg.go`), which CANCELs the branch if no
CANCEL was sent yet and then runs `drainCancelledInvite`
(`invite_leg.go`) for `cancelDrain` (300 ms) so the far end's 487 is
still matched by the live client transaction and ACKed by the transaction
layer (RFC 3261 §17.1.1.3). When no final has come by then the pump still
returns, but the transaction is not terminated: a goroutine keeps waiting
for up to `cancelLinger` (32 s, at most `maxCancelLingers` = 4096 at once,
over which the transaction is terminated after the 300 ms as before), so a
2xx that crossed the CANCEL on a slow far end is still matched and ACKed and
BYEd, and any final ends the wait early. The same helper serves all three
INVITE paths (to the switch, to a client, to a carrier), and its wait
`lingerForFinal` (`invite_leg.go`) also serves an abandoned re-INVITE
(§7.9), sharing the cap. A 2xx that arrives after the
caller cancelled is never relayed or confirmed: it is ACKed and BYEd.

**FreeSBC's own ACK/BYE.** `ackThenBye` (`invite_leg.go`) builds both with
`TeardownRequest` (`sip/request.go`), which follows the dialog's
route set: the 2xx's `Record-Route` list reversed (RFC 3261 §12.1.2), cut by
`OwnRecordRoute(topo.isSelfRoute)` at FreeSBC's own entries, since the INVITE
carried them. A loose router first means `Route` headers and the
Request-URI is the remote target; a strict router first becomes the
Request-URI with the target appended as the last `Route` (§12.2.1.1). The
request is sent to the first route when it names an IP literal, else to the
2xx's transport source (the nearest hop): a hostname route is never
resolved, keeping the edge free of DNS on dialog traffic. `FromListener(side.laddr)`
pins the socket it leaves by, as `forward` pins a relayed request
`teardownOpts` (`invite_leg.go`).

**INVITE backstop (Timer C).** When `inviteTimeout` expires with the caller
still waiting, the pump's `ctx.Done` arm runs `abandonAttempt`
(`invite_leg.go`): it CANCELs the pending branch (RFC 3261 §16.8)
and drains for its 487, and `giveUp` (`invite.go`) then sends the caller
**408 Request Timeout** (§16.7 step 6). `giveUp` synthesises a caller's
missing final on every INVITE path: nothing when its own CANCEL already got
it a 487 from sipgo, **408** at the backstop, **487** when an orphan CANCEL
ended the call, and the path's own status otherwise. A path that has already
finalised the caller (a relayed final, or the pump's own 488) sends nothing
more: a transaction finalises once. The pump's 488 for an answer it cannot
anchor on a **provisional** also CANCELs that branch, which would otherwise
ring on.

**BYE / INFO / NOTIFY / REFER / MESSAGE / PRACK / UPDATE** `onInDialog` (`indialog.go`): resolve
direction, forward without Record-Route, retarget the Request-URI to the far
end's own Contact, rewrite the Contact, and relay under a **32 s** budget. The CSeq of every in-dialog request is recorded per
endpoint `noteCSeq` (`dialog.go`). On a forwarding failure and
**only for BYE**, FreeSBC makes one stateless re-send attempt toward the far
side and then answers **200** to the requester — answering 408 would tell the
switch its hangup failed and sofia would keep the leg. A BYE ends a dialog
only when its tags name that confirmed dialog **and** the far end agreed:
a 2xx, a 481 or 408 (which end the dialog for the sender too, §12.2.1.2), or
no answer at all `byeEndsDialog` (`indialog.go`). A BYE with tags
that match no dialog is still forwarded — the endpoint answers 481 — but
tears nothing down, and a 401/407 challenge leaves the call up.

An out-of-dialog request (no To tag) from the switch is classified first,
by Request-URI alone `classifySwitchRequest` (`carrier.go`; §6): an
`fsbc` token goes on to `directionFor`; a request addressed to a carrier is
answered **405** here (REGISTER, INVITE and OPTIONS have their own
handlers); anything else is **404**.

NOTIFY takes the generic path whatever its `Event`: the proxy does not
interpret BroadSoft `talk`/`hold` (or `conference`, `refer`); the endpoint
does. FreeSWITCH's in-dialog NOTIFY on an **early** dialog (`Event: talk`
answering a ringing phone) matches no confirmed dialog and is routed by the
`fsbc=` token its Request-URI still carries, like the INVITE. Out-of-dialog
NOTIFY (no To-tag) is decided per plane: from the switch it is forwarded
when the token names a binding FreeSBC holds (MWI, `Event: message-summary`);
a token that names no binding is answered **481** (no target; RFC 6665 §4.1.3), a carrier destination **405**, and anything else **404**; from a public
source it is answered **481** before direction resolution, since a NOTIFY
needs a subscription or a dialog (`onInDialog`, `indialog.go`). A NOTIFY with a To-tag
is first matched against `subTable` and, on a match, forwarded along that
subscription (`onInDialog`, `indialog.go`, §7.8a); only one that matches no
subscription falls through to the dialog rules below.

A NOTIFY from the switch that **has** a To-tag but that `directionFor`
cannot route — its tags name no dialog and its Request-URI carries no
binding token — gets one relaxed lookup before it is refused
(`onInDialog`, `indialog.go`; `relaxedNotifyDirection`,
`indialog.go`; issue #84). FreeSWITCH's `uuid_phone_event` NOTIFY
(`Event: talk` resuming a held call) copies its To header verbatim from
the `sip_full_to` channel variable (mod_sofia's
`SWITCH_MESSAGE_INDICATE_PHONE_EVENT`), so its To-tag can be another leg's
— the captured resume NOTIFY had To identical to From — and the client
accepts it when registered directly to FreeSWITCH. The rule: a NOTIFY that
arrived on the private socket (`inbound.private()`) and whose Call-ID names
a dialog FreeSBC holds is forwarded to that dialog's public side
(`publicRemote`, retargeted to its `publicContact`) and is **never refused
because of its tags**; neither the To-tag nor the From-tag is checked.
When several records share the Call-ID, the most recently created one with
a usable public route wins (`newestRoutedByCallID`, §7.7) — in practice the
newest confirmed dialog, since an early record has no route. It is answered
**481** only when no record carries the Call-ID or none has a public side
to send to. The To header is forwarded verbatim, never rewritten to the
dialog's tag: FreeSBC does not fabricate dialog state. The first relaxed
routing on a dialog is logged at **WARN** (Call-ID, From-tag, stray To-tag,
the dialog's two tags) and every later one at **Debug**, since FreeSWITCH
retries about once a second `noteRelaxedNotify` (`dialog.go`); the WARN
going quiet is the signal that the switch stopped sending the stray tag.
There is no metric: the edge counters are per method and transport, and
none fits a routing decision. The relaxation is NOTIFY-only and
private-plane-only: BYE, INFO and ACK with a stray tag, and every NOTIFY
from a public source, keep exact tag matching (a public one takes the public
fallback below), and the no-To-tag rule above is unchanged.

**Direction resolution** `directionFor` (`indialog.go`):

- A request whose Call-ID and tags name a confirmed dialog is routed by that
  record — `publicRemote` toward the client or carrier, `privateRemote` (the
  winning switch node: a dialog never migrates mid-call) toward the switch —
  **provided it arrived on the plane of the endpoint its tags say sent it**.
  A request that names the caller's tags but came in on the callee's side is
  not treated as that dialog's.
- Otherwise, from the switch: `bindingForRequest(req)` (`invite.go`; an
  in-dialog request on a confirmed dialog from the switch carries no binding
  token, so without a record this only helps a pre-dialog request, an
  early-dialog NOTIFY sent to the stored contact, or an out-of-dialog
  NOTIFY); no binding → **481**, except for a NOTIFY with a To-tag, which
  `onInDialog` then routes by Call-ID alone (`relaxedNotifyDirection`,
  above). `directionFor` itself is unchanged by that rule.
- Otherwise, from a public source with no dialog on record: if the source
  is a carrier source that owns no live registration (`carrierFallback`,
  `carrier.go`), the request is hashed by the Request-URI user (the DID,
  as its INVITE was) to a switch node and sent to that node's **carrier**
  port (`carrierAddr`); `stampCarrier` (`carrier.go`) names the carrier
  and `restoreCarrierRURI` (`hide.go`) puts back the Contact the node
  registered when the Request-URI carries a registration token (§6).
  Otherwise it is a client's request and is hashed by `hashUserFor` to a
  switch node's client port. **This fallback deliberately never 481s**; the
  switch answers honestly. Such a request carries no dialog, so nothing is
  torn down on its account.

`retargetInDialog` (`indialog.go`) restores the far end's own Contact as
the Request-URI, undoing the topology hiding applied when the dialog was
established: sofia tolerates the SBC's URI, a strict UA does not.

**Inbound target resolution** `bindingForRequest` (`invite.go`): the `fsbc` token from the Request-URI, or from the
topmost foreign Route value where a strict-routing element may have moved
it, rejected if empty or longer than **64** characters (`tokenOf`, `invite.go`) and looked up in the location table. There is no
address-of-record fallback: an unknown or expired token finds nothing, and
the INVITE is answered **404**.

### 7.8a SUBSCRIBE, REFER and MESSAGE

**SUBSCRIBE** (RFC 6665, `onSubscribe`, `subscribe.go`) creates a dialog of
its own, separate from any INVITE dialog: the SUBSCRIBE and the notifier's
NOTIFYs share a Call-ID and a pair of tags, and the NOTIFYs arrive on the
plane the SUBSCRIBE did not. FreeSBC stays on that path with the same
Record-Route handling as a call (double toward the switch, public entry only toward a client) and keeps one record per subscription in `subTable`
(`subscribe.go`), so a NOTIFY is routed only when it matches a subscription
FreeSBC carried.

- A public out-of-dialog SUBSCRIBE is admitted by `admitPublicOutOfDialog`
  (`admission.go`): the transport source is the exact address of a live
  registration `Location.SourceBinding` (`location.go`, which also names
  the binding the subscription is charged to; the binding whose user equals
  the From user wins, else the first live one). A carrier source gets **405**;
  anyone else is dropped silently and counted as
  `freesbc_edge_admission_drops_total{reason="subscribe_not_admitted"}`.
  Admission keys on the transport source alone, as for an INVITE (§7.5).
- No `Event` header → **489**. The request goes to the switch node chosen by
  the hash-user pool over the From user (`selectUpstream(hashUserFor(req))`)
  with `prepareForward` (Via, double Record-Route toward the switch) and
  FreeSBC's private Contact; the 2xx to the subscriber has the private
  Record-Route removed (§6.6).
- A SUBSCRIBE from the switch with no To-tag (`subscribeToClient`,
  `subscribe.go`) is classified by Request-URI (§6.1): a client token is
  delivered to that client with the Request-URI restored to the client's own
  (`clientRequestURI`) and FreeSBC's public Contact; a token naming no binding
  → **404**, a carrier destination → **405**.
- With a To-tag the SUBSCRIBE is a refresh or an unsubscribe and must match a
  record (`lookup`); otherwise **481**. `lookup` also checks that the request
  suits the end that sent it: a NOTIFY from the subscriber's side or a
  SUBSCRIBE from the notifier's side carries the subscription's tags the wrong
  way round, matches nothing and is **481** (`subTable.lookup`, `subscribe.go`).
- The binding is read at admission and the record made later
  `beginSubscription` (`subscribe.go`), so it is checked again after the
  insert. If the binding left the table in between (`dropTokens` ran before the
  record existed), the record is ended and the requester told **480
  Temporarily Unavailable** (public subscriber) or **404** (switch, whose token
  names nobody).
- Response SDP is stripped and a Contact in the response is rewritten to name
  FreeSBC. The 2xx confirms the record **before** it is relayed
  `relaySubscribe` (`subscribe.go`), so the subscriber never sees a 2xx for
  a subscription whose NOTIFYs would not route. If a 2xx cannot confirm the
  record (it already ended, or the 2xx has no To-tag) it is still relayed and
  a Debug line "SUBSCRIBE 2xx did not confirm the record" gives the reason
  (`relaySubscribe`, `subscribe.go`). The request budget is 32 s (`relaySubscribe`, `subscribe.go`,
  `forwardInSubscription`, `subscribe.go`).

**Record and matching.** A `subscription` holds the Call-ID, the SUBSCRIBE's
From tag (`subTag`), the notifier's tag (`notTag`, the 2xx To-tag, empty while
pending), the `Event`, the registration token it is charged to, the plane the
SUBSCRIBE came from, the same two-sided `dialogRoute` a call keeps, a deadline
and a state (pending, active). `subTable.lookup` (`subscribe.go`) matches by
Call-ID and both tags and accepts a request only from the plane of the end its
tags name: the subscriber's SUBSCRIBE refresh on the subscriber's plane, the
notifier's NOTIFY on the other. A NOTIFY that names the subscriber's tag can
match a record still **pending** (it may beat the relayed 2xx), which teaches
it the notifier's tag and Contact. `forwardInSubscription`
(`subscribe.go`) forwards the match to the other end's stored address with
the Request-URI restored to the Contact that end gave and no Record-Route.
The destination follows a NAT remap: for a public-subscriber record
`publicRemote` is updated from the source of each in-subscription request
from the public side (`notePublicRemote`, `subscribe.go`); for a
switch-initiated record, where the client only
answers, the binding is resolved by token at send time and its current source
used, with the stored remote as the fallback (`forwardInSubscription`, `subscribe.go`).
Bodies are untouched (`message-summary`, `dialog`, sipfrag).

**Lifetime.** A record is created pending with a deadline of
`2 * subExpiryMargin` (64 s). The relayed 2xx makes it active with a deadline
of the granted `Expires` plus `subExpiryMargin` (32 s); `Expires` is the 2xx's,
else the request's, else `subDefaultExpires` (1 h) (`subExpires`). A 2xx
with `Expires: 0` therefore leaves the record 32 s so the notifier's final
NOTIFY still routes. A 2xx to a refresh resets the deadline. A NOTIFY answered
2xx follows its `Subscription-State`: `terminated` ends the record,
`expires=` moves the deadline. The record ends on a **481** to either request,
on any non-2xx final to the initial SUBSCRIBE, on `prune` (the 30 s ticker, in `Server.Run`,
`edge.go`), on `closeAll` at shutdown (also `Server.Run`, `edge.go`), and when its
registration binding is removed: `Location` collects the tokens of every
binding it deletes (un-REGISTER, `RemoveBySource` for a closed WS/WSS
connection, expiry in `Prune`, the per-AoR sweep in `Put`) and hands them to
`subTable.dropTokens` through `SetOnRemove` (`location.go`) **after** it
releases its own lock, so `Location.mu` is never held when `subTable.mu` is
taken (§11.2).

**Bounds.** `begin` (`subscribe.go`) enforces both caps atomically with
the insert: `maxSubsPerBinding` (32) records per registration binding and
`maxSubscriptions` (`defaultMaxBindings`, 20000) in all. Over either, or
during shutdown, the SUBSCRIBE is answered **503** with `Retry-After: 30`
(`subCapRetryAfter`) before anything is forwarded (`beginSubscription`,
`subscribe.go`). The reject is logged at WARN ("subscription table full;
refusing SUBSCRIBE", "too many subscriptions on one registration; refusing
SUBSCRIBE") at most once per `subCapWarnEvery` (30 s) per cap, at Debug
otherwise; it is not an admission drop, since the peer was admitted. The
gauge `freesbc_edge_subscriptions` follows the record count (§13.1).

**REFER** (RFC 3515) is in-dialog only and is forwarded unchanged by
`onInDialog`, so `Refer-To`, `Referred-By` and `Replaces` reach the other end
as written and the transfer target's call is that endpoint's own INVITE,
admitted like any other (§7.5). The sipfrag NOTIFYs of a transfer ride the
call's dialog and are routed by it. A REFER with no To-tag is **481**
(`onInDialog`, `indialog.go`); with no matching dialog it is **481** from either plane
(`onInDialog`, `indialog.go`); on a carrier dialog it is **603** with an Info log
("REFER on a carrier dialog declined") and is never forwarded, since its
`Refer-To` would name an address behind the topology hiding
(`onInDialog`, `indialog.go`). A Contact in a 2xx to a REFER is rewritten to name
FreeSBC (`onInDialog`, `indialog.go`).

**Unmatched public requests.** The generic fallback of `directionFor` hashes
a public in-dialog request that names no dialog to the switch (§7.8). That
would let a REFER, MESSAGE or NOTIFY with a made-up To-tag past admission, so
these three are answered **481** at the edge instead (`onInDialog`, `indialog.go`). A
BYE or INFO is still hashed to the switch (a registered client or a carrier
whose dialog record is gone, e.g. after a restart), but only when
`admitDialogless` (`admission.go`) passes: the source is the exact
transport address of a live registration or a carrier source
(`admitPublicInvite`). Any other public source is answered **481** and counted
as `dialogless_not_admitted`; nothing is sent upstream (`onInDialog`, `indialog.go`).

A public **OPTIONS** (`onOptions`, `edge.go`) or unhandled method such as **PUBLISH** (`onNoRoute`, `edge.go`) is answered locally only for an admitted source (`admitPublicLocal`, `admission.go`): a live registration or carrier source (`admitPublicInvite`), or a To tag that matches a live dialog (`dialogs.lookup`, confirmed dialogs only). Anyone else is dropped silently (`options_not_admitted` or `method_not_admitted`, via `dropSilently`, a strike like any non-enumeration drop); for OPTIONS this runs before the drain check, so a stranger gets no answer while draining either. Trade-off for OPTIONS: a phone with an expired binding, or one probing before its first REGISTER, gets silence. The private socket is unchanged (switch OPTIONS keeps its classification, and switch unhandled methods keep the 405).

**MESSAGE** (RFC 3428, `onMessage`, `edge/message.go`) is proxied with its body
untouched. In-dialog MESSAGE and any MESSAGE from the switch take
`onInDialog`: a switch MESSAGE with no To-tag is classified by Request-URI like
any switch request (client token delivered, carrier destination **405**,
other **404**; a token naming no binding also **404**, in `onInDialog`, `indialog.go`). A public out-of-dialog
MESSAGE passes `admitPublicOutOfDialog` (a carrier source gets **405**; an
unregistered source is dropped silently and counted as
`message_not_admitted`), then goes to the hash-user switch node under the
32 s budget (`onMessage`, `edge/message.go`). A body or `Content-Length` over
`maxMessageBody` (`edge/message.go`; 1300 bytes) is **413**; the check follows
admission, so an unregistered source still gets silence. A Contact is
rewritten only when the sender supplied one. A Contact in a response (a 3xx)
is rewritten to FreeSBC's side, out of dialog (`onMessage`, `edge/message.go`) and in dialog
(`onInDialog`, `indialog.go`, shared with REFER).

The cap sees the declared length. A `Content-Length` longer than the body
makes the message unparsable and sipgo drops it silently (no response, nothing
forwarded); a shorter one truncates the body to the declared length before
the 413 test `tooLargeMessage` (`edge/message.go`). `TestMessageLyingContentLength`
covers both over UDP and WS.

### 7.9 re-INVITE

On an SDES leg (§8.9) the same offer/answer rules apply to `a=crypto`: the
same line keeps the keys, a new key re-keys in place, FreeSBC repeats its own
key in its offers, and an offer that would drop SRTP is 488 with the keys left
as they were. The same holds for UPDATE, PRACK and delayed offers (§7.9a).

Reached whenever an INVITE carries a To tag `onReInvite` (`indialog.go`).

1. `directionFor` must name a confirmed dialog with a media session, else
   **481**. Forwarding the body as-is here would be the exact leak the
   function exists to prevent.
2. `beginReInviteOffer` claims the dialog's offer slot; with an UPDATE offer
   or an owed answer pending it is **491** (§7.9a). An empty body is an
   offerless re-INVITE: it is forwarded as it is and the exchange continues
   as §7.9a describes; steps 3 and 5-6 below are for a re-INVITE with SDP.
3. Rebuild the offer from scratch against the session's **existing** anchor
   ports `anchorFor` (`edge/media.go`) with the next `o=` version of the leg
   it goes to `rebuildInDialogOffer` (`edge/media.go`); nothing is allocated.
   A re-offer **toward a browser** carries the same DTLS-SRTP block as its
   answers — `UDP/TLS/RTP/SAVPF`, the ICE-Lite credentials, the fingerprint
   and the DTLS role already in use (RFC 5763 §5, RFC 8842 §5.3) — so it
   describes the stream the browser already has. This holds whichever side
   made the initial offer: on a call the switch placed to a browser
   `buildPublicOffer` (`edge/media.go`) the initial offer said
   `a=setup:actpass`, and from the browser's answer on the leg's `DTLSSetup`
   is the negotiated role (`passive` when the browser answered `active`,
   `active` when it answered `passive`), so every later body — re-offer or
   answer — carries that role, never `actpass` again (RFC 8842 §5.5).
   A re-offer that cannot be rebuilt (no relayable codec, or a browser
   re-offer without `a=rtcp-mux`) is refused through `rejectMedia`
   (`invite.go`, **488**).
4. Forward without Record-Route (hidden toward a carrier,
   `prepareForwardFor`); **retarget the Request-URI to the far end's own
   Contact** (`retargetInDialog`) and rewrite the Contact. A forward that
   cannot be sent is answered **503**.
5. Relay responses; the first body-bearing response of **this transaction**
   is rebuilt as an answer `rebuildInDialogAnswer` (`edge/media.go`), later
   ones repeat **that** body — never another re-INVITE's, so crossing
   re-INVITEs from both sides (glare) each keep their own plane's answer. A
   `clTx.Done()` yields **408**.
6. On the **2xx** the exchange is complete and the anchor follows it
   `applyReInvite` (`indialog.go`, RFC 3264 §8.3.1-8.3.2): the offerer's
   side is pointed at the address its re-offer signalled and the answerer's
   side at its answer's, through `pointMedia`, which re-arms the latch only
   for a side whose address actually moved. A hold or a session-timer
   refresh that restates the same address leaves the latch alone; a side
   that signalled port 0 or `0.0.0.0` keeps the address it had. The browser
   side of a WebRTC session is never re-pointed: ICE owns it.
7. A **2xx whose answer cannot be anchored** is ACKed (RFC 3261 §13.3.1.4;
   its retransmissions are re-ACKed), the requester is answered **488**, and
   the call is ended with a BYE to both sides: the two ends now disagree
   about the session, and media would flow in a form one of them never
   agreed to.
8. The client transaction is kept until Timer M after a 2xx, and each 2xx
   retransmission is relayed again, as for the initial INVITE.
9. When the backstop (`inviteTimeout`) expires with only provisionals seen,
   `abandonReInvite` (`indialog.go`) answers the requester **408** and
   CANCELs the forwarded re-INVITE, then keeps its client transaction as for
   a cancelled INVITE (`lingerForFinal`, §7.8: `cancelDrain` inline, then up
   to `cancelLinger` in the background, under the same `maxCancelLingers`
   cap). A 2xx that crossed the CANCEL, however late, is ACKed (and its
   retransmissions re-ACKed) but never BYEd: the dialog is live, and a
   missing ACK would make the far end end it.

For a WebRTC leg every in-dialog body toward the browser restates exactly
the same ICE credentials, fingerprint and DTLS role — changing any of them
would look like an ICE restart and tear the media path down. A browser
re-offer that changes its own ICE credentials (an ICE restart) is not
supported.

### 7.9a PRACK, UPDATE and delayed offers

**PRACK and body-less UPDATE.** `onPrackUpdate` (`prack.go`) checks that
the tags name a dialog FreeSBC holds, in the early state too (`directionFor`
→ `lookupEarly`, §7.7), else **481**; there is no hashing fallback. The
request then goes through `onInDialog` (§7.8): `prepareForwardFor` (hidden
toward a carrier), `retargetInDialog` from the fork's route while early,
and the response relayed through the hiding path. RAck, RSeq and CSeq are not
rewritten. A response body FreeSBC did not rebuild never crosses: the
PRACK or UPDATE response wrapper in `onInDialog` removes any body from a
response to a PRACK or UPDATE (so SDP on the 200 to a body-less UPDATE or
a PRACK, or on a refusal of an UPDATE with SDP, is dropped), and SDP in a
response to INFO, NOTIFY or BYE; the 2xx answer of an UPDATE with SDP is the
only body that passes, rebuilt. A carrier OPTIONS answer's SDP is removed the
same way. A PRACK carries no Contact, so none is added; an UPDATE's 2xx
Contact is rewritten to FreeSBC's address on the requester's side (RFC 3311
§5.2). A reliable 18x itself needs no handling: `relayInviteResponse` already
rebuilds its SDP (`forkAnswer`), `Require` and `RSeq` pass, and a retransmission
on the same fork restates the stored body without touching the media.

**UPDATE with SDP** `beginUpdate` (`update.go`; `onInDialog`). An
offer, run on the re-INVITE helpers rather than a second engine:
`beginUpdateOffer` claims the offer slot (**491**, not forwarded, when another
UPDATE or re-INVITE offer or an owed answer is pending), `rebuildInDialogOffer`
builds the outgoing body on the anchor ports the session already holds
(nothing is allocated; `o=` from `originFor`, so an early dialog toward the
caller uses the fork's identity), and the 2xx is rebuilt with
`rebuildInDialogAnswer` and applied with `applyReInvite` (`updateExchange.answered`,
`update.go`) once it is built. A non-2xx answer (488, 491, ...) changes
nothing; an offer that cannot be rebuilt is refused through `rejectMedia`
(**488**), and a renumbered or unusable answer is refused **488** to the
requester and ends the call (a confirmed dialog: BYE to both ends; an early
one: the INVITE is cancelled), as for a re-INVITE. In an early dialog the
exchange works on the call's session and the fork the tags name, and
`noteForkUpdate` (`dialog.go`) makes the later 18x and 2xx restate its
answer. A 2xx without a body is relayed as it is.

**Delayed offers** (`offerless.go`). An INVITE or re-INVITE without SDP is
forwarded as it is (Content-Type removed). The offer is the callee's first SDP
in a reliable 18x or the 2xx; FreeSBC relays it as its own offer and the
caller's answer, in the ACK or the PRACK, as its own answer. Nothing is
pointed or latched before the answer is applied, and no SDP crosses.

- *Initial INVITE.* `inviteLeg.offerless` holds the builder chosen at the
  INVITE (`buildPublicOffer` when the callee is the switch,
  `buildUpstreamOffer` when it is a client or carrier). `offerlessFork`
  (`offerless.go`), called from `forkAnswer` for the first fork body,
  allocates and attaches the session, stores the built offer as the fork's
  answer (so a retransmitted 18x or the 2xx restates it, with no
  re-allocation and no `followFork` while the answer is owed), adopts the
  dialog's `o=` identity for the fork and records `d.owed`. A second fork
  that offers once the session exists is refused (`errOfferTwice`: ACK and
  BYE of the 2xx). An SDP in an **unreliable** 18x is not an offer the caller
  can answer (RFC 3261 §13.2.1 wants it in a reliable message), so the body is
  removed from the relayed 18x and nothing else happens.
- *Answer in the ACK.* `onAck` (`indialog.go`) takes the owed answer for
  the sender's plane and the INVITE's CSeq (`takeOwed`) and runs
  `answerFromACK`: `prepareOwed` (`rebuildInDialogAnswer` against the offer
  FreeSBC relayed, plus the browser-answer check) then `applyOwed`
  (`startOfferedWebRTC` for a browser, `applyReInvite`). The ACK's body is
  replaced by the rebuilt answer. If the body is missing, unparsable, has
  no common codec or renumbers a payload type, the ACK is forwarded without a
  body and the dialog ends with a BYE to both sides (`byeBothEnds`).
- *Answer in the PRACK* (offer in a reliable 18x). A PRACK with SDP is
  accepted when `owedForPrack` finds an owed answer on the fork its tags name
  from the answering plane (`onPrackUpdate`), else **488** and it is never
  forwarded; an offer in a PRACK is not supported (use UPDATE). The body is
  prepared before forwarding and applied when the callee's 2xx to the PRACK
  arrives (`onInDialog`), after which `owed` is cleared. A PRACK without a
  body is forwarded whatever is owed.
- *Re-INVITE.* `onReInvite` forwards the body-less request and rebuilds the
  2xx's offer toward the requester (`rebuildInDialogOffer`; nothing is
  allocated), sets `d.owed` before the 2xx goes out and keeps the offer slot
  (`keepSlot`) until the ACK, whose answer is handled as above. 2xx
  retransmissions repeat the same offer body.
- *Backstop.* `armOwedTimer` (`offerless.go`) starts after a 2xx is
  relayed with an answer owed: if no ACK has supplied it after `ackTimeout`
  (`edge.go`; 32 s, RFC 3261 Timer H), `owedExpired` drops it and ends the
  call with a BYE to both sides, so a lost ACK cannot leave a half-negotiated
  session or a stuck offer slot.

### 7.10 Carrier legs

The classification of switch requests, the inbound and outbound carrier call
paths, the carrier directory, topology hiding and registration tokens are
described in §6. What belongs to the dialog and forwarding machinery:

- A carrier call uses the same `dialog` record, `inviteLeg` and
  `pumpInvite` as a client call. `calleeKind` (`invite_leg.go`) says
  who answers: `calleeUpstream` (the switch answers a public caller),
  `calleeClient` (a registered client answers the switch) and
  `calleeCarrier` (a carrier answers the switch). `calleePlane()`
  (`invite_leg.go`) maps it to the media side each fork's answer
  points: private for the switch, public for a client or a carrier. A
  carrier leg is the plain RTP relay, never the WebRTC block.
- **Carrier → switch** is `inviteToUpstream` with a carrier name
  (`inviteToUpstream`, `invite.go`): the dialog begins on the **public** plane and
  `setCarrier` is called, the leg's response mode is `respToCarrier`, and
  the destination is the node's carrier port. A call to a registration's
  Contact is pinned to the registering node alone (`order = [node]`), while
  that node is live (§6.8), with that Contact as the Request-URI. The
  early-call cap does not apply `maxEarlyPerSource` (`invite.go`);
  `shield.carrier_rate_limit` bounds carriers instead.
- **Switch → carrier** is `inviteToCarrier` (`carrier.go`): the dialog
  begins on the **private** plane, `buildPublicOffer(d, body, false)` builds
  the carrier-facing offer, the INVITE is forwarded with
  `prepareForwardHidden` to the carrier's first resolved address (one
  attempt: line selection and failover are the switch's), `commit` records
  `calleeRemote` = that address, transport `udp`, and the leg's response mode
  is `respToSwitch`. An offerless INVITE is forwarded body-less and the
  carrier's first SDP is built into the switch-facing offer (§7.9a); a carrier with no
  resolved address, or no public UDP side, is **503**.
- A carrier's responses to an INVITE going to the switch's side take the
  `relayInviteResponse` (`invite_leg.go`) path: for `respToSwitch` and a
  1xx/2xx, `addPrivateRecordRoute` (`hide.go`) puts FreeSBC's private
  Record-Route in the list the switch will use.
- A dialog's carrier name drives every later message of the dialog:
  `hideLeg` picks hide/response modes for ACK, BYE, re-INVITE, PRACK, UPDATE, INFO and
  NOTIFY (`indialog.go`), and the carrier request counter
  (`CarrierRequest`, direction `inbound` or `outbound`) is incremented per
  request `noteOutbound` (`hide.go`; `stampCarrier`, `carrier.go`).

### 7.11 Edge attempt outcome classification

```mermaid
stateDiagram-v2
    [*] --> attempt: forward INVITE to the next switch node
    attempt --> relayed: any final relayed (2xx confirmed first)
    attempt --> finalised: pump answered the caller itself (488)
    attempt --> stop: node responded, or the transaction ended with no transport error, or the caller is gone
    attempt --> failDial: send failed, or transaction error with no response
    failDial --> attempt: penalize node, try the next
    failDial --> exhausted: no node left
    relayed --> [*]: recover node
    finalised --> [*]
    stop --> exhausted
    exhausted --> [*]: giveUp(503)
```

The classification lives in the loop of `inviteToUpstream`
(`invite.go`) over `pumpInvite`'s `pumpResult`
(`invite_leg.go`):

- **Any final response ends the series.** The pump has already relayed it
  (a 2xx confirmed first); a 486 is the callee's own judgement and is never
  retried on another switch node. The node's cooldown is cleared
  (`Recover`).
- **`finalised`**: the pump answered the caller itself with its **488** (an
  answer it cannot anchor); nothing more is sent.
- **Retry only when the node produced nothing at all and the attempt failed
  at the transport level.** `!responded` is an invariant, not a heuristic: a
  node that answered had its answer negotiated and its media relay started,
  so a second attempt would apply a second answer. A transaction that ended
  without a transport error (the shared budget, a node that went quiet
  after answering) is not something another node fixes either.
  A failed node is penalized for `switchCooldown` (`edge.go`; 30 s) and
  the next in hash order is tried (§7.6).
- A **carrier → switch call pinned to a registration** has exactly one node
  in its order, so a failure is the end of the series.
- Client (`inviteToClient`) and carrier (`inviteToCarrier`) calls have a
  single target and no loop: the pump's result decides between nothing,
  a `giveUp` with the path's status (below), or the pump's own 488.

### 7.12 Response synthesis by path

| Path | No target answered |
|---|---|
| `inviteToUpstream` (public caller or carrier → switch) | **503 Service Unavailable**; **408** at the backstop; nothing after the caller's own CANCEL; **487** after an orphan CANCEL |
| `inviteToClient` (switch → client) | a client that never gives a final is answered for it: **408** when its INVITE timed out (Timer B) or the backstop expired, **480** when its transport failed. Before forwarding: **404** (no binding for the token), **480** (the binding's transport has no public side, or the forward itself failed), **488** (a ws/wss client when no `edge.listen.ws`/`wss` is set, logged as "rejecting call to WebSocket client"; or an answer that cannot be anchored, including a browser answer to a DTLS-SRTP offer that is not a WebRTC body with `a=rtcp-mux`) and **483**; **482** when the INVITE merges with one in progress |
| `inviteToCarrier` (switch → carrier) | a carrier that never gives a final is answered for it: **408** when its INVITE timed out (Timer B) or the backstop expired, **503** otherwise. Before forwarding: **503** (no resolved carrier address, or no public UDP side), **488** (an answer that cannot be anchored), **483**; **482** when the INVITE merges with one in progress; nothing after the switch's CANCEL; **487** after an orphan CANCEL |

On every path the pump's own **488** (an answer that cannot be anchored) is
the caller's one final: `pumpResult.finalised` stops any second one. Every
path answers **503** once shutdown has begun (the dialog table refuses new
records and media, `errShuttingDown`), and a switch request that names
neither a client token nor a carrier is **404** (§6).

---

## 8. Media path

### 8.1 What FreeSBC does to media, precisely

| Operation | Where | Notes |
|---|---|---|
| **Relay** — bytes forwarded uninterpreted | plaintext RTP and plaintext RTCP on the plain `Session` path (phones, carriers and the switch) | the relay loop copies `buf[:n]` from one socket to the other; no SSRC rewriting, no payload-type rewriting, no sequence handling, no jitter buffer (`Session.forward`, `relay.go`). The only header read is the latch's sanity gate and probation (§8.4): length, version and, on an RTCP socket, the packet type, and the SSRC of a packet from an unvouched source (`validRTP`, `validRTCP`, `media/gate.go`) |
| **Termination** — a protocol endpoint FreeSBC itself terminates | the DTLS handshake, SRTP/SRTCP and the ICE-Lite agent of a browser leg | the browser's cryptographic association ends at FreeSBC; SDES-SRTP legs (§8.6) are the only other SRTP |
| **Transformation** — re-keying and rewriting | SRTP↔RTP interworking on a browser call (decrypt what the browser sends, encrypt what the switch sends; `WebRTCSession.publicToPrivate` (`webrtcsession.go`) and `WebRTCSession.privateToPublic`, `webrtcsession.go`); SDP construction — every body on every leg is built from scratch with `sdp.Build` (§8.8) | the SRTP contexts exist only on a browser leg and an SDES leg (§8.6); SRTCP is unprotected and re-protected like SRTP, only its **contents** are never inspected |
| **Transcoding** | **none, anywhere** | there is no codec conversion in `internal/media`; payload-type numbers must survive end to end, which is why `sdp.ErrRenumbered` rejects a renumbering answer |

**Where data passes through without interpretation:**

- The RTP payload itself, in every direction. The only inspection is SRTP
  protect/unprotect on a browser leg (which pion parses internally) and, on
  that leg only, the RFC 5761 payload-type test that separates RTP from RTCP
  on the muxed socket (`isRTCP`, `stats.go`).
- RTCP compounds. They are relayed over their own socket pair (RTP+1) — and
  over the muxed socket for a browser — **never inspected or rewritten**: no
  SSRC fixing, no report-block rewriting, and RTCP CNAME crosses in cleartext
  on a plain leg.
- RFC 4733 DTMF (`telephone-event`) is a payload the proxy carries and never
  interprets; it is in the supported codec set solely so it survives
  negotiation.
- No SDP line crosses legs. The edge reads the audio section's codecs,
  address, port, direction and the browser's ICE/DTLS attributes, and builds
  the other leg's body from those values (§8.8): the peer's `o=` identity,
  `candidate`, `ssrc`, session attributes and any address it did not
  signal for media are never copied.

### 8.2 Port pools

A `PlanePool` owns one **bind** plane: a port range, a bind address, a
silence timeout and the `AllowLoopback` destination policy (§8.4)
(`PlaneParams`, `portpool.go`). The edge runs two (`newMediaPools`,
`edge/mediapool.go`): **public**, bound to `public.bind`, and
**private**, bound to `private.ip`. Both draw from the one `rtp` range. In the
two-address layout each bind IP is its own port namespace, so the pools never
hand out the same socket and each holds `(max-min+1)/2` pairs. In the
single-IP layout both bind one address over one range: a port one pool holds
fails the other's bind with EADDRINUSE and is skipped, and a call takes two
pairs. A pool is built with the UDP ports FreeSBC's own SIP sockets hold on
its bind address (`NewPlanePool`, `portpool.go`; the public udp listener, and
the server's private SIP socket); the pair containing each, even or odd, is
never reserved, bound or retried, by `allocatePairWith` or `allocateSingle`,
and `newMediaPools` logs it once at startup. Other processes' ports keep the
skip-on-failed-bind behaviour. Public-side sockets (phones,
browsers, carriers) come from the public pool, switch-side sockets from the
private pool; neither leg can ever be told to send media to the other plane's
address.

`Session` and `WebRTCSession` read each pool's `PlaneParams` **once per
allocation**: `AllocateAcross` (`media/session.go`) reads each pool once,
`NewWebRTCSession` (`webrtcsession.go`) reads the private pool once, and the
pair is bound from that one value (`allocatePairWith`). The range and bind
address come from the startup snapshot, because the address SDP advertises is
part of the topology built at startup, so `rtp` is restart-only; only the
timeout is read live, through `Server.mediaTimeout` (`edge.go`), for every
new session. The advertised address is the signalling plane's concern and
reaches SDP only through `sdp.Build.Address`.

**No allocation after shutdown began.** `buildUpstreamOffer` and
`buildPublicOffer` check `dialog.open()` before allocating, and
`dialog.attach` (`dialog.go`) closes a session it can no longer hand to a
live dialog (the table closed, or the dialog already ended) and returns
`errShuttingDown`, so nothing allocated during shutdown outlives it.

`sweep` (`portpool.go`, behind `allocatePairWith` and `allocateSingle`)
rounds the low bound up to an even port and walks the range's pairs in steps
of 2, wrapping before the high bound, from a **random first pair**
(`PlanePool.startSlot`, `randomSlot`, `portpool.go`: a `crypto/rand` draw per
allocation), so the ports one call gets say nothing about the next call's. It
skips ports already in `inUse`, and binds RTP and RTP+1 together; a port
occupied by another process is skipped rather than fatal. **RTP is always even
and RTCP always RTP+1.** Exhaustion returns `ErrPortsExhausted`.
`allocateSingle` (WebRTC only) is the same sweep but binds only the even port
and **reserves the odd one without binding it**, so a muxed session still
consumes a pair's worth of range.

**Quarantine.** A pair a session releases at its end (`PlanePool.release`,
from `Session.closeWith`, `WebRTCSession.closeWith` and `WebRTCLeg.Close`) is
stamped in `released` and passed over for `PortQuarantine` (2 s,
`portpool.go`), so a packet still in flight to the old call, or a sender that
kept spraying it, does not meet the next call on that port. The quarantine is
soft: the first lap of a sweep skips quarantined pairs, and only when it found
no other pair and skipped one does a second lap take them, so the pool still
hands out every pair and capacity (`Stats`, `config.SessionPairs`,
`sessionLimit`) is unchanged. A reservation that was never used, because its
bind failed or the rest of its allocation did (`allocateAcross`,
`NewWebRTCLeg`), is dropped by `PlanePool.unreserve` without quarantine.

The pool mutex covers only the **reservation** (`PlanePool.reserve`,
`portpool.go`): each candidate is checked against `excluded`, `inUse` and
`released` and entered in `inUse` under the lock, then bound with the lock
released, and a failed bind drops the reservation. Reserving before binding is
what keeps "no duplicate allocation" true under a burst of simultaneous calls;
binding outside the lock means a sweep past ports other processes hold never
stalls `Stats`, `release` or another allocation on the plane.

`PlanePool.Stats` (`portpool.go`) returns `(inUse, total)`, where `total` is
`(hi - lo + 1) / 2` after the even-bump, less the excluded SIP-socket pairs
inside the range, clamped to 0.

Deployment sizing: **one pair per call per plane**. A plain call (phone or
carrier) consumes 1 pair from the public pool and 1 from the private pool; a
browser call consumes 1 reserved pair (1 bound socket) from the public pool and
1 pair from the private pool. The `rtp` range therefore bounds concurrent calls
at `(max-min+1)/2` per plane, less the pair holding a SIP socket. `config.SessionPairs`
(`Config.SessionPairs` for the boot config) is the one count the default
`shield.max_sessions`, its validation, the `rtp` checks and `Server.sessionLimit`
share: the smaller plane's usable pairs, or half the usable pairs in the single-IP layout.

### 8.3 `media.Session` — the four-socket relay

A `Session` is the plain RTP path used for phones, carriers and the switch. It owns **4 UDP sockets** (2 port pairs: side A from the public pool, side B from the private pool), 4 latches (RTP and RTCP
per side), 4 relay goroutines, 1 watchdog goroutine, and one `done` channel.

```mermaid
stateDiagram-v2
    [*] --> sessAllocated: AllocateAcross
    sessAllocated --> sessRunning: Start (CompareAndSwap)
    sessAllocated --> sessClosed: Close (Swap)
    sessRunning --> sessClosed: Close (Swap)
    sessClosed --> [*]
```

Transitions: `Session.Start` (`relay.go`) is a single
`CompareAndSwap(sessAllocated, sessRunning)` and returns whether *this* call
started it, so the relay starts at most once whichever path wins; `Close`, in
`Session.closeWith` (`media/session.go`), is a single `Swap(sessClosed)` that
closes both pairs,
releases both port reservations and closes `done`, making it idempotent and
safe from any goroutine. Transitions only ever move forward.

`Start` launches, in order: RTP A→B, RTP B→A, RTCP A→B, RTCP B→A, and the
watchdog. **A session that is allocated but never started has no watchdog**,
so an INVITE abandoned before the answer holds its ports until someone calls
`Close`.

The per-packet loop, per direction and kind:

```
read from the `from` side's socket        (up to maxPacketSize = 1508 bytes)
larger than maxPacketSize? -> drop        // never forward a truncation
SDES side:
  inLatch.permit(src, pkt)?  no -> drop    // sanity gate + latch, no state change
  unprotect in place; failure -> drop
  inLatch.decide(src, pkt, proven)? no -> drop
plain side:
  inLatch.decide(src, pkt)?  no -> if own, lastRx[from] = now; drop    // sanity gate, probation, latch
lastRx[from].Store(now)                    // T-22: only after proof
counters.recordRx(from, rtpKind, len)
srtpOut[to] != nil    -> protect in place; failure -> drop
outLatch.dest() valid? -> write from the `to` side's own socket
```

Every relay loop (this one and the `WebRTCSession` directions) reads
into one buffer of `relayBufSize` (`relay.go`) = `maxPacketSize + 1 + srtpMaxOverhead`
bytes: one byte more than the largest datagram relayed, so an
oversize one is detected and dropped rather than forwarded cut short
(a UDP read truncates silently), and room for the SRTP overhead so the
browser leg's transforms run in place. The per-packet path allocates nothing.

Packets are sent **from the `to` side's own socket**, so the far remote sees
the port it already talks to. No destination (the far side has not
latched or been seeded) means the packet is dropped. Sources and
destinations are `netip.AddrPort` values (`ReadFromUDPAddrPort`,
`WriteToUDPAddrPort`), compared unmapped and without a zone, as
`net.IP.Equal` compared them.

Every relay goroutine carries `recoverRelayPanic`, which logs the panic and
stack and calls `Close` — a panic kills one session, never the process.

### 8.4 Latching

```mermaid
stateDiagram-v2
    [*] --> Unarmed: latch created with mode strict or loose
    Unarmed --> Armed: setExpected (SetExpectedRemote)
    Unarmed --> Seeded: seed (SetRemote, from SDP)
    Armed --> Seeded: seed
    Seeded --> Latched: decide(src, pkt) succeeds
    Armed --> Latched: decide(src, pkt) succeeds
    Unarmed --> Latched: decide(src, pkt) succeeds (loose mode only)
    Latched --> Latched: decide(src, pkt) from a better-ranked source
    Latched --> Seeded: relatch (re-INVITE / new answer authorised)
    Seeded --> Seeded: relatch
    Armed --> Seeded: relatch
```

Transitions: `latch.setExpected` (`media/session.go`) records the expected source
IP; `latch.seed` (`media/session.go`) records the expected IP, the exact
signalled address **and** a provisional send-to destination (`dst`) from
SDP, never touching the latched `remote`; `latch.decide` (`media/session.go`) is
the gate the relay calls per packet and is what sets `remote` and its `rank`;
`latch.relatch` (`media/session.go`) takes the newly signalled address (IP
**and** port), sets the expected IP, clears `dst`, the signalled address,
`remote`, `rank` and any probation run (`cand`) — unconditionally, from **any** state — and then seeds
the new address, so the side keeps
receiving media after an authorised move even if it never sends first (a
recvonly peer, an IVR waiting to hear audio). An address with no usable
port only re-arms the source check (`Armed`).

**What the latch reports.** `latch.decide` (`media/session.go`) takes the
packet's source, the packet and the caller's clock reading, and returns a
`latchVerdict`: same source, first latch (`evSet`), move to a
better-ranked source or, after `LatchFallback` of silence, to a vouched one of no higher rank (`evMoved`, with `fallback` set for the latter), a packet of an unvouched source still on probation (`evPending`), or refusal (`evRefused`). The latch logs
nothing itself, because it holds `latch.mu`; `latchReporter.observe`
(`media/latchlog.go`) acts on the verdict after the lock is released, and the
accepted, already-latched path returns before touching anything. A pending
packet is dropped, neither counted nor logged. A first latch
logs at Debug (`media latch set`), a move at Info (`media latch moved`, with
`plane`, `kind`, `from`, `to`, both ranks and `fallback`, true for a move that is
not a rank upgrade). Every refusal
is counted in `LegStats.RTPRejected` or `RTCPRejected` (by `Session.forward`,
`relay.go`, and `WebRTCSession.privateToPublic`, `webrtcsession.go`), and one
that finds a source already latched logs a Warn, `media packets rejected by
latch`, at most once a second per session and ten a second per plane (`logLimiter`, `planeBudget` on `PlanePool`, `media/latchlog.go`; a line the plane cap holds back is counted into the next one as `lines_suppressed`):
`plane`, `kind`, `reason` (`latched`: no better ranked than the held source, or the held source is still live;
`source`: strict mode, the IP is not the expected one, or on an RTCP latch an
unvouched IP that the side's RTP latch does not hold; `invalid`: the datagram
failed the sanity gate), `latched` and
`source` with their ranks, and `count` (refusals since the previous line).
No payload or user part is logged. `plane` is the pool's name
(`NewPlanePool`), `public` for side A on the edge. A refusal while nothing is
latched is counted, not logged, and so is an invalid datagram from the latched
source itself (`latchVerdict.own`: a peer's own keep-alive, such as a STUN or
empty UDP packet, is not a competing source, and on a plain side still
refreshes `lastRx` for its side, §8.5).

Both session kinds apply these to their RTP/RTCP latch pair through one rule,
`seedPair` and `relatchPair` (`media/session.go`): RTCP goes to the RTP port
plus one, and with no such port the RTCP source check is re-armed with port 0.

**What `seed` will send to** (`unicastMediaAddr`, `media/session.go`): the
unspecified address (RFC 3264 §8.4 hold), multicast, the IPv4 broadcast
address and link-local addresses are never installed, nor do they change
the expected source. A loopback address arms the source check but becomes
a destination only when the side's pool allows it
(`PlaneParams.AllowLoopback`): the edge sets it for a media plane whose bind
or advertised address is loopback, in `newMediaPools` (`edge/mediapool.go`) — a single-host
lab or the test suites. Anywhere else a
client's SDP could point the SBC's media socket at a service on its own
host. The policy is read once per session, at allocation. `internal/sip/sdp`
enforces the same classes one step earlier: `Parse` refuses multicast,
broadcast, link-local and (unless `ParseOptions.AllowLoopback`, which the
edge derives from its media addresses in `allocateRTP`, `edge/media.go`) loopback `c=` addresses
with `ErrNotUnicast`, and reports `c=0.0.0.0`/`::` as `Audio.Hold` with no
`Address`.

**What a `c=` may and may not steer** (issue #290). Until a side latches, the
relay sends to the seed, so the seed's IP must not be the peer's free choice.
Two rules apply on the public plane only; the private plane (the switch,
on its LAN) is unrestricted:

- **A registered client** is *pinned* (`Session.PinSeedToSignallingSource`,
  `latch.seed`, `media/session.go`): it sends to the IP its signalling came
  from (`SetSignallingSource`) at the port its SDP gives, whatever address
  the SDP names; an SDP address equal to the signalling IP changes nothing,
  and a side whose signalling IP is not yet known sends nothing. The SDP
  address still arms the source check, so the phone's own packets rank as
  before. A NAT'd phone that writes its private address therefore still hears
  early media at its public IP and port, and a `c=` naming the private LAN,
  the switch or a third party steers nothing. The edge pins every plain
  public side that is not a carrier: `allocateRTP` and `buildPublicOffer`
  (`edge/media.go`) set the pin and the source, and `pointMedia` (`edge/media.go`;
  forks, re-INVITE and UPDATE through `applyReInvite`, the ACK or PRACK
  answer of a delayed offer) seeds through the same latch. A WebRTC leg is
  ICE's business and never seeds from SDP.
- **A carrier** is not pinned: its media server often has another IP than its
  signalling, so the SDP address and port are kept. The pool's `DestPolicy`
  (`PlaneParams.Dest`, `media/portpool.go`) refuses, for such a side, the
  private classes (RFC 1918, IPv6 ULA, CGNAT 100.64.0.0/10) and FreeSBC's own
  addresses (`public.ip`, `public.bind`, `private.ip`), after unmapping an
  IPv4-mapped address; loopback stays under `AllowLoopback`, and unspecified,
  multicast, broadcast and link-local addresses stay refused everywhere. A
  refused seed arms the source check and sends nothing until the carrier's
  first packet latches.

Neither rule touches a latched address: a real packet's source is used as it
is, and `LearnDelay` works against the constrained destination.

The edge builds the public plane's policy in `publicDestPolicy`
(`edge/mediapool.go`). The private classes are allowed only when the plane's
**advertised** address (`public.ip`) is itself in one of them: a lab, the test
suites, the `examples/` setups. It is deliberately not keyed on `public.bind`,
which differs from `public.ip` only behind a 1:1 NAT (an AWS host binds
172.31.x.x behind a public address), exactly where the protection must stay.
There is no config key.

**The sanity gate** (`latch.screen`, `media/session.go`; `validRTP` and
`validRTCP`, `media/gate.go`) comes before everything else in `latch.decide`
and `latch.permit`, in strict and loose mode, on plain and SDES sides and on
the private side of a `WebRTCSession`: a datagram on an RTP socket must be at
least the 12-byte fixed header with version 2, one on an RTCP socket at least
8 bytes with version 2 and a packet type in 192-223 (RFC 5761 §4; SR, RR,
SDES, BYE, APP, the feedback types and XR all lie in it). SRTP and SRTCP pass
it, their headers being in the clear. A datagram that fails never reaches the
latch: it is dropped and counted as a refusal (`evRefused`, reason
`invalid`), whatever its source, so it latches nothing, moves nothing and is
not relayed. On a plain leg (and on a `WebRTCSession`'s private side once
`mediaVerified`), when it comes from the source the latch already holds
(`latchVerdict.own`, e.g. a peer's STUN binding indication or empty UDP NAT
keep-alive while on hold), it refreshes `lastRx` for its side (§8.5) without
logging a Warn; from any other source, before anything is latched, or on an
SDES leg, it does not. The browser's ICE/DTLS leg has
no latch and no gate; its demultiplexer classifies by first byte (§8.7).

Acceptance rules in `latch.decide`. Every source is ranked by how well
signalling vouches for it (`latchRank`, `media/session.go`, `latch.rankOf`, `media/session.go`):

1. **exact**: the exact IP **and** port the side's SDP signalled;
2. **signalled**: the expected IP from another port (a NAT that rewrote the
   port), or the IP the side's SIP came from (`SetSignallingSource`, set by
   the edge on its public leg: a phone behind NAT whose SDP carries its
   private address sends RTP from the public IP its SIP came from);
3. **any**: every other source — loose mode only, and only by earning it
   (below). In strict mode a source
   whose IP is not the expected one (compared `Unmap`ed), or any source
   before an expectation exists, is rejected outright.

A packet from the latched source is always accepted. Any other packet is
accepted only if it ranks **strictly above** the latched source (or, before
latching, above nothing), and then it re-latches. So the first acceptable
packet latches, an equally ranked newcomer is dropped (the
post-latch hijack rejection) while the latched source keeps sending. An
*any* source ranks above nothing only, so it can only fill an empty latch, and
it has to earn that (issue #402):

- **RTP: probation** (`latch.probation`, `media/session.go`). It must send
  `LatchProbation` (3) consecutive packets from one address and port with one
  SSRC; the latch keeps a single candidate (`latch.cand`: address, SSRC,
  count, time of the last packet), and a packet from another source or with
  another SSRC, or one after `LatchProbationIdle` (2 s) of silence, starts a
  new count. The earlier packets are `evPending`: dropped, not relayed, not
  counted as refusals and not logged, since they are the normal start of a
  hard-NAT endpoint's stream (40 ms at 20 ms packets). The last one latches
  and is relayed.
- **RTCP: rides on RTP** (`latch.besideRTP`, `media/session.go`). RTCP is too
  sparse to count packets, so an *any* source takes an RTCP latch only when
  its IP is the one its side's RTP latch holds (which a vouched source took or
  an unvouched one earned); otherwise it is refused (reason `source`). Each
  side's RTCP latch points at its RTP latch (`latch.rtpPair`, set by
  `newLatchPair`).
- **SDES: authentication is proof.** On an SDES side the relay decrypts
  before it lets the latch move (§8.6) and calls `decide` with `proven` set,
  so an authenticated packet from an *any* source latches with its first
  packet, RTP or RTCP, without probation or the RTCP pairing; `latch.permit`,
  the pre-decrypt check, applies the gate and the ranks under the same rule.

Vouched sources (*signalled*, *exact*) latch with their first packet, in
both modes. The one exception to "strictly above" is the **silence fallback**
(`LatchFallback` = 1 s,
`latch.takes`, `media/session.go`): once the latched source has sent
nothing for `LatchFallback`, a vouched source (*signalled* or *exact*, never
*any*) of no higher rank takes the latch, so a few stray packets from the
exact address cannot end a live stream from another port of the same IP for
the rest of the call, and a NAT port change heals. Exact still pre-empts a
lower latch at once; a same-IP source cannot take over a stream that still
flows. When the latch falls back away from an exact source, the exact SDP
address is proven to be a live socket of the peer, so `latch.dest` sends to
it (the seeded destination, if it is that address) until `relatch` or a seed of a
different address (a refresh re-INVITE repeating the address keeps it), which stops a peer that echoes from the SDP address from making the
two sources alternate. What this
buys (P2-EDG-001, #402): an off-path source that sprays the loose public port
before the phone speaks wins nothing with a datagram that is not RTP, nothing
with fewer than `LatchProbation` RTP packets of one stream from one socket
(so a sweep of one packet per port across the range latches nothing), and at
most an *any* latch with a full run, which the phone's first packet from its
SDP address or its SIP IP takes back.

**Delayed learning** (`LearnDelay` = 3 s, `latch.dest`, `media/session.go`):
when the SDP address was installed as a destination and **is** the IP the
side's SIP came from — no NAT between them, so the endpoint should be
sending from it — a below-exact latch does not become the destination until
`LearnDelay` after it latched; until then audio keeps going to the SDP
address. A packet from the exact address meanwhile latches at once. Modelled
on rtpengine's delayed endpoint learning: a symmetric endpoint never waits,
one whose port was rewritten loses at most 3 s of inbound audio, and a
packet sprayed at the port from the phone's own IP (another host behind the
same NAT) does not redirect the call's audio. When the SDP address differs
from the SIP source (the NAT case, or a carrier whose media and signalling
addresses differ), or no SIP source is known (the private leg never has one), learning is
immediate.

**Symmetric RTP**: the seeded destination is overridden by the first
*accepted* packet's real source address and port (for an *any* source, the
last packet of its probation run); afterwards only a
better-ranked source or an explicit `relatch` from the signalling plane
moves the latch. The
local port never changes across a re-INVITE.

Plane defaults:

| Plane / leg | Mode | Set by |
|---|---|---|
| Public leg (side A): phone, or a carrier in either direction | **loose**, with the far end's SIP source IP as a signalled source | `allocateRTP` (`edge/media.go`; a caller's leg, source = the INVITE's source address, which for an inbound carrier call is the carrier's) and `buildPublicOffer` (`edge/media.go`; a callee's leg), whose answer is ranked by the address the INVITE was sent to in `negotiateFork` (`edge/media.go`; for an outbound carrier call, the carrier's resolved address). A phone behind a hard NAT cannot be trusted to signal the source its RTP comes from |
| Private leg (side B): the switch | **strict** | the switch's signalled address is trustworthy, and strict already tolerates a NAT-rewritten port |
| WebRTC public leg | none: the DTLS fingerprint fixes the peer's identity and SRTP authenticates every packet; the ICE-nominated pair is only the current destination (§8.7) | |
| WebRTC private leg | strict | `WebRTCSessionConfig.PrivateLatch` (`media/webrtcsession.go`), set in `allocateWebRTC` (`edge/media.go`) and `allocateOfferedWebRTC` (`edge/media.go`) |

The edge seeds both sides from the signalled address: side A from a client's
or carrier's offer (`allocateRTP`), side B from the switch's offer
(`buildPublicOffer`), and the answering side from its answer (`pointMedia`, §8.9).
### 8.5 Silence watchdog

`watchdog(timeout, &lastRx, done, Close)` (`relay.go`) ticks at `timeout/4`, floored at
**10 ms**. `lastRx` holds **one timestamp per sending side**, and the
watchdog calls `Close` when **either** is older than `timeout`: a call is
reclaimed when one end has gone silent, even while the other keeps
streaming (the switch playing music on hold to a phone that vanished with
its BYE lost). RTP and RTCP both count, so a receive-only side that sends
RTCP receiver reports (RFC 3550; RFC 3264 §5.1 keeps RTCP flowing on hold)
stays alive; on a plain leg (and on a `WebRTCSession`'s private side once
`mediaVerified`), a datagram that fails the sanity gate but comes from the
source the latch already holds (`latchVerdict.own`: STUN binding indications
or empty UDP NAT keep-alives, issue #432) refreshes `lastRx` for its side too,
while staying dropped, unforwarded, and counted in `RTPRejected` /
`RTCPRejected` without a Warn. A held plain endpoint that sends nothing at all
from its latched source for the timeout — or a held SDES or browser endpoint
that sends neither SRTP nor SRTCP — is reclaimed.

`timeout` is the constant `rtpSilenceTimeout` (`edge.go`), **5 minutes**,
read through `Server.mediaTimeout` when the pool's params are read at
allocation (from **pool A** even though the two sides come from different
pools). A `WebRTCSession` tracks the browser (side A) and the switch (side B)
the same way, with its default timeout taken from the private pool's params
(`NewWebRTCSession`, `webrtcsession.go`). Only tests shorten it (`setRTPTimeout`, `edge.go`).

On an SDES or browser leg, `lastRx` is refreshed **only after successful SRTP
authentication**; on a plain leg, only after latch acceptance or
`latchVerdict.own`. On an SDES or browser leg that gating stops a party who
knows the latched source address from keeping a dead call alive with
unauthenticated datagrams. On a plain leg, any datagram from an unlatched or
non-latched source never refreshes `lastRx`, while a forged datagram naming
the latched `IP:port` does (whether valid RTP or an invalid datagram that
fails the gate and is counted as rejected: on the RTP port in
`freesbc_rtp_packets_rejected_total`, on the RTCP port only in
`RTCPRejected`); this
is accepted because a plain leg has no authentication and the same party
could already send well-formed RTP to the same effect.

The watchdog is the backstop for a half-dead call whose BYE was lost. It
fires the per-dialog media watcher goroutine, which calls
`dialog.end(endRTPSilence)` (the session records `media.CloseSilence` before
`Done` fires, and `Cause()` reports it) and then sends a BYE to both
endpoints (`byeBothEnds`, `indialog.go`, wired in `New`, `edge.go`; §7.7). The call is counted
in `freesbc_edge_calls_ended_total{reason="rtp_silence"}` and its `"call
ended"` line carries `reason=rtp_silence`. That watcher is launched by `dialog.confirm` (`dialog.go`), so it
exists only for a **confirmed** dialog; an early one is reclaimed by
`endUnlessUp` and the 5-minute `inviteTimeout` (`invite.go`, which
CANCELs the branch and answers 408) instead.

### 8.6 SRTP

SRTP exists on two kinds of public leg. A browser leg is keyed by DTLS
(RFC 5764). A plain-`Session` leg can instead be an **SDES leg** (RFC 4568),
keyed by `a=crypto` lines in the SDP when `edge.srtp` or the carrier's `srtp`
allows it (§7.9, §8.9); with the policy `off` the plain `Session` carries RTP
and RTCP in the clear and the `a=crypto` lines are ignored. The switch side is
always plain.

An SDES leg keeps the ordinary UDP port pair and latch. `media.Session.SetSDESRemote`
sets the key the peer protects with (the relay unprotects what arrives from
that side) and `SetSDESLocal` the key FreeSBC protects with; the same key
again is a no-op and a new key replaces the context in place. As soon as
either key is set the side is an SDES side and a direction without its key
drops (counted in the leg stats), so it fails closed. There is no rtcp-mux:
RTCP stays on RTP+1, and a packet that fails authentication neither latches the
leg nor counts as activity for the silence watchdog (§8.5). The relay
authenticates before the latch may move (`latch.permit`, then unprotect, then
`latch.decide` with `proven`, `Session.forward`), so a packet that does
authenticate is proof of the key and latches even an unvouched source with its
first packet, without the probation a plain leg asks for (§8.4). The media
package never parses SDP.

`SRTPContext` wraps pion's lockless `*srtp.Context` behind a mutex, because
the RTP and RTCP goroutines of one direction share it. Replay protection is
explicitly enabled — pion's default is none — with windows **64** for SRTP
and **128** for SRTCP, per context (`newContext`, `srtp.go`). It is
pion's own sliding-window detector (`replaydetector.New`, what
`SRTPReplayProtection` installs), plugged in through
`SRTPReplayDetectorFactory` behind `tokenReplayDetector`, which uses the
detector's `CheckSeq`/`Accept` token API instead of `Check`: `Check` returns
a fresh closure per packet.

**No per-packet allocation.** pion is always given a header to reuse and a
destination buffer. The relays call the `…Into(dst, pkt)` variants on their
own read buffer, which has `srtpMaxOverhead` spare capacity past the
packet, so protect and unprotect run in place and nothing is allocated;
`SRTPContext` has no other API. **A plaintext RTP packet carrying a Cryptex
(RFC 9335) header-extension profile, `0xC0DE` or `0xC2DE`, is refused by
`protectRTPInto`** (`hasCryptexProfile`, `srtp.go`): those profiles
mean "encrypted header extension" to the receiving side, and Cryptex is not
negotiated, so the SRTP could never be unprotected.

Two profiles are offered in the DTLS handshake: `SRTP_AES128_CM_HMAC_SHA1_80`
and `_32`. The contexts are built from the exported keying material by
`newSRTPContextFromKeys` (`srtp.go`), which checks key and salt lengths
against the negotiated profile.

On any protect/unprotect failure the packet is dropped with a bare
`continue`: no counter, no log, no distinction between a bad auth tag, a
replay and a malformed packet. The call stays up; the only observable effect
is that `lastRx` was not refreshed.

### 8.7 WebRTC leg (browsers only)

The leg deliberately does **not** use `pion/webrtc.PeerConnection`. FreeSBC
owns the media session, the SDP and the leg lifecycle; pion supplies
protocol primitives only: `ice.Agent` for connectivity checks, `dtls.Conn`
for the handshake and key export, `srtp.Context` for the transforms.

```mermaid
stateDiagram-v2
    [*] --> legAllocated: NewWebRTCLeg (socket + local ICE credentials)
    legAllocated --> legEstablishing: Start
    legEstablishing --> legEstablished: establish succeeded
    legEstablishing --> legFailed: establish returned an error
    legFailed --> legClosed: Start's goroutine calls Close
    legAllocated --> legClosed: Close
    legEstablishing --> legClosed: Close
    legEstablished --> legClosed: Close
    legClosed --> [*]
```

Transitions: `NewWebRTCLeg` (`webrtcleg.go`) leaves the state at the
zero value `legAllocated`; `WebRTCLeg.Start` (`webrtcleg.go`) claims
`legAllocated → legEstablishing` under `mu` and spawns `establish` — a second
`Start`, or a `Start` after `Close`, is a no-op, so no second ICE agent can
be built over the same socket; that goroutine sets `legFailed` and
immediately calls `Close` on error or
`legEstablished` on success (both in `WebRTCLeg.Start`, `webrtcleg.go`);
`WebRTCLeg.Close` (`webrtcleg.go`) sets
`legClosed`, which `WebRTCLeg.set` (`webrtcleg.go`) treats as terminal. The first error
recorded wins, and a leg closed before it was established is retroactively
stamped with `"webrtc leg closed before it was established"`.

`Close` during establishment releases everything: it cancels `establish`'s
context and snapshots the mux/agent/demux handles once, and `establish`
hands every handle it creates to the leg through `WebRTCLeg.keep` (`webrtcleg.go`),
which refuses once the state is `legClosed` — `establish` then closes that
handle itself and returns. The DTLS connection is tied to the leg's `closed`
channel as soon as its handshake succeeds, so a keying failure after the
handshake no longer leaks it.

`establish` runs under **one deadline covering ICE and DTLS together** —
`Start(ctx, timeout)` with `timeout <= 0` meaning **30 s**:

1. `ice.NewUDPMuxDefault` over the single allocated socket.
2. `ice.NewAgentWithOptions(WithICELite(true), WithCandidateTypes([host]),
   WithNetworkTypes([UDP4, UDP6]), WithIncludeLoopback(), …)` — the
   options-based constructor (the `AgentConfig` one is deprecated in
   pion/ice v4) — a genuine ICE-lite agent, host candidates
   only, **no STUN and no TURN servers configured**. The candidate handler is
   intentionally empty: FreeSBC does not use gathered candidates in SDP; it
   advertises exactly one host candidate at `public.ip`. Gathering exists only to give the agent a local candidate to
   answer connectivity checks from.
3. `agent.Accept(ctx, remoteUfrag, remotePwd)` — a lite agent is always
   controlled, so `Accept` is correct regardless of which end offered.
   Connectivity checks are handled entirely inside pion; this package never
   sends binding requests and never nominates.
4. `newDemux(iceConn)` splits the single socket by RFC 7983 first byte:
   20-63 DTLS, 128-191 SRTP/SRTCP, **everything else dropped** — STUN is
   already consumed by the ICE agent, and a single hostile datagram must not
   be able to tear down a live call's media path. Buffers: 64 KiB for DTLS,
   1 MiB for SRTP; a full buffer drops the packet rather than blocking the
   read loop, which would stall the other endpoint too.
5. DTLS via `dtls.ServerWithOptions`/`ClientWithOptions` (the
   `dtls.Config` constructors are deprecated in pion/dtls v3) with the
   process identity, offering `SRTP_AES128_CM_HMAC_SHA1_80` and `_32`,
   `WithInsecureSkipVerify(true)` and, as server,
   `WithClientAuth(RequireAnyClientCert)`. The peer certificate is
   self-signed by design and there is no PKI to verify a chain against; the
   binding to the session is the `a=fingerprint` line. When the leg was
   given it (`WebRTCLegConfig.RemoteFingerprintHash`/`Value`, which the edge
   always sets from the offer), `WithVerifyPeerCertificate` checks the
   leaf certificate against it during the handshake, and a mismatch fails
   the handshake with `ErrFingerprintMismatch` — before any key is derived
   or any packet relayed. Because pion calls that hook only when the peer
   sent a certificate, the leaf the handshake ended with is re-matched from
   `ConnectionState` before keying as well, in either DTLS role.
6. `HandshakeContext(ctx)` is run **explicitly** under the establishment
   deadline, so a peer that opens the flow and then goes quiet cannot pin the
   port past the timeout.
7. `deriveSRTP` exports `EXTRACTOR-dtls_srtp` keying material, splits it
   into client/server key and salt, and assigns roles by
   `l.dtlsClient`. **Re-keying and ICE restart are not supported**: keys are
   set exactly once, and a browser that renegotiates has its DTLS records
   absorbed rather than applied.

**DTLS identity.** One self-signed ECDSA P-256 certificate per process
(`media.ProcessDTLSIdentity`, `dtlscert.go`), generated on first use and
shared by every session. `edge.New` builds it only when `edge.listen.ws` or
`wss` is set (`New`, `edge.go`); there is no certificate file. WebRTC binds
the certificate to a call through the `a=fingerprint` line, not through the
certificate being unique or trusted.

**DTLS role**: `dtlsClient` is true only when the browser explicitly sent
`a=setup:passive`. `actpass`, `active` and an absent `a=setup` all make
FreeSBC the DTLS **server**, advertised as `a=setup:passive` — the
conventional pick for a gateway with a stable address (RFC 5763 §5).

**Offerer leg** (a call FreeSWITCH places to a browser, §8.9): built with
`WebRTCLegConfig.Offerer`, it has its socket and local ICE credentials but
no remote half, and `DTLSSetup` reports `actpass` for the offer. The
browser's answer supplies the remote ICE credentials, fingerprint and role
through `WebRTCLeg.SetRemote` (`webrtcleg.go`) — `active` or an absent
`a=setup` makes FreeSBC the DTLS server, `passive` the client, and
`actpass`/`holdconn` are refused as roles an answer may not take; a
restated identical remote is a no-op and a different one
`ErrRemoteMismatch`. `SetRemote` is accepted only in `legAllocated`, under
`mu`, which is also the happens-before edge to `establish`'s reads.
`Start` on an offerer leg whose remote was never supplied fails it at once
with `ErrICEFailed` and closes it, rather than running ICE against empty
credentials until the deadline. From `SetRemote` on, `DTLSSetup` reports
the negotiated role, and the rest of the lifecycle is the same as for a
browser-originated leg.

**Fingerprint verification** is the only binding between the signalling
identity and the media path, and **media is gated on it**: the leg's
`verified` flag is set when the in-handshake check passed or when a later
`VerifyFingerprint` succeeds, and both relay directions of `WebRTCSession`
drop every packet (without refreshing the watchdog) while it is false. A leg
built without a signalled fingerprint therefore establishes but carries no
media until `VerifyFingerprint` succeeds. `VerifyFingerprint` requires the
leg to be ready, accepts `sha-256`, `sha-384` and `sha-512` (the set
`internal/sip/sdp` parses), hashes the peer's leaf certificate and compares
case-insensitively; a mismatch clears `verified`. The edge passes the
offer's fingerprint into the leg config, so a mismatch surfaces as
`WebRTCSession.Start` failing with `ErrFingerprintMismatch`; it still calls
`VerifyFingerprint` after `Start` as a re-check, and tears the session down
on either failure, logging neither fingerprint.

**ICE credentials** are 3 random bytes → 4 base64url characters (ufrag) and
18 bytes → 24 characters (pwd). They are secrets: anyone who learns the pwd
can have its binding requests answered, and anyone who can observe the
browser's checks on the media path can replay one from another address
without the pwd (pion keeps no record of inbound request transaction IDs,
and MESSAGE-INTEGRITY does not cover the source address). Either kind of
party can move the pair outbound media follows; keeping the pwd out of the
logs closes only the first, and the credentials are never logged at normal
levels. "The media path" is an address as much as a key:
the relay's destination is whatever pair the ICE agent nominated, and that
remote address need not be, and often is not, the one the SIP came from. A
browser behind a symmetric NAT, through a TURN relay or over a VPN egress
sends its connectivity checks from, and takes its media at, a source its
signalling never used, and the public side has no latch to rank that source
(the §8.4 plane table): media to or from an address that never sent SIP is
a healthy call's shape, not a hijack's.

Anyone who holds the pwd, or who can observe the browser's checks on the
media path and replay one from another address, cannot read or inject media
— media sent its way is ciphertext it cannot decrypt, and its own packets
fail SRTP authentication in `publicToPrivate`
(`internal/media/webrtcsession.go`) — but it can take the media away from
the browser. The relay itself remains gated on the fingerprint:
`mediaVerified` (`internal/media/webrtcleg.go`) must be true before either
direction forwards media. The redirect instead comes from the destination
selection: `privateToPublic` (`internal/media/webrtcsession.go`) writes
through pion's `Conn.Write`, which uses the currently selected pair for
every packet, and FreeSBC's lite ICE agent switches that pair on a later
nominating binding request without a priority check. On an established
call, a browser that keeps nominating its selected pair moves it back with
its next check, so it loses inbound media only for as long as the requests
keep coming; while they do, its own audio still reaches the switch and the
call stays up, one-way. A browser that does not nominate again leaves the
pair on the other address. Once that party stops, pion's lite agent hears
nothing more from the selected pair's remote candidate and reports ICE
Disconnected after `iceDisconnectedTimeout` (10 s) and Failed after
`iceFailedTimeout` (25 s more, 35 s in all), dropping the selected pair and
every candidate; `establish` sets both timers explicitly on the agent
(`WithDisconnectedTimeout`, `WithFailedTimeout`), matching pion's ICE-Lite
defaults rather than relying on them. `WebRTCLeg` registers
`onICEStateChange`; `Disconnected` alone does nothing because the next
check can recover, while `Failed` on an established leg invokes the
`WebRTCSession` handler installed by `NewWebRTCSession`, which closes the
session with `CloseICEFailed`. The dialog's media watcher maps that cause
through `endReasonOf` to `endICEFailed` (`ice_failed`) and `byeBothEnds`
sends both ends a BYE. A leg that fails during establishment stays
`CloseLegFailed` (`dtls_failure`). Because pion runs the callback on its
notifier goroutine, the close uses `WebRTCLeg.Close` (and pion's `Close`),
never `GracefulClose`, which waits for that notifier and would deadlock.

Before the leg is established, moving the pair sends FreeSBC's DTLS flights
(it is the DTLS server unless the browser signalled `a=setup:passive`) to
that party instead of the browser. If the party runs a DTLS handshake of its
own, the certificate it presents does not match the signalled
`a=fingerprint` and the handshake fails with `ErrFingerprintMismatch`; if it
only keeps moving the pair, the handshake stalls and fails at the 30 s
establishment deadline with `ErrDTLSHandshake`. Either way the call ends
with no keys derived and no media relayed.

`WebRTCSession` joins the leg to a private port pair from the private pool
(`NewWebRTCSession`, `webrtcsession.go`). Its `WebRTCSession.Start` (`webrtcsession.go`) waits for
the leg to be ready, fetches the SRTP contexts and the muxed connection, and
launches 3 relay goroutines (`publicToPrivate`, and `privateToPublic` for RTP
and RTCP) plus a watchdog. On the public side **rtcp-mux is assumed**: RTP
and RTCP are separated by the RFC 5761 payload-type range, not by socket.
`Close` closes the private pair, releases its port, and closes the leg. The
demultiplexer reads into a `maxPacketSize` = **1508**-byte buffer
(`maxPacketSize`, `mux.go`) — the MTU plus room for an SRTP tag on an already-full
packet — and the WebRTC relay loops read at most that much into a
`relayBufSize` buffer, as the plain `Session` relay does (§8.3); the
private-side loops drop an oversize datagram the same way.

**rtcp-mux is not supported on the plain `Session` path** (phones and
carriers). There is no muxing
logic; a peer that muxed RTCP onto the RTP port would have its RTCP fed into
the RTP forward loop.

### 8.8 SDP construction

`internal/sip/sdp` is a typed, bounded parse of only the parts an SBC acts
on. Parsing is built on `pion/sdp/v3` and no received SDP text is ever
edited or copied; bodies are written field by field from typed values by an
append-based writer whose output is byte for byte what pion's marshaller
produced from the same description (the pion version is kept in the tests
as the reference, `TestBuildMatchesPionReference`).

Parse limits: `MaxSize = 16 KiB`, `MaxMediaDescriptions = 16`,
`MaxAttributes = 256` (session level and per media section),
`MaxCodecs = 128`. Sentinels: `ErrTooLarge`, `ErrNoAudio`, `ErrAudioDeclined`
(every audio section is at port 0; it wraps `ErrNoAudio`), `ErrNoAddress`,
`ErrNoCommonCodec`, `ErrRenumbered`.

In the audio section's format list a non-numeric token fails the body, while a
number above 127 (including one above 255) or a repeated number is skipped. An
`a=rtpmap` encoding name must be 1-64 letters, digits, `-`, `_` or `.`
(`validEncodingName`); any other name makes that codec unusable, which is what
lets `Describe` put codec names in log lines.

Parsing selects the **first `m=audio` section whose port is non-zero**, so a
declined stream followed by a live one still works. Connection addresses must
be literal IPs — **hostnames are rejected, never resolved**: the proxy must
not perform DNS on behalf of an untrusted body. Session-level attributes are
applied before media-level ones, so media wins.

Only these attributes are understood: direction (`sendrecv`/`sendonly`/
`recvonly`/`inactive`), `ice-ufrag`, `ice-pwd`, `setup`, `fingerprint`,
`rtcp` (the port only; the optional address is discarded as topology),
`rtcp-mux` (`Audio.RTCPMux`). Everything else — including `candidate`, `ssrc`, `extmap`,
`ptime` — is dropped. `a=crypto` is parsed into `Audio.Crypto` and built from
`Build.Crypto` (`internal/sip/sdp/build.go`); an audio section with crypto lines
is `RTP/SAVP` and one without is `RTP/AVP`. `sdp.RedactCrypto` rewrites
`inline:<key>` to `inline:[redacted]`.

ICE tokens are sanitised to alphanumerics plus `+`, `/`, `-` and `_`
(`sanitizeICEToken`, `internal/sip/sdp/sdp.go`) — the RFC 5245 ice-char set widened to base64url, which is
the alphabet FreeSBC's own credentials use (`newICECredentials`, `webrtcleg.go`) — with the
RFC 5245 §15.4 lengths: `ice-ufrag` 4-256, `ice-pwd` 22-256. Any other byte —
CR/LF above all — or length rejects the whole token, because
the token is copied into the SDP generated for the other leg. Fingerprints
accept only `sha-256`, `sha-384` and `sha-512`, each pair two hex digits
(`isHexByte`); SHA-1 is rejected.
`Audio.WebRTC()` requires a `TLS` proto token **and** a fingerprint **and**
both ICE credentials.

Codec policy lives in the **edge**, not in `sdp`:
`supportedCodecs` (`internal/edge/codecs.go`) is a closed set — `pcmu`,
`pcma`, `opus`, `telephone-event` — and `filterCodecs` preserves **order and
payload-type numbers**. The `sdp` package holds no codec policy of its own
(see the package comment in `internal/sip/sdp/sdp.go`); it only parses, intersects and renders. `Negotiate(offer, answer)` returns the intersection in **offer
order with offer payload numbers and answer FMTP**, fails with
`ErrNoCommonCodec` when nothing usable is shared or only `telephone-event`
is, and fails with `ErrRenumbered` when the answer puts an offered encoding
on a payload number the offer never gave that encoding — honouring that
would mean rewriting every RTP packet's PT byte. Codecs are matched on the
offered payload number first, so an offer that carries one encoding on
several numbers (RFC 3264 §6.1, e.g. opus on 111 and on 96) is not
mistaken for a renumbering.

`a=fmtp` is **never copied** from the other leg. Parse keeps only the
parameters on a per-codec allowlist (`fmtpAllow` in `fmtp.go`: opus per
RFC 7587, AMR/AMR-WB, G.729 `annexb`, iLBC `mode`, G.722.1 `bitrate`, and
the RFC 4733 event list for `telephone-event`), each checked against a
typed value, and re-renders them as `name=value;name=value`. Unknown
parameters, malformed values and codecs with no entry lose their fmtp.
`Build` runs the same filter again before it writes an `a=fmtp` line, so
free text, addresses and bare CRs from one leg cannot reach the other.

`sdp.Build` constructs bodies from scratch; **nothing is copied from the
other leg's body**. That is what makes the two structural guarantees hold:
a private FreeSWITCH address can never appear in a public body, and browser
ICE candidates can never reach FreeSWITCH.

| Line | Plain RTP leg | WebRTC leg (`DTLS: true`) |
|---|---|---|
| `o=` | `FreeSBC <id> <version> IN IP4/IP6 <Address>` | same |
| `s=` | `FreeSBC` | same |
| `c=` | the SBC's advertised address for that plane | same |
| `t=` | `0 0` | same |
| `m=audio` proto | `RTP/AVP` | `UDP/TLS/RTP/SAVPF` |
| ICE | — | `a=ice-lite`, `a=ice-ufrag`, `a=ice-pwd`, one `a=candidate:1 1 UDP <prio> <Address> <Port> typ host`, `a=end-of-candidates` |
| DTLS | — | `a=fingerprint:<hash> <value>`, `a=setup:<role>` (the leg's `DTLSSetup`: `actpass` in FreeSBC's initial offer to a browser, otherwise `active`/`passive`) |
| codecs | `a=rtpmap` per codec, `a=fmtp` re-rendered from the allowlist | same |
| direction | `a=<Direction>` (default `sendrecv`) | same |
| `a=rtcp-mux` | only when `Build.RTCPMux` (`internal/sip/sdp/build.go`) | only when `RTCPMux`, which `setWebRTCBlock` (`edge/media.go`) always sets alongside `DTLS`, so always present on a browser leg. That is correct in an answer only because a browser offer without `a=rtcp-mux` is refused 488 (`requireRTCPMux`, RFC 5761 §5.1.1), and in FreeSBC's own offer to a browser because a browser answer without it is refused 488 (`checkOfferedWebRTC`) |
| `a=rtcp` | **never emitted** — RTCP rides the RFC 3550 default of RTP+1 | same |
| `a=ptime` | **never emitted** — the proxy does not repacketize | same |

`MarshalDeclining(offer)` answers with one `m=` line per offered section **in
the offer's order** (RFC 3264 §6): the live audio sits at `offer.AudioIndex`
and every other section is declined at port 0 with the offer's media type and
transport. Parse keeps those two per section (`Session.Sections`) only after
normalising them: the media type must be letters only (else `audio`) and the
transport must be on a fixed list (else `RTP/AVP`). A declined section's
format is a constant per transport (`0`, `webrtc-datachannel`, `5000`, `t38`,
`*`; `placeholderFormat`),
and it has **no attributes and no connection line**, which is what keeps a
peer's keys, candidates and addresses from riding along. Offers are built
with `Marshal`, which emits the audio section alone.

The single host candidate's priority is `iceLitePriority = 126<<24 |
65535<<8 | 255`.

### 8.9 Media anchoring

**SDES state.** On a plain-RTP session whose public leg has an SRTP policy,
`mediaSession.sdes` (`*sdesLeg`, `internal/edge/sdes.go`) holds the policy,
the lines FreeSBC offers, and the negotiated local and peer keys; it is nil
when the policy is `off`. The policy comes from `legSRTPPolicy`: `edge.srtp`
for a client with the registration transport as the secure test (TLS or WSS),
the carrier's `srtp` with `transport: tls` for a carrier, both overridden by
`edge.allow_insecure_sdes`; `required` on an insecure leg becomes
`srtpImpossible`, which refuses every offer and answer. A body from the public
side is parsed into an `sdesPlan` (`planAnswer` for an offer, `checkAnswer`
for an answer) that is applied by `commit` only when the exchange takes
effect: for the initial call in `negotiateFork` (plan) and `followFork`
(commit), for a re-INVITE, UPDATE, PRACK or delayed-offer answer in
`rebuildInDialogAnswer`. A re-offer is validated in `rebuildInDialogOffer`
before it is forwarded, so a refusal leaves the keys in force. An SDES refusal
(`errSDES`) is mapped to 488.

Media is **always** anchored; there is no SDP pass-through path. A missing
body is rejected 488 rather than forwarded. Every call, whichever far end it
has (registered client, browser, carrier or switch), has the same shape: one
public-plane leg anchored at `public.ip` and one private-plane leg anchored at
`private.ip`.

`mediaSession` (`edge/media.go`) holds `rtp *media.Session` **xor**
`webrtc *media.WebRTCSession`, plus the public and private port and the agreed
codec list; `mediaSession.rtpLeg` (`edge/media.go`) returns an error rather than dereferencing nil,
so a caller whose correctness rests on "this leg is never WebRTC" states the
invariant.

- **Public far end → switch** (`buildUpstreamOffer`, `edge/media.go`): parse,
  filter codecs, allocate (WebRTC if the offer is WebRTC and the edge serves
  ws/wss, else a plain pair across the two pools, `allocateRTP`, `edge/media.go`),
  attach the session to the dialog — from that point every failure leaves it
  to the dialog's own `end()` — and build the private body with a **fresh
  session identity** at `private.ip:privatePort`. A registered client's call
  and a carrier's inbound call (§6) share this function; for a carrier,
  `src` is the carrier's source address.
- **Answers, per fork** (`forkAnswer` → `negotiateFork` →
  `followFork` → `pointMedia`, `edge/media.go`): one path for every
  direction. A fork's first body is negotiated against the **original offer**
  (never a previous fork's or carrier's agreement), the caller's body is built at
  the caller plane's anchor with the fork's own `o=` identity — adding the
  DTLS/ICE block when the caller is a browser — and the callee-facing side is
  pointed at the address the answer signalled: `SetRemote` (plus
  `SetRTCPRemote` for an explicit `a=rtcp`) and `Start` for the plain relay,
  `SetPrivateRemote` for a WebRTC session (whose relay is started by
  `WebRTCSession.Start` in the establishment goroutine instead). When that
  side already followed a **different** address (another fork, a failed
  target), the latch is re-armed first with `Relatch` / `RelatchPrivate`,
  because a latch armed to the old address would decline the new one's media
  as a hijack; an answer restating the same address leaves the latch alone.
  Only the callee-facing side is ever pointed by an answer: the caller's side
  keeps the address its offer seeded. A client leg that was not offered
  WebRTC, and a carrier leg, must be the plain relay (`rtpLeg()` is checked in
  `negotiateFork`, `edge/media.go`).
- **Switch → public far end** (`buildPublicOffer`, `edge/media.go`): the mirror
  image of `buildUpstreamOffer`, branching on the target.
  - A **carrier** (`inviteToCarrier`, `carrier.go`, `toBrowser` false) and a
    **UDP phone** get the plain RTP↔RTP relay and an `RTP/AVP` offer, built
    from scratch from the switch's offer: nothing of the switch's `o=`, `c=`
    or ports reaches the carrier (§6). The carrier's answer is handled on the
    plain relay with `calleeCarrier` (`invite_leg.go`), and the public leg
    is ranked by the carrier address the INVITE went to.
  - A client registered over **ws or wss** (`isBrowserTransport`, `edge/media.go`; one
    branch for both) is a browser: it gets an offerer `WebRTCLeg` on the
    public pool plus a private RTP pair (`allocateOfferedWebRTC`, `edge/media.go`), the
    private side seeded from the switch's offer, and a DTLS-SRTP offer built by
    `setWebRTCBlock` (`edge/media.go`) — `UDP/TLS/RTP/SAVPF`, `a=ice-lite`, one host
    candidate at `public.ip`, FreeSBC's fingerprint, `a=rtcp-mux`,
    `a=setup:actpass`. Nothing starts until the browser answers:
    `negotiateFork` requires a WebRTC answer with `a=rtcp-mux` and an
    answerer's role (`checkOfferedWebRTC`, `edge/media.go`, else 488), and
    `startOfferedWebRTC` (`edge/media.go`) hands its credentials, fingerprint and role
    to the leg (`SetRemote`) and starts it through `startWebRTC` (`edge/media.go`) —
    the same establishment goroutine, 30 s deadline, fingerprint re-check and
    `webrtc media established` log as a browser-originated call. WebRTC is on
    only when `edge.listen.ws` or `wss` is set (`config.WebRTC`); a call to a
    ws/wss client without it cannot get a DTLS-SRTP offer, so `inviteToClient` (`invite.go`)
    answers **488** before allocating anything, with a warning log.
- **In-dialog rebuild**: `anchorFor` (`edge/media.go`) returns the session's existing
  address and port — nothing allocates. Direction passes through
  **unreversed**, because FreeSBC is a relay in the middle: a caller putting
  the call on hold with `sendonly` must present as `sendonly` to the far end.
  Codec changes are conveyed. The same function builds the body of an UPDATE
  with SDP (`update.go`).
- **Delayed offer** (§7.9a): when the INVITE had no SDP, the two offer
  builders above run on the callee's first SDP (the roles swap: a switch
  callee goes through `buildPublicOffer`, a client or carrier callee through
  `buildUpstreamOffer`), and the caller's answer, in the ACK or PRACK, goes
  through `rebuildInDialogAnswer`. The relay is started only when that answer
  is applied.

Ports return to the pool only when `mediaSession.Close()` runs, which happens
only inside `dialog.end()`.

### 8.10 Statistics

`media.Stats` carries packets and bytes, rx and tx, per side: `Stats.A` and
`Stats.B` (`Side`, `Total`). On every call A is the public leg (client,
browser or carrier) and B the private one (the switch). **RTCP is relayed but
not counted in rx and tx.** Packets dropped are counted by cause:
`SRTPRxDrops` and `SRTPTxDrops` (SDES authentication, replay, a missing key),
and `RTPRejected` and `RTCPRejected` (packets from that side's far end that
the sanity gate or the latch refused, §8.4); oversize datagrams, and the
packets an unvouched source sends before its probation run completes, are
counted nowhere. The
`call ended` line prints the whole struct with field names (`Stats.String`,
`media/stats.go`). Rx counts the length after inbound decryption; Tx counts the bytes
actually written after outbound encryption, and **only when the `WriteToUDPAddrPort`
itself succeeded** (`Session.forward`, `relay.go`), so on a browser call the public-side tx
exceeds the private-side rx by the SRTP overhead. On a `WebRTCSession` the
private-side rx is the raw plaintext length read off the socket before
`protectRTPInto` in `WebRTCSession.privateToPublic` (`webrtcsession.go`).

---

## 9. Sequence diagrams

Every diagram below reflects a flow that exists in the code and is covered by
package tests or the opt-in FreeSWITCH interop tests. "Switch" is the
FreeSWITCH or Asterisk node behind the private socket; the carrier path is
specified in §6.

### 9.1 SIP REGISTER through the edge plane

```mermaid
sequenceDiagram
    participant P as Phone (UDP)
    participant G as edge guard goroutine (onRegister)
    participant FS as Switch (edge.switch node)

    P->>G: REGISTER sip:example.com (To: 1001@example.com, Contact: phone, Expires: 600)
    Note over G: readFilter (24 KiB, public accept) (+ rate token) -> guard: shield.CheckScanner -> onRegister
    Note over G: aorOf(To), token = existing or NewToken(), ctx = 32s series budget
    G->>FS: REGISTER (R-URI unchanged, Via with received/rport, Contact sip:1001@private.ip:5060 with transport=udp and fsbc=TOKEN)
    FS-->>G: 401 Unauthorized + WWW-Authenticate
    G-->>P: 401 (challenge byte-for-byte unaltered, our Via popped)
    P->>G: REGISTER + Authorization
    G->>FS: REGISTER + Authorization (verbatim, R-URI still unchanged)
    FS-->>G: 200 OK (Contact with expires=120, Expires header 120)
    Note over G: recordBinding, granted = 120 from the RESPONSE (the Contact carrying this token), then Location.Put
    G-->>P: 200 OK (client's own Contact restored, expires=120)
```

The switch cooldown is cleared on **any** final response; the series ends on
any final. `logRegister` records the outcome without any credential.

### 9.2 WebSocket REGISTER (and TCP/TLS)

The same sequence holds for a SIP/TCP or SIP/TLS phone, with `Binding.Transport`
`tcp` or `tls` and no upgrade step.

```mermaid
sequenceDiagram
    participant B as Browser (WSS)
    participant L as edge wss listener (streamListener)
    participant G as onRegister
    participant FS as Switch

    B->>L: TLS + WebSocket upgrade
    B->>G: REGISTER (Contact sip:user@abcd1234.invalid with transport=ws)
    G->>FS: REGISTER (Contact sip:user@private.ip:5060 with transport=udp and fsbc=TOKEN)
    FS-->>G: 401 / then 200 OK with a granted expiry
    G-->>B: 200 OK (the .invalid Contact restored, expires=granted)
    Note over G: Binding.Source = the WebSocket's remote addr and port, Binding.Transport = "wss"
    B--xL: WebSocket closes
    L->>G: streamConn.Close -> Location.RemoveBySource(addr:port)
    Note over G: metrics.SetRegistrations(loc.Count())
```

`side.laddr` is zero for tcp/tls/ws/wss, so outbound requests toward this client ride
the client's own pooled inbound connection; no `rport` is added on a WS Via.

### 9.3 WebRTC browser → switch, through the edge plane

```mermaid
sequenceDiagram
    participant B as Browser (WSS)
    participant H as edge inviteToUpstream goroutine
    participant E as WebRTC establishment goroutine
    participant M as media (leg + private pair)
    participant FS as Switch

    B->>H: INVITE (SDP: UDP/TLS/RTP/SAVPF, ICE, fingerprint, rtcp-mux)
    Note over H: beginDialog -> dialogs.begin(req, planePublic), then buildUpstreamOffer (requireRTCPMux, d.open())
    H->>M: NewWebRTCLeg (allocateSingle from pubPool) and NewWebRTCSession (privPool pair), then d.attach
    H->>E: leg.Start(WithoutCancel(ctx), 0) and go sess.Start(Background())
    Note over H: tx.OnCancel registered once for the series, then d.track(attempt) before sending
    H->>FS: INVITE (body built from scratch: private.ip:privPort, RTP/AVP, agreed codecs, double Record-Route)
    FS-->>H: 100 Trying (not relayed)
    FS-->>H: 180 Ringing
    H-->>B: 180 (Contact rewritten to the public side)
    FS-->>H: 200 OK (SDP answer)
    Note over H: forkAnswer -> negotiateFork: Negotiate, public answer with the ICE/DTLS block (setWebRTCBlock), followFork -> pointMedia: SetPrivateRemote
    Note over H: commit -> dialog.confirm (before the 2xx is relayed) -> media watcher goroutine started
    H-->>B: 200 OK (a=ice-lite, a=candidate host, a=fingerprint sha-256, a=setup:passive, a=rtcp-mux)
    B->>H: ACK (onAck forwards it statelessly to the switch)
    B->>E: ICE connectivity checks (pion agent, Lite/controlled)
    B->>E: DTLS handshake, peer cert checked against the offer fp in VerifyPeerCertificate
    Note over E: mismatch -> handshake fails, ErrFingerprintMismatch, sess.Close(), no keys, no relay
    E->>E: ExportKeyingMaterial -> SRTP contexts, leg verified, relay starts
    B-)M: SRTP -> decrypted -> plain RTP to the switch
    FS-)M: plain RTP -> encrypted -> SRTP to B
```

### 9.4 Switch → registered client

```mermaid
sequenceDiagram
    participant FS as Switch
    participant Hc as edge inviteToClient goroutine
    participant P as Registered phone

    FS->>Hc: INVITE sip:1001@private.ip:5060;fsbc=TOKEN (private socket)
    Note over Hc: arrival = private -> invitePrivate -> classifySwitchRequest = client; bindingForRequest(token) -> Binding
    Hc->>Hc: buildPublicOffer (plain RTP at public.ip:publicPort for a UDP phone; a DTLS-SRTP offer, a=setup:actpass, for a ws/wss browser)
    Hc->>P: INVITE sip:1001@ the binding.Source address (R-URI carries no token, Contact = public side, Record-Route = public only)
    P-->>Hc: 180 Ringing
    Hc-->>FS: 180
    P-->>Hc: 200 OK (SDP answer)
    Note over Hc: forkAnswer -> negotiateFork: Negotiate, SetSignallingSource(SideA), then pointMedia: SetRemote(SideA), rtp.Start()
    Note over Hc: commit -> dialog.confirm (before the 2xx is relayed)
    Hc-->>FS: 200 OK (SDP at private.ip:privatePort)
    FS->>Hc: ACK -> forwarded to P
```

An unknown or expired `fsbc` token yields **404 Not Found**, letting the
switch fail over or play treatment; there is no address-of-record fallback. A
binding whose transport has no public listener yields **480**.

### 9.5 Inbound carrier call → switch

```mermaid
sequenceDiagram
    participant C as Carrier
    participant G as edge guard goroutine (onInvite)
    participant H as inviteToUpstream goroutine
    participant FS as Switch (carrier port)

    C->>G: INVITE sip:DID@public.ip (public UDP listener)
    Note over G: readFilter (carrier_rate_limit token) -> guard strips any X-FreeSBC-* header -> admitPublicInvite
    Note over G: no live registration at this transport+IP:port, carrierFor(src) = "carrier-a" -> srcCarrier (else silent drop)
    G->>H: inviteToUpstream(req, tx, src, "carrier-a")
    Note over H: carrier calls skip admitEarly; beginDialog(planePublic), d.setCarrier, buildUpstreamOffer
    Note over H: carrierRURI: fsbc token of a carrier registration -> that node only, R-URI = the switch's original Contact; no token -> hash(lower-cased R-URI user)
    H->>FS: INVITE to node IP:switch_carrier_port (carrier's Vias kept, double Record-Route, Contact = private.ip:5060, SDP at private.ip:privPort, X-FreeSBC-Carrier: carrier-a)
    FS-->>H: 180 / 200 OK (SDP answer)
    Note over H: respToCarrier: our private Record-Route and any private Contact removed from the response going to the carrier
    H-->>C: 200 OK (SDP at public.ip:pubPort)
    C->>G: ACK (matched by dialog record, stampCarrier adds the header again, sent to the carrier port)
```

Client calls take the same function with `carrier == ""`: they go to the
switch's client port (`edge.switch`), are bounded by `maxEarlyPerSource` and
carry no `X-FreeSBC-Carrier` header.

### 9.6 Switch → carrier call

```mermaid
sequenceDiagram
    participant FS as Switch
    participant H as edge inviteToCarrier goroutine
    participant C as Carrier (first resolved address)

    FS->>H: INVITE sip:DID@sip.carrier-a.com (outbound proxy: R-URI host[:port] = an edge.carriers entry; Route to private.ip:5060 stripped)
    Note over H: invitePrivate -> classifySwitchRequest = carrier; carrierDest -> first resolved addr (none: 503); offerless INVITE is forwarded body-less
    Note over H: beginDialog(planePrivate), setCarrier, buildPublicOffer(d, body, false)
    H->>C: INVITE (R-URI unchanged; one Via, public; Record-Route = public only; foreign Route removed; From/To/PAI/Diversion hosts of the switch masked to public.ip; Contact = public.ip:port; SDP at public.ip:pubPort)
    C-->>H: 401/407 or 180/200
    Note over H: respToSwitch: our Via popped, the switch's original Vias, From and To restored; 1xx/2xx get our private Record-Route inserted after the public one
    H-->>FS: 180 / 200 OK (SDP at private.ip:privPort)
    FS->>H: ACK (Route set starts at private.ip:5060) -> hidden, forwarded to the carrier
```

A `401`/`407` goes back to the switch untouched; the retried INVITE with its
Authorization is a new request on the same path. There is one attempt: line
selection and failover are the switch's.

### 9.7 Carrier REGISTER with token rewrite and restore

```mermaid
sequenceDiagram
    participant FS as Switch node
    participant R as registerToCarrier
    participant C as Carrier
    participant T as carrierRegTable

    FS->>R: REGISTER sip:sip.carrier-a.com (Contact: sip:gw@10.77.0.10:5080)
    Note over R: classify = carrier; node = switchNodeFor(source); token = carrierToken(node, Contact)
    R->>C: REGISTER (R-URI, Authorization, Call-ID untouched; Via hidden; Contact sip:gw@public.ip:5060;fsbc=TOKEN)
    C-->>R: 401 (relayed untouched), then 200 OK (granted expiry on the Contact carrying TOKEN)
    R->>T: put {token, carrier, node, original Contact, expires = granted}
    R-->>FS: 200 OK (original Contact restored, expires = granted)
    C->>R: INVITE sip:gw@public.ip:5060;fsbc=TOKEN (later; see 9.5)
    Note over R: lookup(token) -> node and original Contact; delivered to that node's carrier port with R-URI = original Contact
```

A `200` to `Expires: 0`, or a granted lifetime of zero, removes the binding; a
wildcard un-REGISTER removes every binding of that switch node at that carrier.
The table is pruned every 30 s.

### 9.8 CANCEL before answer

```mermaid
sequenceDiagram
    participant P as Caller
    participant S as sipgo server transaction
    participant H as inviteToUpstream goroutine
    participant FS as Switch

    P->>S: INVITE
    S->>H: onInvite, then d.track of an attempt holding the forwarded request and the series cancel (before sending)
    H->>FS: INVITE
    FS-->>H: 180 Ringing (relayed to P)
    P->>S: CANCEL (matching branch)
    S-->>P: 200 OK (to the CANCEL, generated by sipgo)
    S->>H: tx.OnCancel -> cancelCall(d, cancelByCaller) (under sipgo's tx lock: no I/O)
    Note over H: cancelSeries marks the call cancelled and takes the attempt; go sendCancel
    S-->>P: 487 Request Terminated (generated by sipgo once the hook returns)
    H->>FS: CANCEL (built from the FORWARDED request, same top-Via branch)
    Note over H: a.cancel() once the CANCEL is on the wire -> series ctx cancelled -> the pump stops now, not at the INVITE's Timer B
    FS-->>H: 487 Request Terminated
    Note over H: pumpInvite ctx.Done -> abandonAttempt -> drainCancelledInvite (cancelDrain, 300 ms), the upstream 487 is matched and ACKed by the transaction layer, never relayed
    Note over H: endUnlessUp -> dialog.end -> media session closed, ports released
```

An orphan CANCEL (one sipgo did not match to the server transaction) is
looked up by Call-ID **and From tag**; one whose From tag does not match the
INVITE's leaves the attempt in place, sends **zero** CANCELs upstream, and is
answered **481**.

### 9.9 Normal BYE teardown

```mermaid
sequenceDiagram
    participant P as Phone
    participant H as onInDialog goroutine
    participant FS as Switch

    P->>H: BYE (Route set from the double Record-Route)
    Note over H: directionFor: Call-ID + both tags name the dialog; its privateRemote wins over the hash
    H->>FS: BYE (no Record-Route, R-URI retargeted to the far Contact, 32s budget)
    FS-->>H: 200 OK
    H-->>P: 200 OK (relayed, our Via popped)
    H->>H: byeEndsDialog(200) -> d.end() (only the dialog the tags named)
    Note over H: sess.Stats() snapshotted, sess.Close(), ports released, DialogEnded/MediaEnded
```

On a carrier dialog the same flow applies with the hiding of §6 (the BYE
toward the carrier is hidden, `stampCarrier` marks the one toward the switch).
If the forward fails, FreeSBC makes one stateless re-send attempt and answers
**200** anyway; media is still released.


---

## 10. State ownership

| Entity | Owner | Created where | Transitions | Invariants | Who may mutate | Cleanup trigger | Concurrency protection |
|---|---|---|---|---|---|---|---|
| **edge binding** (`Binding`) | `Location` (`edge/location.go`) | `recordBinding` (`edge/register.go`) → `Location.Put` (`edge/location.go`) | active → refreshed (same token) / expired / removed | expiry always comes from the registrar's **response**; `Source` is the transport source, never the Contact host; ≤ 10 per AoR (`defaultMaxPerAOR`, `location.go`), ≤ 20000 total (`defaultMaxBindings`, `location.go`) | handler goroutines, the WS close hook, the prune ticker | un-REGISTER, `granted <= 0`, WebSocket close, expiry + the 30 s prune ticker (`Server.Run`, `edge.go`) | `Location.mu` (RWMutex) |
| **carrier registration** (`carrierBinding`) | `carrierRegTable` (`carrierreg.go`) | `registerToCarrier` (`carrierreg.go`) on a 2xx with a granted lifetime | live → refreshed (same deterministic token) / expired / removed | keyed by token = `carrierToken(node, Contact)`; holds the registering `edge.switch` node name and the switch's original Contact; separate from `Location`, so a client token never resolves a carrier token or the reverse; a lookup treats an expired entry as absent | `registerToCarrier`, the prune ticker | granted lifetime elapsed (30 s prune), a `200` to `Expires: 0`, a wildcard un-REGISTER (`removeNode`); lost on restart, rebuilt by the switch's next refresh under the same token | `carrierRegTable.mu` |
| **carrier directory** (`carrierSnapshot`) | `carrierDirectory` (`carrierdns.go`) | `newCarrierDirectory` in `edge.New`; refreshed by `Run`'s goroutine | resolved set replaced whole on each refresh; a failed refresh keeps the last good set; the carrier view replaced by a reload (`carrierDirectory.swap`, §6.4) | name → addresses (SRV or A/AAAA, `carrierDNSTTL` (`carrierdns.go`) 300 s, failed lookup retried after 10 s, 3 s per query) plus the carrier source prefixes; each snapshot embeds the view it resolves; read lock-free by every request | the refresh goroutine; `swap` from the config watcher | process exit | `atomic.Pointer[carrierSnapshot]` for readers; `carrierDirectory.mu` guards its cache and every store of the snapshot; `refresh` takes it only to read and to record an outcome (`apply`), never across a lookup, and only the refresh goroutine runs lookups, so `rand.Rand` is unshared |
| **edge dialog** (`*edge.dialog`) | `dialogTable` (`dialog.go`) | `dialogTable.begin` (`dialog.go`) with `(req, callerPlane, limit)`; a second early record with the same Call-ID and caller tag is refused (482, in `beginDialog`, `invite.go`) | `dialogEarly → dialogConfirmed → dialogEnded` (or early → ended) (`dialogState`, `dialog.go`) | matched on Call-ID + both tags; per-fork answers while early; **one media session per record**; `confirm` (before the 2xx is relayed) refuses without media; `end` removes exactly this record; a carrier dialog also records the carrier name (`dialog.setCarrier`, `dialog.go`) and its far-end address on the node's carrier port | any handler goroutine, via the table's methods; the Timer M hook | tag-matched BYE the far end did not refuse, media watchdog, `endUnlessUp`, `closeAll` | `dialogTable.mu` guards the map, the `closed` flag **and every mutable field of every dialog**; `confirm`/`end` drop the lock before metrics and `sess.Close()` |
| **edge inviteAttempt** | the dialog's `inFlight` slot | `d.track(...)` per attempt, **before** the INVITE is sent | tracked → `markSent` → overwritten by the next attempt → taken by `cancelSeries` or cleared by `untrack` | holds the request **as forwarded**, the **series** cancel, and `sent`/`cancelled`; a CANCEL finds the record by Call-ID + From tag; `cancelSeries` guarantees exactly one canceller and never lets a CANCEL overtake its INVITE | handler goroutines through `track`/`markSent`/`untrack`; the OnCancel hook and the backstop through `cancelSeries` | `defer d.untrack()` on handler return; `cancelSeries` on CANCEL or backstop | `dialogTable.mu` |
| **switch cooldown** | one `cooldownTable` (`cooldown.go`) on `Server`, which also holds the per-node REGISTER breaker `reg[name]` (closed ⇄ open ⇄ half-open probe) | `edge.New` | absent ⇄ `until[name]` | keyed by the node's `IP:port` name, never by anything a client supplies; all-cooling falls back to dialling everything; `switchCooldown` (`edge.go`) = 30 s | handler goroutines only | `Recover` on any final response; lazy expiry otherwise; `forget` when a retiring node is dropped (§7.6) | `cooldownTable.mu` |
| **media Session** | the dialog that allocated it | `media.AllocateAcross` (`media/session.go`) with `(pubPool, privPool, …)` | `sessAllocated` (`media/session.go`) → `sessRunning` → `sessClosed` | forward-only; `Start` starts the relay at most once; `Close` is idempotent and safe from any goroutine; an unstarted session has **no watchdog** | `SetRemote`, `SetExpectedRemote`, `SetSignallingSource`, `Relatch` from the signalling goroutine; `Close` from anywhere | `dialog.end()`, the watchdog, `recoverRelayPanic` | `state atomic.Int32` (CAS/Swap), `lastRx [2]atomic.Int64` (one per sending side), per-latch `mu` |
| **port allocation** | `PlanePool.inUse` (`media/portpool.go`) | `allocatePair` / `allocateSingle` | reserved → released | RTP even, RTCP = RTP+1; a muxed WebRTC socket still reserves the odd port; a partial `AllocateAcross` releases side A; the public and private pools share the `rtp` range; in the two-address layout they bind different IPs and never collide, in the single-IP layout they share one address and learn of each other's ports through EADDRINUSE; the pair holding a SIP socket is excluded from each pool at construction (`NewPlanePool`) | the pool only | `Session.Close`, `WebRTCSession.Close`, `WebRTCLeg.Close`, the `AllocateAcross` failure path | `PlanePool.mu`, held only to reserve a candidate; binds run outside it |
| **SRTP context** | one direction of one browser leg | `newSRTPContextFromKeys` (`media/srtp.go`) after the DTLS handshake (`WebRTCLeg.deriveSRTP`, `webrtcleg.go`) | installed once → dropped with the leg | keys come only from DTLS-SRTP key export and are never copied across legs; replay windows 64 (SRTP) / 128 (SRTCP) per context | the leg's `deriveSRTP`, exactly once | dropped with the leg | `SRTPContext.mu` serialising pion's lockless context; the leg holds the pair under `WebRTCLeg.mu` |
| **WebRTC leg** | `WebRTCSession` (which closes it) | `NewWebRTCLeg` in `allocateWebRTC` (`edge/media.go`) or (offerer leg) `allocateOfferedWebRTC` (`edge/media.go`) | `legAllocated → legEstablishing → legEstablished \| legFailed → legClosed` | forward-only, `legClosed` terminal; first error wins; keys set exactly once — no re-keying, no ICE restart; the Failed handler fires once, and only on an established leg | `setState`/`set` and the ICE-failure fields under `mu` (`onICEStateChange`, `setICEFailedHandler`, `reportICEFailed`) | `Close` from `WebRTCSession.Close`, the failure path in `Start`, a fingerprint mismatch, or an established leg's ICE Failed (`CloseICEFailed` through `WebRTCSession.closeWith`) | `WebRTCLeg.mu` for agent/mux/demux/contexts/state/ICE-failure callback; `readyOnce`; handles snapshotted under the lock and closed outside it; the ICE callback closes with `agent.Close`, never `GracefulClose` |
| **shield ban entry** | `banList` (`shield/banlist.go`), three per `Shield`: `Shield.bans` (`shield/shield.go`) (bucketKey: IPv4 address or IPv6 /64, every transport), `Shield.socketBans` (`shield/shield.go`) (UDP IP:port) and `Shield.udpBans` (`shield/shield.go`) (bucketKey, UDP only) | `ban(key, dur, reason)` from `CheckScanner`'s scanner branch (`bans`, or `socketBans` for a UDP verdict), and from `Shield.Strike` and `Shield.StrikeOn` (`shield/offenders.go`), which ban into `bans` or, for a UDP strike, `udpBans` with reason `register`, `admission` or `malformed` | absent → banned (extendable) → expired (lazy) → removed | hard cap **65536** per table (`banCap`) with an overflow counter; a socket ban lasts at most 1 min (`socketBanMax`); carrier sources are never scanner-banned or struck | `ban`, `banned` (lazy delete), `prune` | lazy expiry on lookup, the 1-minute prune tick, or process exit | `banList.mu` |
| **rate-limit bucket** | the one `rateLimiter` per `Shield` | first `allow` or `take` for that key (source IP and class, or a vouched socket's floor) | fresh (full) → drained → refilled | capacity equals rate; a fresh bucket starts full; parameters (`rate_limit` for ordinary sources, `carrier_rate_limit` for carrier sources) are passed per call so a reload applies immediately; a datagram flood cannot drain the stream-class bucket, and a vouched socket has its own floor bucket (§14.1) | `allow`, `take`, `prune` | `prune` drops a bucket once it has been idle for its own refill interval (so it is full); at **65536** buckets (`bucketCap`) the least recently used is evicted; the global bucket is never pruned | `rateLimiter.mu` |
| **config snapshot** | `config.Store` (`config/store.go`) | `config.LoadSnapshot` → `NewFileStore` / `Replace` | published → superseded | a published `*Config` is **never mutated**; the compiled switch list, carrier list and source prefixes are populated by `validate` before publication | only `Replace` | garbage collection once no goroutine holds a reference | `atomic.Pointer[Config]` for the snapshot |

---

## 11. Concurrency model

### 11.1 Ownership rules that hold by discipline, not by type

- **The edge topology is immutable after `New` builds it**, except its public
  side set. `buildTopology` (`edge/topology.go`) runs in `edge.New`, before
  any goroutine that can read it exists; that ordering is the happens-before
  edge that lets it be read without a lock for the rest of the process's
  life. The public side set is an `atomic.Pointer` to a map that a reload
  replaces with a grown copy and never writes in place (§7.2). The switch
  pool is likewise replaced whole, never written in place (§7.6).
- **`edge.Server.srv` and `client` are written in `Run` without
  synchronisation**, safe under the "no handler runs before `ln.Serve`"
  argument; the tests use the `Server.ready` channel (`edge.go`) as the
  happens-before edge. `Server.shield` is assigned in `Run` under
  `shieldMu`, because the admin API reads it (`ShieldStats`) from another
  goroutine.
- **Edge handlers return after the final response.** The dialog and its media
  then belong to `dialogTable`, not to a goroutine.
- **Single-use sipgo objects**: a `ClientTransaction` is `Terminate`d after
  each attempt.
- **`internal/sip` and `internal/sip/sdp` contain no mutexes, atomics,
  channels, goroutines or timers.** They are pure functions over messages
  and bodies.

### 11.2 Mutexes

| Lock | Guards |
|---|---|
| `edge.Location.mu` (RWMutex) | `byToken`, `byAOR`, `bySource`, and every binding they point to |
| `edge.carrierRegTable.mu` | `byToken`, the carrier registrations |
| `edge.carrierDirectory.mu` | the resolver cache and its `rand.Rand`, serialising a refresh's outcomes with a reload's `swap` |
| `edge.dialogTable.mu` | `byCallID`, `sessions` (the session-slot count behind `shield.max_sessions`) **and every mutable field of every dialog** |
| `edge.subTable.mu` | `byCallID`, `byToken`, the count, and every field of every subscription record. A leaf lock: only the atomic gauge is touched under it. `Location` runs its removal hook after releasing `Location.mu`, so `Location.mu` is never held when this lock is taken |
| `edge.subCapWarner.mu` | the last WARN time per subscription-cap scope |
| `edge.capWarner.mu` | the last WARN time per session-cap / invite-rate reject reason (`invite.go`) |
| `shield.Limiter` (`rateLimiter.mu`) | the global new-INVITE token bucket |
| `edge.cooldownTable.mu` | the `until` map |
| `edge.Server.earlyMu` | `early`, the per-source count of unanswered INVITEs holding media (`admitEarly`) |
| `edge.Server.shieldMu` (RWMutex) | the assignment of `shield` in `Run` against `ShieldStats` |
| `edge.tlsHolder.mu` | first-load serialisation, listener user list, cached disk-check state and last Warn error (`tlsholder.go`); TLS handshakes read `tlsHolder.snap` without locking |
| `edge.Server.poolMu` | the replacement of the switch pool by a reload (`swapSwitches`) against the retiring sweep (`sweepRetiring`); readers load `pool` without it |
| `edge.mediaSession.mu` | the negotiated codecs and the media address each side was last pointed at |
| `edge.warnOnce.mu`, `edge.enumLimiter.mu` | the admission-drop WARN set and the REGISTER enumeration LRU (`admission.go`) |
| `edge.Metrics.carrierRegsMu` | the per-carrier registration gauge map |
| `media.PlanePool.mu` | `inUse` and `released` (the quarantine stamps); held to reserve a candidate, never across a bind |
| `media.latch.mu` (×4 per session) | mode, expected, signalled, sigSource, dst, remote, rank, learnedAt, lastSeen, exactLost, pinSeed and the probation candidate `cand`. An RTCP latch takes its side's RTP latch's mu while holding its own (`latch.besideRTP`, for an unvouched RTCP source only); an RTP latch never takes its RTCP latch's, so the order is fixed |
| `media.SRTPContext.mu` | pion's lockless `*srtp.Context` |
| `media.WebRTCLeg.mu` | agent, mux, demux, SRTP contexts, peer-cert getter, ICE-failure state/handler, err, state |
| `shield.banList.mu` ×2, `shield.rateLimiter.mu`, `Shield.rlMu` | the IP and UDP-socket ban tables, the limiter's buckets and global bucket, and the cached rate-limit and strike-threshold parses |
| `shield.offenderTable.mu` | the per-source strike counters (`offenders.go`); released before a ban is recorded |
| `edge.regGuard.mu` | the REGISTER credential guard's per-source records (`regguard.go`); a leaf lock, taken from the read filter and `pumpRegister` |
| `admin.authLimiter.mu` | the per-source auth-failure window, including reservations |
| `admin.verifiedCreds.mu` | the verified-credential digests |

### 11.3 Atomics, channels, CAS

- `media.Session.state` and `WebRTCSession.state` are `atomic.Int32`. One
  `CompareAndSwap` in `Start` makes the relay start exactly once; one `Swap`
  in `Close` makes teardown idempotent. This is the state machine, not a
  `sync.Once` per caller.
- `lastRx [2]atomic.Int64` (one per sending side) is the only channel between
  the relay loops and the watchdog.
- `done` channels (`Session`, `WebRTCSession`) are closed exactly once by
  `Close` and are both the watchdog's exit signal and the signalling plane's
  teardown notification.
- `WebRTCLeg.ready` is closed once — by `Start`'s success path or by
  `Close` — and its close is the happens-before edge that makes `err`
  visible. `Err()` blocks on it unconditionally.
- `WebRTCLeg.verified atomic.Bool`: set only once the peer certificate
  matched the signalled fingerprint; the relay refuses media for a leg
  without it.
- `edge.carrierDirectory.snap atomic.Pointer[carrierSnapshot]`: the carrier
  view with its resolved set and source prefixes, replaced whole by the
  refresh goroutine and by a reload's `swap`, and read lock-free by the read
  path and every handler.
- `edge.Server.rtpTimeout`, `iceDisconnectedTimeout` and `iceFailedTimeout` are
  `atomic.Int64`: constants in production (5 minutes, 10 s and 25 s), shortened
  only by tests through unexported setters; `inviteBackstop` is the same shape.
- `config.Store.p atomic.Pointer[Config]` — `Current()` is lock-free.
- `edge.Metrics` counts requests in a fixed array of `atomic.Uint64`
  (known method × known transport, each with an `OTHER` slot), responses and
  carrier requests in `sync.Map`s of `*atomic.Uint64` (keyed by status class,
  and by carrier/direction/method), and keeps its gauges in `atomic.Int64`.
- `shield.Shield` drop counters are `atomic.Int64`; `banList.overflow` is an
  `atomic.Int64`.
- `edge.tlsHolder.snap atomic.Pointer[tlsSnapshot]`: the served top-level
  `*tls.Certificate` and its load time (`tlsholder.go`), read lock-free by
  `tlsHolder.getCertificate` on every TLS handshake and swapped by
  `tlsHolder.check` when the full chain on disk changes.
- Long-lived goroutines in the edge plane: the registration/carrier-table prune
  ticker (30 s), the carrier directory refresh loop, and the 10-minute TLS
  certificate check loop when `tls:` is set (all started in `Run`, exiting
  on `listenCtx`), one media watcher per confirmed dialog (exits on the
  session's `Done`), and the shield's 1-minute prune loop.

Every sipgo response-pump loop in the edge plane contains the same note:
sipgo never closes the response channel, so the `!ok` arm is unreachable; the
loop sets `responses = nil` so a permanently-ready closed channel cannot
spin.

### 11.4 Blocking shape

- **Edge handlers do not block for the call's duration.** Each INVITE
  handler returns once a final response is relayed; the dialog and its media
  are then owned by the table and reclaimed through `dialog.end()` — by a
  tag-matched BYE, by the per-dialog media watcher goroutine, or at
  shutdown by `byeOnShutdown` and `closeAll`. This holds for carrier calls and client calls alike.
- **A pre-answer INVITE handler holds one goroutine, a dialog record and a
  media session** until a final response, a CANCEL or the 5-minute backstop
  (`inviteTimeout`, `invite.go`).
- **Each INVITE leaves one ACK drainer goroutine** (`drainAcks`, `edge.go`)
  that outlives the handler: after a 2xx it ends at `ack2xxDrainWait` (8 s),
  otherwise when sipgo's server transaction does (Timer H or I, 32 s at
  most).
- **Carrier DNS never blocks a request.** Lookups run in the refresh
  goroutine under a 3 s per-query timeout; handlers read the published
  snapshot.

### 11.5 Panic containment

| Umbrella | Scope |
|---|---|
| `Server.guard` (`edge.go`) | every registered edge handler; logs, counts, and answers 500 unless a final already went out |
| `media.recoverRelayPanic` (`media/relay.go`) | every relay goroutine; closes **that session only** |
| `Server.recoverMW` (`admin/server.go`) | every HTTP handler; logs the panic with its stack, answers 500 with no stack in the body, and re-panics `http.ErrAbortHandler` per the stdlib convention |
| `config.unmarshalStrict` (`config/loader.go`) | the go-yaml decoder inside `Parse`; a decoder panic becomes a parse error |
| `config.noPanic` (`config/reload.go`) | each hot reload in `Watch`: a panic in the parser (`LoadSnapshot`, `config/loader.go`) or the pre-publish hook is a failed reload and the previous snapshot stays; one in the hook's `apply`, after publishing, is recorded as a failed reload and the watcher goes on |

---

## 12. Networking and deployment topology

### 12.1 Bind vs advertised addresses

The topology is two addresses, each written once (`docs/config.md`). They may be one address, `private.ip` equal to `public.bind`, behind a 1:1 NAT: `config.Config.SharedSocket`, `validateSharedSocket` (`validate.go`) and `Server.shared` (`edge.go`) define that single-IP layout. Both sides then use one UDP socket, the two media pools bind the same address over the one `rtp` range (a call takes two pairs, so `sessionLimit` counts half the range), and `Listeners`, `ListenerInfos` and `PortStats` describe one socket.

- **Public side.** Every public socket binds `public.bind` (default
  `public.ip`; it differs only behind 1:1 NAT, where `public.ip` is not a
  local address). Listeners are `udp`, `tcp`, `tls`, `ws` and `wss` on the ports of
  `edge.listen` (see `Server.publicListeners`, `edge.go`). Everything advertised to phones,
  browsers and carriers (Via, Contact, Record-Route, SDP `c=`) names
  `public.ip` and, for signaling, the listener's advertised port:
  `edge.advertise.<transport>` when set (a NAT that translates the port,
  issue #164), else the port it bound (`Config.AdvertisedPort`). A carrier
  REGISTER's rewritten Contact uses it too. `isSelf`, `isSelfVia` and
  `isPublicURI` match a public side on that advertised pair only: it is the
  only one FreeSBC writes, and `public.ip` with the listen port belongs to
  the router behind NAT. Media gets no offset: SDP names the real `rtp`
  ports, so the range must be forwarded 1:1.
- **Private side.** One fixed UDP socket, `private.ip:5060`
  (`config.PrivateSIPPort`), is both the bind and the advertised address.
  Via, Contact and Record-Route toward the switch name it
  (`buildTopology`, `topology.go`). Private media binds `private.ip` and advertises it.
  When `private.ip` equals `public.bind` (single-IP layout) it is instead the
  public udp listener, `private.ip:<edge.listen.udp>` (`Config.PrivateAddr`). The sides are still told apart in
  every comparison that matters, because the advertised IPs differ on the
  same port: `isSelf`, `isSelfVia`, `sideMatches` (`isPrivateURI`,
  `isPublicURI`), `isSwitchHost` and the Record-Route pair name `private.ip`
  toward the switch and `public.ip` toward everyone else.
- **Startup checks.** `run` fails if `public.bind` or `private.ip` is not
  assigned to a local interface (`CheckLocalAddr`, `edge.go`;
  `localInterface`, `edge.go`, also accepts an IPv4 loopback address the
  kernel binds, any 127/8 address on Linux, an aliased one on macOS), because
  a bind to anything else fails late and an address that is not ours would be
  advertised to peers that can never reach it. Plain `check` opens and binds
  nothing; `check --deploy --local-addresses` runs the same address check.
- **Media.** Two `PlanePool`s share the one `rtp` range: public bound to
  `public.bind`, private bound to `private.ip` (`newMediaPools`, `mediapool.go`). Each
  bind IP has its own port namespace, so they never hand out the same
  socket. With `private.ip` equal to `public.bind` they are one namespace: a
  bind that fails because the other pool holds the port releases the
  reservation and the sweep moves on, so a call takes two distinct pairs and
  the range anchors half as many calls (`sessionLimit` halves). Addresses and range come from the startup snapshot, so `rtp`,
  `public` and `private` are restart-only.
- **Carriers.** `edge.carriers` names are resolved on the public side only
  (§6). The switch is reached by literal IP only; the edge does no DNS on the
  private side.

### 12.2 NAT assumptions

- **Media**: symmetric RTP with first-packet latching. The SDP address seeds
  a provisional destination so media flows immediately; the first accepted
  packet's real source address and port then fix the destination. In strict
  mode the source IP must match the signalled one but the **port may
  differ**, which is exactly the NAT port-rewrite case. The public edge leg
  is `loose` because a phone behind a hard NAT cannot be trusted to signal
  the source its RTP comes from; a source that neither SDP nor the phone's
  SIP source IP vouches for latches only after `LatchProbation` packets of one
  stream, and is only a fallback that the phone's own first packet displaces
  (§8.4).
- **Signalling**: the edge plane adds `received=` when the top Via's host
  differs from the real source, and fills `rport=` **only when the client
  asked for it**. All responses are sent to the request's transport source
  (RFC 3581), which is what keeps a NAT pinhole usable. `rport` is requested
  on our own Via on UDP only.
- **Bindings** record the transport source address of the REGISTER — the far
  side of the client's NAT pinhole for UDP, and the pooled connection key for
  WS/WSS.
- **Carriers** are assumed to be on the public internet and not behind a NAT
  that rewrites their source: inbound carrier requests are recognised by
  source address (§6). A carrier-registration Contact names `public.ip` and
  the public UDP port, which must be reachable from the carrier.
- **No TURN and no full ICE.** The WebRTC leg is ICE-lite with a single host
  candidate, so FreeSBC must have a publicly reachable media address
  (`public.ip`). That one candidate pins only FreeSBC's own side: pion
  still answers connectivity checks from any source that holds the pwd or
  replays a captured check, and accepts peer-reflexive remote candidates,
  so the browser-side media address is whichever pair gets nominated — the
  address the SIP came from fixes nothing there (§8.7).

### 12.3 Firewall and port-range assumptions

- Open on the public address: the `edge.listen` ports (UDP for `udp`, TCP for
  `ws`/`wss`), or their `edge.advertise` ports forwarded to them, and the
  `rtp` range with unchanged numbers. Nothing checks reachability; validation
  checks only range sanity (`≥ 1024`, `min < max`, at least one RTP/RTCP
  pair).
- Open on the private LAN: `private.ip:5060` toward the switch, the `rtp`
  range on `private.ip`, and from FreeSBC to each node's `edge.switch` port
  and its carrier port (`edge.switch_carrier_port`, default the node's
  `edge.switch` port).
- Sizing is one RTP/RTCP pair (2 ports) per call leg: an edge call takes one
  pair from the public pool and one from the private pool.
  `freesbc_media_ports_in_use` and `_total` count **pairs**, summed over the
  two pools, and nothing sizes a pool for you.
- SIP over UDP is sent above the RFC 3261 §18.1.1 guidance: the process-wide
  `sip.UDPMTUSize` is raised to **8 KiB** (`raiseUDPSendLimit`, `edge.go`),
  relying on IP fragmentation to survive the path. A
  realistic switch INVITE plus proxy headers clears 1300 bytes, and the RFC's
  remedy — switch to TCP — is unavailable when both ends are UDP.

### 12.4 No kernel firewall integration

FreeSBC manages no kernel firewall state. Every ban lives in the shield's
in-memory table (§14.1). A deployment that wants kernel-level drops puts its
own firewall in front of FreeSBC.

### 12.5 TLS

| Surface | Certificate | Minimum version | Client auth |
|---|---|---|---|
| Edge `tls` and `wss` listeners | top-level `tls.cert`/`tls.key`, loaded on first use into the shared `tlsHolder` (`Server.UseTLS`, `edge.go`; `tlsholder.go`) and served through `tls.Config.GetCertificate` (with `Certificates` left empty so clients without SNI also see rotations); `check` requires `tls` whenever `edge.listen.tls` or `edge.listen.wss` is set | TLS 1.2 | — |
| Admin HTTPS | the same shared `tlsHolder` through `Deps.UseTLS` (`Server.Run`, `admin/server.go`, with `Certificates` empty), served only when `admin.allow_remote` is set (`Server.useTLS`, `admin/server.go`); a loopback admin serves plain HTTP | TLS 1.2 | — |
| WebRTC DTLS | one per-process self-signed ECDSA P-256 certificate (CN "FreeSBC", 1-year validity, `generateDTLSIdentity`, `media/dtlscert.go`), created when `edge.listen.ws` or `wss` is set | — | `RequireAnyClientCert` (in `WebRTCLeg.establish`, `webrtcleg.go`), so there is always something to fingerprint |

The DTLS certificate is never verified as a chain: the browser's identity
is its `a=fingerprint`, checked inside the handshake (§8.7). A missing or
unreadable `tls` file is a startup error of `run`, not a fallback to a
self-signed certificate.

**No certificate file is watched.** The top-level `tls` files are polled every
10 minutes (`tlsCheckInterval`, `tlsHolder.run`, `tlsholder.go`) by the edge
(whether or not `admin:` is configured, and also when remote admin HTTPS is the
only TLS user): `tlsHolder.check` reloads the pair with `LoadTLSPair`
(`tlsfiles.go`) and atomically swaps `tlsHolder.snap` when the full DER chain
differs, leaving open connections untouched and keeping the previous certificate
on any load error. The `tls.cert` and `tls.key` paths themselves remain
restart-only (`boot.TLS`). A carrier's TLS config is built through
`carrierTLSConfig` with the carrier view (`newCarrierView`, `carrierdns.go`): in
`edge.New`, and again in each reload that changes `edge.carriers` or
`edge.carrier_sources` (§6.4); carrier and HEP TLS files are not polled. No
revocation is consulted anywhere: Go checks no CRL or OCSP responder and
there is no key for one (`carrierTLSConfig`, `edge/carrierconn.go`;
`hep.TLSConfig`, `hep/sender.go`). A revoked carrier certificate stays
trusted until it expires or its issuer is removed from trust (`ca_file` or
the system roots). Editing a `ca_file` PEM does not itself trigger a
configuration reload, and on Linux Go loads the system roots once per
process, so a roots change takes effect only at the next `run`.

### 12.6 What the code enforces vs what deployment must guarantee

| Assumption | Status |
|---|---|
| `public.ip` is the address phones, browsers and carriers reach; `public.bind` and `private.ip` are local addresses | **Enforced at `run`** (`CheckLocalAddr`, `edge.go`; a loopback address passes when the kernel binds it: any 127/8 address on Linux, an `ifconfig lo0 alias` on macOS); validation requires specific IPs (no wildcard) and `private.ip` ≠ `public.bind`, except in the single-IP layout (`public.ip` ≠ `public.bind`, private shared address, `edge.listen.udp` set on any port and not translated, private switch, no carrier source over a switch address) |
| Only the switch speaks on the private socket | **Enforced by the read filter**; in the single-IP layout the shared socket instead treats an `edge.switch` source IP as the switch and every other source as public: the private UDP socket admits only switch node IPs (`edge.switch`, or a node a reload removed until it is dropped, §7.6) and stamps the arrival marker; a datagram from any other source is dropped before parsing (`Server.readFilter`, `edge.go`). A LAN host that is itself a node address is trusted |
| The private LAN between FreeSBC and the switch is trusted | **Assumed.** SIP to the switch is plain UDP and carries per-call Via/Contact data |
| Every inbound carrier's signalling IPs are an `edge.carriers` address (literal IP or resolved DNS name) or listed in `edge.carrier_sources` | **Assumed.** An INVITE from any other unregistered public source is dropped silently (§7.5); `edge.carrier_sources` has a width cap (no wider than IPv4 /8 or IPv6 /32) |
| A carrier name's DNS answer is honest | **Assumed**, within a clamp. The resolved addresses become carrier sources and send targets; there is no DNSSEC. **Enforced:** an answer cannot name loopback, link-local, multicast, unspecified, FreeSBC's own addresses or a switch node's IP, nor a private or CGNAT address unless `public.ip` is itself private (`carrierAddrPolicy`, `edge/carrierclamp.go`, §6.4). Any other public address in the answer is trusted |
| A public phone or browser calls from the transport address it registered from | **Assumed** (true for a phone that keeps its NAT pinhole with its own REGISTER refreshes, and for sip.js, which keeps one WebSocket). A client whose source changed since its last REGISTER is refused silently until it re-registers |
| The switch never identifies or trusts a request by FreeSBC's IP on its client port | **Not enforceable by FreeSBC.** Client calls also arrive from `private.ip`; trusting that address on the client port lets them skip digest authentication. Identify carriers by `X-FreeSBC-Carrier`, the registration line or the DID |
| Only the carrier port may skip authentication, and only for `private.ip` | **Assumed.** FreeSBC delivers only requests admitted from a carrier source to `edge.switch_carrier_port`, never client traffic; the switch or a host firewall must stop any other LAN host from reaching that port |
| The switch addresses each carrier exactly as the `edge.carriers` entry reads, through FreeSBC as outbound proxy | **Enforced for requests that reach the private socket**: a request whose Request-URI is neither a live client token nor an `edge.carriers` entry gets 404, so FreeSBC is not an open relay |
| `admin.listen` binds loopback | **Enforced**, opt out with `admin.allow_remote: true` (which requires `tls`) |
| The process runs non-root with CAP_NET_BIND_SERVICE if a listen port is below 1024 | **Shipped, not enforced**: the linux release tarball carries `packaging/freesbc.service` (`User=freesbc`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, hardening); a hand-run process is unrestricted |
| Config file mode 0600 | **Not enforced**; FreeSBC only reads the file. The service setup in `docs/install.md` uses `root:freesbc` mode 0640, so the service cannot rewrite its own config |
| A single routable media address (no TURN) | **Assumed** |
| A peer's SDP cannot point FreeSBC's public media socket at the private LAN or a third party before it sends | **Enforced** on the public plane (§8.4): a registered client's early media goes to its signalling IP at its SDP port (`latch.seed`, `media/session.go`); a carrier's SDP address is refused when it is private, CGNAT or FreeSBC's own (`publicDestPolicy`, `edge/mediapool.go`), unless `public.ip` is itself private (a lab) |
| Public and private media pools do not collide | **Enforced by construction**: different bind IPs |
| Switch nodes are UDP at literal IPs | **Enforced** by validation (`check` and `run`) and at topology build |
| Switch pool members share one registration database, and a carrier registration and its calls stay on the registering node | **Assumed** for client registrations: after a failover the new node re-challenges and the phone's answer is valid there too (one extra round trip), and the pool is rendezvous-hashed, so changing the node set, which a reload does at once (§7.6), moves only the users of the nodes that changed (and a cooldown moves only the cooled node's users). **Enforced** for carrier registrations: a request with a live token goes to the registering node only, while that node is in `edge.switch` |
| RTP/RTCP ranges reachable end to end | **Assumed** |
| IP fragmentation survives the path | **Assumed** |
| Edge stream listeners (tcp, tls, ws, wss) are resource-capped | **Enforced** by constants: connection caps per source and in all, handshake, message and idle timeouts (§7.1a). The process file-descriptor limit is **assumed** to exceed the 10000-connection cap plus the RTP ports |
| Changing a restart-only setting needs a restart | **Warned**: a reload that changes any restart-only key is still published, with a warning listing the keys (`config.RestartOnlyChanges`); the running edge keeps its startup values |

---

## 13. Observability

### 13.1 Prometheus metrics

All metrics live on a **private** registry built lazily on the first
`/metrics` scrape (`Server.registry`, `internal/admin/metrics.go`, a `sync.Once`), containing the Go
collector, the process collector (`collectors.NewProcessCollector`; the
`process_*` series other than `process_start_time_seconds` exist on Linux only)
plus one `collector` that samples `admin.Deps` on every scrape — no
duplicated state. `Describe` advertises every descriptor of the freesbc collector; the whole edge
block is skipped at `Collect` time when `Deps.Proxy` is nil (it is never nil in
a running process).

Labels are deliberately bounded sets: "a Call-ID label here would create a
permanent series per call."

| Metric | Type | Labels | Fed by |
|---|---|---|---|
| `freesbc_active_calls` | Gauge | — | edge `ActiveCalls()`: confirmed dialogs |
| `freesbc_media_ports_in_use` | Gauge | — | RTP/RTCP pairs in use, the public and private pools' `Stats()` summed (`Server.PortStats`, `edge.go`) |
| `freesbc_media_ports_total` | Gauge | — | the same pools, summed capacity in pairs |
| `freesbc_shield_drops_total` | Counter | `reason` ∈ {`banned`, `scanner`, `rate`} | the edge shield's drop counters (`Server.ShieldStats`, `edge.go`) |
| `freesbc_build_info` | Gauge (always 1) | `version` | `Deps.Version` |
| `freesbc_admin_health_status` | Gauge | — | overall health from `/api/health` (§13.6): 0 ok, 1 degraded, 2 critical; evaluating it on a scrape also feeds the history; absent when admin is not running |
| `freesbc_active_registrations` | Gauge | — | edge `Location.Count()`, stored on every binding change and prune |
| `freesbc_admin_auth_failures_total` | Counter | `reason` ∈ {`bad_credentials`, `rate_limited`} | admin `requireAuth` (§13.5): a credential that did not verify, a request answered 429 by the limiter; every reason is always exported |
| `freesbc_edge_subscriptions` | Gauge | — | edge `subTable.total`: SUBSCRIBE dialog records, pending or active (`Metrics.SetSubscriptions`, `edge/metrics.go`; read through `Snapshot.ActiveSubscriptions` (`edge/metrics.go`) from `Metrics.Snapshot`, `edge/metrics.go`, which `adminDeps` (`internal/app/app.go`) copies into `ProxyStats.ActiveSubscriptions`, `internal/admin/server.go`; the collector is `newCollector`, `internal/admin/metrics.go`) |
| `freesbc_active_sip_dialogs` | Gauge | — | edge dialogs started and not yet ended |
| `freesbc_edge_sessions` | Gauge | — | edge `dialogTable.sessions`: calls holding a session slot, ringing or up; the number `shield.max_sessions` caps (`Metrics.SetSessions`) |
| `freesbc_tls_cert_expiry_timestamp_seconds` | Gauge | `path` (the `tls.cert` file) | not-after of the served top-level `tls` leaf, Unix seconds (updates on reload); absent when no listener loaded it (`collector.Collect`, `Server.tlsRecord`) |
| `freesbc_tls_cert_disk_differs` | Gauge | none | 1 when the cert file on disk holds a different certificate chain than the one being served and the pair could not be loaded, else 0 (including after a successful reload, or when the cert file cannot be read or parsed); read from the cached outcome of the edge's 10-minute check, never from the file; absent when no leaf is loaded (`Server.tlsRecord`, `Deps.TLSCert`) |
| `freesbc_config_restart_required` | Gauge | — | restart-only keys changed on disk and not applied until restart (`len(Deps.Reload().RestartRequired)`, §4.4); exported only when `Deps.Reload` is wired |
| `freesbc_config_reload_failed` | Gauge | — | 1 while the last config reload failed and the previous config is still active, else 0 (`Deps.Reload().LastError`) |
| `freesbc_edge_draining` | Gauge | — | 1 while the edge is in drain mode, else 0 (`Metrics.SetDraining`, read through `Snapshot().Draining`; `admin.ProxyStats.Draining`) |
| `freesbc_active_media_sessions` | Gauge | — | edge |
| `freesbc_active_webrtc_sessions` | Gauge | — | edge |
| `freesbc_registration_total` | Counter | — | edge `recordBinding` success |
| `freesbc_registration_failure_total` | Counter | — | edge: series exhaustion, a rejected registration, and a full binding table |
| `freesbc_sip_requests_total` | Counter | `method` (one of the 14 methods sipgo names, else `OTHER`), `transport` (`UDP`/`TCP`/`TLS`/`WS`/`WSS`, else `OTHER`) | edge `Server.guard` (`edge.go`), for every request the shield admits |
| `freesbc_sip_responses_total` | Counter | `class` (`1xx`…`6xx`) | every response the edge sends or relays |
| `freesbc_rtp_packets_rx_total` / `_tx_total` | Counter | — | edge: finished sessions folded in at `dialog.end` (`dialog.go`; `Metrics.MediaEnded` in `edge/metrics.go`) plus every live session's own atomic counters sampled at scrape time (`Metrics.rtpTotals`). `Metrics.mediaMu` makes "leave the live set, fold the final counters into the finished total" one step against a scrape, so a session is never counted twice and the series never goes backwards; no per-packet cost |
| `freesbc_rtp_packets_rejected_total` | Counter | `plane` (`public`: media side A, `private`: side B; both exported from zero) | RTP packets the media latch refused, finished plus live sessions exactly as the rx/tx totals (`Metrics.MediaEnded`, `Metrics.rtpTotals`, `edge/metrics.go`). RTCP refusals are in the per-call `RTCPRejected` only. A rate that tracks the packet rate while rx stands still is a latch refusing a live stream in [troubleshooting](troubleshooting.md#rtp-silence-reasonrtp_silence) |
| `freesbc_rtp_bytes_rx_total` / `_tx_total` | Counter | — | the same as the packets series |
| `freesbc_udp_receive_buffer_errors_total` / `freesbc_udp_in_errors_total` | Counter | — | Linux only: the kernel's `RcvbufErrors` and `InErrors` from the `Udp:` lines of `/proc/net/snmp` plus `Udp6RcvbufErrors` and `Udp6InErrors` from `/proc/net/snmp6`, IPv4 + IPv6 summed, read at scrape time (`readUDPStats`, `udpstats.go`, called from `collector.Collect`, `admin/metrics.go`). The kernel keeps them per network namespace, so they cover every UDP socket in it, not only FreeSBC's, and `InErrors` already includes `RcvbufErrors`. A datagram dropped on a full receive buffer never reaches `freesbc_rtp_packets_rx_total`, so rx/tx 1.0 does not exclude kernel loss; these series do. An absent `snmp6` (IPv6 disabled) leaves IPv4 alone; an unreadable or unparsable `/proc/net/snmp`, or any other OS, exports neither series (no error metric, no log) |
| `freesbc_udp_socket_drops_total` / `freesbc_udp_socket_rx_queue_bytes` | Counter / Gauge | `socket` (`public`, `private`, `shared`) | Linux only, per socket where the series above are per namespace: the `drops` (last) and `rx_queue` columns of `/proc/self/net/udp` and `udp6` for the edge's UDP SIP sockets, read at scrape time (`collector.collectUDPSockets`, `admin/metrics.go`; `readUDPSockets`, `udpstats.go`). The addresses come from `Deps.ListenerInfos` (transport `udp`: `public.bind` with the `edge.listen.udp` port, and the private socket, or the one `shared` socket in the single-IP layout), so `admin` never imports `edge`. `parseProcNetAddr` (`udpstats.go`) decodes the kernel's hex address words in host byte order and unmaps an IPv4-mapped `udp6` row; sockets on one address are summed. `drops` is the socket's `sk_drops`: mostly a full receive buffer, also checksum and socket-filter drops. A socket in neither table, an unreadable table, or any other OS exports nothing for it. `rx_queue` is the backlog at the instant of the scrape, not a peak |
| `freesbc_media_port_allocation_failure_total` | Counter | — | edge `Server.rejectMedia` (`invite.go`) on `ErrPortsExhausted` |
| `freesbc_webrtc_ice_failure_total` | Counter | — | edge `WebRTCFailure`: every establishment failure that is not a DTLS one (`ErrICEFailed`, `ErrWebRTCNotReady`, a leg closed before it established); an established leg's later ICE Failed is counted as `freesbc_edge_calls_ended_total{reason="ice_failed"}` instead |
| `freesbc_webrtc_dtls_failure_total` | Counter | — | edge, `ErrDTLSHandshake` and `ErrFingerprintMismatch` |
| `freesbc_sip_handler_panics_total` | Counter | — | edge `guard`, one per recovered handler panic |
| `freesbc_sip_parse_failures_total` | Counter | `transport` ∈ {`UDP`, `TCP`, `TLS`, `WS`, `WSS`, `OTHER`} | edge `sipgoHandler` (`sipgolog.go`), one per read sipgo's parser rejected; every transport is always exported |
| `freesbc_sip_upgrade_failures_total` | Counter | `transport` ∈ {`UDP`, `TCP`, `TLS`, `WS`, `WSS`, `OTHER`} | edge `sipgoHandler` (`sipgolog.go`), one per ws/wss connection sipgo closed because its request was not a WebSocket upgrade; every transport is always exported |
| `freesbc_sip_peer_errors_total` | Counter | `kind` ∈ {`stream_read`, `keepalive_pong`, `request_tx`, `stateless_400`, `response_tx`} | edge `sipgoHandler` (`sipgolog.go`), one per sipgo transport or transaction Error record triggered by a remote peer and rewritten to Debug; every kind is always exported |
| `freesbc_edge_stream_connections` | Gauge | `transport` ∈ {`tcp`, `tls`, `ws`, `wss`} | open public stream connections, moved by `streamConn` open and close (§7.1a); every transport is always exported |
| `freesbc_edge_stream_refused_total` | Counter | `reason` ∈ {`global_cap`, `ip_cap`, `banned`, `rate`} | connections refused at accept (§7.1a); every reason is always exported |
| `freesbc_edge_stream_closed_total` | Counter | `reason` ∈ {`idle`, `slow`, `oversize`, `malformed`, `handshake`, `rate`, `no_pong`} | connections closed by stream policy (§7.1a); every reason is always exported |
| `freesbc_edge_register_unanswered_total` | Counter | — | edge `Server.registerUnanswered` (`edge/register.go`): one per REGISTER attempt a switch node answered with nothing (a silent node or a transport error); no node label |
| `freesbc_edge_register_breaker_rejects_total` | Counter | — | edge `RegisterBreakerRejected`: one per client REGISTER answered 503 + `Retry-After: 30` without dialing because every node's REGISTER breaker was open (§7.4) |
| `freesbc_edge_register_binding_rejected_total` | Counter | `reason` ∈ {`no_contact`, `no_auth`, `auth_aor_mismatch`} | edge `Server.rejectBinding` (`registerproof.go`): one per 2xx REGISTER that recorded no binding because the request did not prove its Contact, credential or AoR (§7.4); every reason is always exported |
| `freesbc_edge_credential_mismatch_total` | Counter | `method` ∈ {`INVITE`, `MESSAGE`, `SUBSCRIBE`} | edge `Server.credentialMismatch` (`credentialcheck.go`): one per public out-of-dialog request from a registration source refused 403 for a credential no binding at its source proved (§14.1); every method is always exported |
| `freesbc_edge_register_auth_failures_total` | Counter | — | edge `registerStrike` (`regguard.go`): one per failed REGISTER credential attempt struck against its source (§7.4), replays counted in the read filter included. No `source` label: the sources are in `GET /api/shield/offenders` |
| `freesbc_edge_admission_drops_total` | Counter | `reason` ∈ {`invite_not_admitted`, `register_enumeration`, `subscribe_not_admitted`, `message_not_admitted`, `dialogless_not_admitted`, `options_not_admitted`, `method_not_admitted`, `register_aor_locked`} | edge `Server.dropSilently` (`admission.go`): a public out-of-dialog INVITE refused by admission (§7.5), a REGISTER from a source over the enumeration limit (§7.4) or for a locked AoR (`register_aor_locked`), an out-of-dialog SUBSCRIBE or MESSAGE from a source without a live registration (§7.8a), a BYE or INFO naming no dialog from a source that is neither a live registration nor a carrier (answered 481, §7.8a), or a public OPTIONS or unhandled method from an unadmitted source (§7.8a); every reason is always exported |
| `freesbc_edge_structure_drops_total` | Counter | `limit` ∈ {`via`, `route`, `record_route`, `header_line`, `headers`} | edge `Server.structDropped` (`structcap.go`): one per public request or public party's response to the switch dropped over a structural cap (§14.1), carrier sources included; every limit is always exported |
| `freesbc_edge_calls_ended_total` | Counter | `reason` ∈ {`bye_caller`, `bye_callee`, `bye_unanswered`, `rtp_silence`, `dtls_failure`, `ice_failed`, `reinvite_refused`, `answer_timeout`, `answer_unusable`, `media_fault`, `shutdown`, `ack_timeout`} | edge `dialog.end` (`dialog.go`), one per confirmed call that ended, by the reason of the `end` that won (§7.7); every reason is always exported |
| `freesbc_edge_ack_missed_total` | Counter | `plane` ∈ {`public`, `private`}: the side that failed to ACK a 2xx | edge `noteAckMiss` (`ack.go`), once per missed ACK (§7.7); both planes are always exported |
| `freesbc_edge_invite_rejects_total` | Counter | `reason` ∈ {`early_cap`, `shutting_down`, `loop_detected`, `no_public_side`, `webrtc_disabled`, `no_target`, `too_many_hops`, `media_failed`, `port_exhausted`, `upstream_failed`, `timeout`, `session_cap`, `invite_rate`, `draining`, `credential_mismatch`} | edge `Server.rejectInvite` (`invite.go`) / `Server.rejectBusy` (`invite.go`), one per final response the edge itself sends to an out-of-dialog INVITE (§7.7); every reason is always exported |
| `freesbc_edge_invite_failures_total` | Counter | `leg` ∈ {`carrier`, `client`, `switch`}, `direction` ∈ {`inbound`, `outbound`}, `class` ∈ {`4xx`, `5xx`, `6xx`, `timeout`} | edge `Server.inviteFailed` (`invitefail.go`), one per out-of-dialog INVITE that ended without a confirmed dialog and not by the caller's own CANCEL (§7.7); all 24 combinations are always exported |
| `freesbc_hep_packets_sent_total` | Counter | — | `hep.Stats.Sent` through `Deps.HEP` (`hepStats`, `app.go`): SIP messages written to the collector. Exported only when `hep:` is set |
| `freesbc_hep_packets_dropped_total` | Counter | — | `hep.Stats.Dropped`: copies refused because the send queue was full or closed, and queued ones given up at shutdown |
| `freesbc_hep_errors_total` | Counter | `kind` ∈ {`write`, `encode`} | `hep.Stats.WriteErrors` (dial or write failure) and `EncodeErrors` (oversize or unaddressable); both kinds always exported while the mirror is on |
| `freesbc_shield_bans` | Gauge | `kind` ∈ {`ip`, `udp_ip`, `udp_socket`} | live (unexpired) bans in each of the shield's three ban tables (`Shield.Stats`, `shield.go`, which walks each table under its lock on every read: each scrape and the 5 s health evaluation). Each table has its own hard cap of 65536 entries (`banCap`, `banlist.go`), so alert per table: `freesbc_shield_bans > 0.8 * 65536` |
| `freesbc_shield_ban_adds_rejected_total` | Counter | `kind` ∈ {`ip`, `udp_ip`, `udp_socket`} | bans refused because that table was at its cap (`banList.overflowed`); the sum is `ban_adds_rejected` in `GET /api/shield/bans` and feeds `shield_ban_cap` |
| `freesbc_edge_carrier_requests_total` | Counter | `carrier` (an `edge.carriers` name or `unknown`), `direction` ∈ {`inbound` (carrier to switch), `outbound` (switch to carrier)}, `method` (folded like `sip_requests_total`) | edge `Metrics.CarrierRequest` (§6) |
| `freesbc_edge_carrier_registrations` | Gauge | `carrier` | live carrier registrations per `edge.carriers` name, republished from the carrier registration table on every change and every prune tick (`Server.publishCarrierRegistrations`, `carrierreg.go`) |

`freesbc_shield_drops_total` reports the edge shield, the only shield there is
(`edge.go` `Run` creates it). Its `banned` and `scanner` branches are
reachable there. `banned` counts public reads (UDP datagrams, WS/WSS frames,
tcp/tls chunks) the read filter drops for a ban (`Shield.DropBanned`), plus
requests `CheckScanner` drops because the ban landed after their read passed
the filter; a connection refused at accept for a ban is
`freesbc_edge_stream_refused_total{reason="banned"}` instead. Live ban counts and ban-table
overflow are exported per table as `freesbc_shield_bans{kind}` and
`freesbc_shield_ban_adds_rejected_total{kind}`, and there is no unban API.

The Go runtime collector (`collectors.NewGoCollector`) and the process collector (`collectors.NewProcessCollector`: `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_open_fds` and the like, Linux only apart from `process_start_time_seconds`) are registered too.

With `admin.pprof: true` the admin listener also serves `net/http/pprof` under `/debug/pprof/` (`Server.handlePprof`, `admin/server.go`), routed behind the same `requireAuth` as every other route; with it off that path answers 404. A CPU profile or trace lifts the 30 s write deadline for its own response. pprof exposes goroutine stacks and heap contents, so keep the listener private.
There is no carrier DNS metric.

### 13.2 Log levels

| Level | Examples |
|---|---|
| `Error` | `"proxy handler panic"` (+ stack); `"registration binding rejected"`; `"rejecting call: media ports exhausted"`; media relay panic (`"media relay panic; killing session"`); `"admin handler panic"` (+ stack); `"config watcher error"`, `"config reload failed, keeping previous config"`; `"config watcher exited"`, `"edge proxy exited"`, `"admin server exited"` |
| `Warn` | `"config reload changes restart-only settings; …"`; `"TLS certificate reload failed; keeping current certificate"` (logged only when the error changes, never a key or PEM); `shield banned scanner`; `shield banned source for repeated failures` (once per source key and stage window, attribute `stage` `short` or `long`, §14.1); `shield locked AoR for repeated failed REGISTER credentials; …` (once per lock, attribute `stage`, §7.4); `"public request dropped by admission; …"` (the first drop per source IP and reason, remembered in a FIFO set capped at 4096, `maxWarnedSources`, `admission.go`); `"REGISTER enumeration limit reached; …"`; `"rejecting call: too many unanswered calls from one source"`; `"upstream INVITE unanswered; entering cooldown"` / `"upstream REGISTER unanswered; entering cooldown"` / `"upstream REGISTER unanswered; breaker open, REGISTERs not dialed"` (at most one per node per 30 s, plus one at each breaker opening); `"forward INVITE upstream"` / `"forward INVITE to client"` / `"forward INVITE to carrier"` / `"forward carrier REGISTER"` failures; `"carrier has no resolved address"`; `"carrier DNS lookup failed; keeping the last good addresses"`; `"carrier request names an unknown or expired registration token, or one of a removed switch node; …"`; `"2xx ACK never arrived; …"` (the first miss per plane, then at most one per minute, with `suppressed`); `"webrtc leg failed"`; `"media packets rejected by latch"` (a latch that holds a source refused packets; at most one per second per session and ten per second per plane, with `count`, §8.4); the fingerprint-mismatch teardown; `"rejecting call to WebSocket client: …"` (a WebSocket client with no ws/wss listener cannot be offered DTLS-SRTP) |
| `Info` | `"edge proxy listening"`, `"media planes ready"`, `"freesbc started"`, `"shutting down"`, `"admin server listening"`, `"config reloaded"`, `"carriers reloaded"`, `"switch nodes reloaded"`, `"retired switch nodes dropped: nothing uses them any more"`, `"TLS certificate reloaded"` (with `subject`, `not_after` and `cert_file`, never a key or PEM); `"proxying INVITE upstream"` / `"proxying INVITE to client"` / `"proxying INVITE to carrier"`; `"carrier registration"` with the granted expiry; `"carrier resolved"`; `"registration accepted"` / `"removed"` / `"rejected"`; `"webrtc media established"`; `"media latch moved"` (a better-ranked source replaced the latched one); `"rejecting call: media not negotiable"`; `"ending the call; sending BYE to both ends"` with the `reason`; `"call ended"` with `reason`, `terminated_by`, `duration`, `webrtc`, `carrier` and media stats |
| `Debug` | `"media latch set"` (a side's first latch); dialog ACK/BYE bookkeeping; `"2xx ACK never arrived"` for every miss; shield rate-limit drops and scanner-datagram drops; edge `"public request dropped by admission"` after the first per source; `"in-dialog request without a dialog record; hashing upstream"` and its carrier variant; `"pruned expired registration bindings"` / `"pruned expired carrier registrations"`; `"carrier DNS lookup still failing"`; `"forward carrier OPTIONS"`; dropped unroutable responses |

sipgo's transport, transaction and server layers log through the same logger
with `caller=sipgo`. Credentials, digest nonces, ICE passwords and DTLS
fingerprints are never logged. That includes a message the parser rejects:
sipgo's own `failed to parse` record (which carries the raw bytes) is rewritten
by `sipgoHandler` to a Debug line with the length and a reason class, plus at
most one Warn per minute (`sip parse failures: …`, §7.1).

The default process log level is `Info` and there is no flag to change it.

### 13.3 Admin HTTP API

All routes come from one route table (`Server.routes`, `server.go`). The TCP
door mounts every route on one `http.ServeMux` (built in `Server.handler`,
`server.go`) behind `recoverMW` (`Server.recoverMW`, `server.go`) and `guardMW`
(`Server.guardMW`, `guard.go`); the local control socket mounts the read-only
and drain subset from the same table (§13.8). `recoverMW` sets
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer` on **every** response, error responses
included, and `Cache-Control: no-store` on every response except `/healthz`;
the `Content-Security-Policy` is UI-only (`handleUI`). `guardMW` runs the
Host and Origin checks (§14, Admin) before any auth work, on every route but
`/healthz`.

| Pattern | Methods | Auth | Response |
|---|---|---|---|
| `/healthz` | any | **none** | `{"status":"ok"}` |
| `/api/login` | POST (else 405 + `Allow: POST`) | **none** (it is the sign-in) | JSON `{"password"}`, at most 4 KiB; the user is always `admin`. Behind `guardMW` (Host and Origin), not `requireAuth` (`Server.handleLogin`, `admin/session.go`). Success is **204** with `Set-Cookie: freesbc_session` (§13.4); a wrong password is a generic 401 with no `WWW-Authenticate`; over the limiter's budget is 429; a malformed or oversized body is 400 and is not counted as a failure |
| `/api/logout` | POST (else 405 + `Allow: POST`) | **none** (idempotent) | behind `guardMW`; deletes the session the cookie names, if any, and always clears the cookie (`Max-Age=0`); always **204** (`Server.handleLogout`, `admin/session.go`). A live session dropped is a `logout` event (§13.5) |
| `/metrics` | any | Basic | Prometheus text |
| `/api/status` | any | Basic | `{"pid","config_path","version","started","ready","uptime_seconds","active_calls","ports":{"in_use","total"},"listeners":[…],"listener_info":[{"transport","bind","advertised","private","shared"}]}` (`StatusResponse`, `api.go`); `pid` is the process ID and `config_path` is the absolute config path (symlinks not resolved); `started` is the instant `uptime_seconds` counts from (RFC 3339 UTC, when the admin server was built) and `ready` is true once the edge serves every socket (`Deps.Ready`, §4.3); `listener_info` pairs each bound socket with the address FreeSBC advertises for it (`public.ip` and the `edge.advertise` port, else the bound port, on a public listener, equal to `bind` outside NAT; `Deps.ListenerInfos`); `listeners` are the sockets the edge bound, from its startup snapshot (`Deps.Listeners`): `udp://`, `tcp://`, `tls://`, `ws://`, `wss://` on `public.bind`, then `udp://<private.ip>:5060 (private)`. In the single-IP layout there is no separate private entry: the udp listener reads `(public and private)` and its `listener_info` row has `shared: true`, `private: false`. It also carries `"reload":{"last_ok","restart_required","last_error","last_error_at","sha256","failed_sha256","problems":[{"code","key","message","line"}],"watching"}` (`Deps.Reload`, §4.4): the times are RFC 3339 UTC and null until they apply (`last_ok` before the first reload; `last_error` and `last_error_at` while the last reload has not failed), `restart_required` and `problems` are always arrays, and `sha256`, `failed_sha256` and a problem's `key` and `line` are left out without a value |
| `/api/calls` | any | Basic | array of `{"id","call_id","from","to","started" (RFC 3339),"duration_seconds"}`; always an array. Confirmed edge dialogs only, the set `active_calls` counts: `id` is `edge:<Call-ID>;<caller tag>`; `from`/`to` are `edge:public` / `edge:private` for a client call, and `carrier:<name>` / `switch:<ip:port>` for a carrier call, caller first (`dialogTable.calls`, `dialog.go`) |
| `/api/tls` | GET (else 405 + `Allow: GET`) | Basic | `{"loaded": false}` when no listener loaded the top-level `tls` pair; else `{"loaded": true, "subject" (CN), "sans", "issuer", "not_before", "not_after" (RFC 3339 UTC), "key_type", "key_size", "key_curve", "fingerprint_sha256", "cert_file", "key_file", "loaded_at", "listeners" (`tls`, `wss`, `admin`), "days_to_expiry" (whole days, truncated toward zero, negative once expired, 0 within a day), "expired", "expiring_soon" (under 30 days, not expired), "disk_differs", "disk_error"}` (`handleTLS`, `tlscert.go`). All fields come from the shared `tlsHolder` (`edge.Server.TLSCert`, wired as `Deps.TLSCert`): the served leaf (`Certificate[0]`) and its load time update on reload, and `disk_differs` / `disk_error` carry the cached outcome of the edge's 10-minute disk check (`tlsHolder.check`, `tlsholder.go`), so `/api/tls`, `/api/health` and `/metrics` never read files. Never the key or PEM |
| `/api/registrations` | GET (else 405 + `Allow: GET`) | Basic | `?user=&limit=&offset=` (`Server.handleRegistrations`, `state.go`): `{"items":[{"aor","user","transport","source" (IP:port),"expires_in" (seconds)}],"total","limit","offset"}`. `user` is a case-insensitive substring of the user part (at most 256 bytes); `limit` defaults to 100 and is clamped to 1000; a `limit` below 1 or non-numeric, a negative or non-numeric `offset` or an over-long `user` is 400. `total` counts the matches. Sorted by AoR, source, transport. Read from `Location.Registrations` (`location.go`) under its read lock. No Contact, token or Call-ID |
| `/api/carrier-registrations` | GET (else 405) | Basic | array of `{"carrier","user","token","node","expires_in"}`; always an array. The switch's live registrations at carriers (`carrierRegTable.snapshot`, `carrierreg.go`); `token` is the opaque `fsbc` value in the carrier Contact, `node` the registering switch node |
| `/api/shield/bans` | GET (else 405) | Basic | `?limit=&offset=` (`Server.handleBans`, `state.go`): `{"items":[{"source" (IPv4 address, IPv6 /64 prefix, or IP:port for `udp_socket`),"kind" ("ip", "udp_ip" or "udp_socket"),"reason","since" (RFC 3339),"remaining" (seconds)}],"total","limit","offset","ban_adds_rejected"}`. All three ban tables merged, newest first (`Shield.Bans`, `shield.go`); limit and offset as for registrations. `reason` is `scanner`, `register`, `admission`, `malformed` or `connection`; `udp_ip` is an IPv4 address or IPv6 /64 banned on UDP only (rate limiting and enumeration only drop). `ban_adds_rejected` is the cumulative additions refused at the 65536 cap |
| `/api/shield/offenders` | GET (else 405) | Basic | `?limit=` (`handleOffenders`, `state.go`): `{"items":[{"source" (IPv4 address or IPv6 /64),"reason" ("register", "admission", "admission_udp", "malformed", "malformed_udp", "connection" or "register_aor", whose "source" is then the AoR),"strikes","remaining" (seconds of the short stage's window, or of the lock for a locked AoR),"long_strikes","long_remaining" (the long stage), and "since" and "long_since" (RFC 3339, when that window opened; omitted while it is closed)}],"total","limit"}`, most short strikes first, then long (`Shield.Offenders`, `offenders.go`); a row stays listed while either window is open (an AoR: or locked); limit default 100, at most 1000 |
| `/api/switch-nodes` | GET (else 405) | Basic | array of `{"address","state" ("healthy" or "cooling_down"),"cooldown_remaining" (seconds),"last_failure" (RFC 3339 or null),"retiring"}`; always an array, one per `edge.switch` entry, sorted by address, then one per retiring node (§7.6), sorted by address, with `retiring` true (`Server.SwitchNodes`, `edge.go`; `cooldownTable.snapshot`, `cooldown.go`) |
| `/api/carriers` | GET (else 405) | Basic | array of `{"name","host","transport","mode" ("literal", "srv", "a" or "" until resolved),"addresses":[{"address","in_use"}],"resolved_at","expires_at" (RFC 3339 or null),"cache_age_seconds" (or null),"failing","last_error"}`; always an array, sorted by name (`carrierDirectory.snapshotInfo`, `carrierdns.go`). `in_use` marks the first address, the one the edge sends to. While `failing`, `expires_at` is the next retry and the addresses are the last good set |
| `/api/drain` | GET, POST, DELETE (else 405 + `Allow: GET, POST, DELETE`) | Basic | `{"draining": bool, "since": RFC 3339 or null, "active_calls": int}` (`Server.handleDrain`, `api.go`). POST enters drain mode, DELETE leaves it; both are idempotent (a repeated POST keeps the original `since`) and answer with the same body as GET. POST and DELETE need the Origin check below. 404 when `Deps.DrainState` or `Deps.SetDraining` is nil. Each actual change is logged at Info with the remote address and `active_calls`; each actual change is also recorded as `drain_on` / `drain_off` (§13.5) |
| `/api/audit` | GET (else 405 + `Allow: GET`) | Basic | the admin audit ring (§13.5), newest first: array of `{"time" (RFC 3339 UTC),"type","source","result"}`; always an array |
| `/api/health` | GET (else 405 + `Allow: GET`) | Basic | `{"status":"ok"\|"degraded"\|"critical","conditions":[{"id","severity","message","since" (RFC 3339 UTC),"detail"?}]}` (`Server.handleHealth`, `admin/health.go`); status is the worst active severity, `ok` with none; conditions sorted severity descending then id; always an array (§13.6) |
| `/api/health/history` | GET (else 405 + `Allow: GET`) | Basic | `{"events":[{"time","id","event":"raised"\|"cleared"\|"changed","severity","message"}]}`, newest first like `/api/audit`; always an array; the last 200 (`Server.handleHealthHistory`, `admin/health.go`) |
| `/api/config` | GET (else 405 + `Allow: GET`) | Basic | the **redacted** running view |
| `/api/config/raw` | GET (else 405 + `Allow: GET`) | Basic | the on-disk file **verbatim and unredacted**, `application/x-yaml` |
| `/api/config/validate` | POST (else 405 + `Allow: POST`) | Basic | check a candidate file, write nothing: `{"valid","errors","restart_required"}` |
| `/login` | GET, HEAD | **none** | the embedded `login.html` (§13.7) |
| `/assets/<file>` | any | **none** for `tokens.css`, `ui.css`, `theme.js` and `login.js`; session or Basic for `app.js` | a static WebUI asset from the embedded `webui/assets`; 404 for anything else, never a listing |
| `/` | any | session or Basic | the embedded WebUI page (catch-all; the explicit patterns win) |

"Basic" in the Auth column means Basic credentials **or** a valid session cookie (§13.4): a browser signed in through `/login` reaches every `/api/*` route with its cookie, while Prometheus and curl keep sending Basic.

`GET /api/config` shows the running snapshot in the config's own shape with
JSON keys (`redactConfig`, `admin/redact.go`): `public` (`ip`, `bind`), `private`
(`ip`), `rtp` (`min`, `max`), `edge` (`switch`, `switch_carrier_port`,
`listen` and `advertise` with `udp`, `tcp`, `tls`, `ws`, `wss`, `carriers`,
`carrier_sources`, `srtp`, `allow_insecure_sdes`, `allow_register_auth_mismatch`), `shield` (`rate_limit`,
`carrier_rate_limit`, `ban` as a duration string, `max_sessions`,
`invite_rate_limit`, `register_ban`, `register_ban_aor`, `admission_ban`,
`register_ban_long`, `register_ban_aor_long`, `admission_ban_long`)
and, when present, `tls` (`cert`, `key` paths), `hep` (`address`,
`transport`, `capture_id`, `node_name`, `redact_auth`, and `tls` with `ca`,
`cert`, `key` paths when set) and `admin` (`listen`, `allow_remote`,
`allowed_hosts`, `pprof`, and
`password_hash: "***"` only when the hash is non-empty). The one secret,
`admin.password_hash`, is masked; no other config value is secret.
`GET /api/config/raw` is deliberately unredacted: it is the operator's view of
the exact file on disk (and the Download button's source).

`POST /api/config/validate` (`Server.handleConfigValidate`, `config_validate.go`),
in order: read at most **1 MiB** + 1 (413 above that); `config.Parse(body)`,
the same function `freesbc check` runs; then
`config.ValidateReload(running, candidate)`, the check a reload makes
(§4.4), which opens no file, and, when the candidate's switch nodes differ
from `store.Current()`'s (`config.SameSwitches`), `config.ValidateSwitchSocket`;
the hook's check of a carrier at a retiring node's IP needs the edge's pool
and is not made here. The response is always 200 JSON
`{"valid": bool, "errors": [string], "restart_required": [string]}`; both
lists encode as `[]`, never `null`. `errors` has one entry per validation
problem (`splitErrors`, `config_validate.go`; a YAML syntax error stays one
multi-line entry), and `${ENV}` values the validator would echo are redacted
(docs/config.md), so the response cannot be used to read an environment
variable. For a valid candidate, `restart_required` is
`config.RestartOnlyChanges(running, candidate)`, where `running` is
`Deps.Running()`: the snapshot the process started with, supplied by `app`
(`adminDeps`), not `store.Current()`, which a hot reload may have advanced
past what the edge actually runs. It is `[]` for an invalid candidate.
Nothing is written and `Store.Replace` is never called. The admin API has no
write path: the operator edits the file, runs `freesbc check`, and
`config.Watch` sees the change in the parent directory, debounces 200 ms and
re-`Load`s (§4.4). Every other method on `/api/config` is 405.

### 13.4 Authentication and its limiter

The admin section is restart-only (`admin` in `RestartOnlyChanges`): the
`Server` is built from the startup snapshot's `admin` and `tls`, so there is no
hot password rotation. The user name is always `admin` (`config.AdminUser`);
the password is checked against `admin.password_hash`.

`Server.requireAuth` (`server.go`) runs per request, in this order:

0. A **valid session cookie** (`freesbc_session`, §13.4 "Login endpoint and sessions") serves the request
   and touches the session's idle timer. No bcrypt and no limiter check: the
   ID is 256 random bits, so presenting an unknown or expired one is not a
   failed attempt and is never counted.
1. Else, a **valid Basic `Authorization`** header takes the path below
   unchanged (B1 to B3 below: `verifiedCreds`, limiter, bcrypt).
2. Else, no credentials (or an unknown or expired cookie with no Basic
   header), which runs no bcrypt and counts no failure, and the answer depends
   on the client (`noCredentials`, `server.go`):
   - a **browser navigation** (`Sec-Fetch-Mode: navigate`, GET or HEAD) gets
     **303 See Other** to `/login`, with no `WWW-Authenticate`, so the native
     Basic dialog never appears;
   - any other browser request (any `Sec-Fetch-Mode` header, such as the
     WebUI's `fetch`) gets **401 without `WWW-Authenticate`**, so `fetch`
     cannot raise the dialog either;
   - a request with no `Sec-Fetch-Mode` (curl, Prometheus) gets
     `WWW-Authenticate: Basic realm="freesbc"` and **401**, as before.

   It guesses nothing, and a browser's first request to the dashboard always
   looks like this.

Basic credentials that reach this point are checked as follows.

B1. If the credentials match a **previously verified** entry
   (`verifiedCreds`), the request is served with no bcrypt and no limiter
   check. Entries are HMAC-SHA256 digests (per-process random key) over the
   configured hash plus the presented username and password; at most **16**
   are kept (`verifiedCredsMax`, `server.go`), each for **1 h** after its
   last use. This is what keeps an operator or the Prometheus scrape working
   when a shared source address (loopback, a reverse proxy) is locked out by
   someone else's failures, and it saves a KDF per scrape. Only an exact
   header that already passed bcrypt matches, so it gives a guesser nothing.
B2. `remoteIP(r)` from `RemoteAddr` — **`X-Forwarded-For` is never
   consulted** — then `limiter.reserve`: under the limiter's lock, if the
   source is over budget → **429** `too many failed attempts` with no
   credential check; otherwise one failure is counted **in advance**. The
   check and the count are one critical section, so concurrent requests can
   never take more than the remaining budget (audit P2-ADM-002).
B3. `subtle.ConstantTimeCompare` on the username **and**
   `bcrypt.CompareHashAndPassword` on the password are **both** evaluated
   before deciding. On failure the reserved count stays and the answer is a
   generic 401; on success the reservation is refunded and the credentials
   are remembered (B1).

Limiter constants (`authFailLimit`, `server.go`, `authFailWindow`, `server.go`,
`authFailMaxIPs`, `server.go`): **10** failures per **1 minute** fixed window
per source,
tracking at most **4096** sources. A source (`limiterKey`) is an IPv4 address
(IPv4-mapped addresses are unmapped) or an IPv6 **/64**, so one host cannot
mint fresh budgets from its own prefix. There is no background sweeper:
whenever any source starts a new window (`countLocked`), every expired window
in the table is deleted first; if the table is then still full and the source
is new, the entry with the **fewest failures** (oldest window on a tie) is
evicted (`evictLocked`), never the whole table, so a flood of fresh sources
cannot reset an exhausted attacker's budget (audit P2-ADM-003). A refund whose
window has since rolled over is dropped. A client whose credentials were never
verified still gets 429 while its source is over budget.

`http.Server` timeouts (`Server.newHTTPServer`, `server.go`): `ReadHeaderTimeout`
5 s, `ReadTimeout` 30 s, `WriteTimeout` 30 s, `IdleTimeout` 30 s. Shutdown
gets a 5 s drain. With `admin.allow_remote` the listener serves HTTPS (TLS 1.2
minimum) using the top-level `tls` identity from the shared holder (`Deps.UseTLS`,
`Server.Run`, `admin/server.go`); otherwise it serves plain HTTP, which validation
admits only on a loopback address.


**Login endpoint and sessions** (`sessionStore`, `admin/session.go`, the store; `Server.handleLogin`, `admin/session.go`). `POST /api/login` reuses the Basic
path's machinery: `limiter.reserve` before bcrypt (the same table and the same
10 per minute per source, so a Basic guess and a form guess share one budget)
and bcrypt (the form has no user field: the user is always `admin`), then the `login_ok`,
`login_failed` and `login_limited` events (§13.5) and
`freesbc_admin_auth_failures_total`. A success refunds the reservation, and
answers 204 with the cookie. It does not enter `verifiedCreds`.

The session store is in memory only. An ID is 32 bytes from `crypto/rand`,
base64url without padding; the store is keyed by a SHA-256 of the ID so the
stored key is not the secret. Constants: `sessionIdleTimeout` = **30 min**
since the last request, `sessionMaxAge` = **12 h** since login, `sessionMax` =
**8** live sessions. A login past the cap evicts the oldest by creation time.
Expired sessions are pruned lazily on access and on login. The WebUI polls, so
an open dashboard keeps the idle timer alive and the 12 h bound is what ends
it. A restart logs everyone out, and since `admin` is restart-only, so does a
password change.

The cookie is `sessionCookieName` = `freesbc_session`, `HttpOnly; SameSite=Strict;
Path=/`, and `Secure` exactly when the admin listener serves TLS (without TLS,
validation makes admin loopback-only). Login sets no `Max-Age` or `Expires`
(a browser-session cookie; the server enforces both timeouts), and logout sets
`Max-Age=0`. CSRF needs no token: `guardMW` already rejects a non-GET request
whose `Origin` or `Sec-Fetch-Site` is not same-origin, and `SameSite=Strict`
keeps the cookie off cross-site requests.

A browser that still holds cached Basic credentials from before keeps working
through the Basic path, and "Log out" cannot make it forget them; closing the
browser does.

### 13.5 Admin audit log

`requireAuth`, `handleLogin` and `handleLogout` record auth events (`audit.go`) in a bounded in-memory ring
(`auditRingSize` = **256**, oldest dropped) and as one `admin audit` log line
at Info with a fixed field set: `type`, `source`, `result`, `at` (RFC 3339 UTC).
`GET /api/audit` and the WebUI's Audit tab read the ring, newest first. The
ring is lost on restart. Event types (`AuditType`, a closed set so a later
action can reuse the path):

| `type` | `result` | When |
|---|---|---|
| `login_ok` | `ok` | the **first** verification of a credential: the `verifiedCreds.add` after a successful bcrypt check, or a successful `POST /api/login` (one per session created). A request served from the cache or a session cookie is not an event, so an unchanged scrape or a polling dashboard produces none |
| `logout` | `ok` | a `POST /api/logout` that dropped a live session. A logout with no cookie or an unknown one is not an event |
| `login_failed` | `bad_credentials` | Basic credentials were presented, or `POST /api/login` was sent, and the username or password did not verify |
| `drain_on` | `ok` | `handleDrain` (`api.go`): a POST /api/drain that actually entered drain mode (`SetDraining` returned changed). A repeated POST, a GET and any request refused before the toggle are not events |
| `drain_off` | `ok` | a DELETE /api/drain that actually left drain mode, same rule |
| `login_limited` | `rate_limited` | the per-source limiter answered 429 (Basic or `/api/login`), **once per lockout window per limiter key**: only the first 429 of a window is an event (`authFailEntry.denied`, set by `reserve` under the limiter's lock and cleared when a new window starts), so a locked-out source cannot flush the ring or flood the log |

A request with no credentials (no session cookie and no parseable Basic header) is **not** an event: it guesses
nothing and a browser's first request always looks like that (§13.4 step 2).

`source` is `remoteIP(r)` on the HTTP API (`X-Forwarded-For` is never
consulted, so behind a reverse proxy it is the proxy's address) or
`unix:uid=<n>` on the local control socket (`requestSource`,
`controlsocket.go`). An event never carries the
username, password, `Authorization` value or the hash. Every `login_failed` and every 429 (not only the first of a window) counts in `freesbc_admin_auth_failures_total{reason}`
(`bad_credentials`, `rate_limited`, both always exported); counting is
separate from recording (`auditLog.count` / `record`) and the counters are not
bounded by the ring.

### 13.6 Health conditions

`GET /api/health` and `/api/health/history` answer "is anything wrong" without
a Prometheus rule set. The work is split so admin keeps reading the plane only
through `admin.Deps`:

- `app` builds `Deps.Health` in `newHealthSource` (`internal/app/health.go`), a
  closure returning the
  raw conditions active right now (`id`, `severity` `degraded` or `critical`,
  `message`, optional `detail`) from live edge state. It has no memory except
  the RTP port hysteresis and the ban-cap watch below.
- `admin` owns `healthTracker` (`internal/admin/health.go`). Each evaluation
  calls the closure under one mutex and compares it with the active set: a new
  id is `raised` and gets `since` = now, a vanished id is `cleared`, a severity
  change on an id that stays is `changed` (its `since` is kept). A message that
  moves without a severity change is no event. Events go into a ring of
  `healthRingSize` = **200** (oldest dropped, lost on restart). It evaluates on
  every `/api/health`, `/api/health/history` and `/metrics` request, and on a
  `healthInterval` = **5 s** ticker that `Server.Run` starts and waits for on
  shutdown, so `since` and the history are right with nobody polling.

The conditions read the same snapshots the State tab does, so there is one
accessor per fact. `carrierDirectory.refresh` holds `mu` only to read and to
record an outcome, never across a DNS lookup, so `Server.Carriers` (and with it
`/api/carriers` and `/api/health`) never waits on a slow resolver.

| `id` | Severity | Source and rule |
|---|---|---|
| `switch_cooldown:<ip:port>` | `degraded`; `critical` when every `edge.switch` node is cooling (a retiring node is not counted, and its own condition stays `degraded`, its message naming it retiring) | `edge.Server.SwitchNodes` (the same snapshot as `/api/switch-nodes`): a node whose state is `cooling_down` in the passive cooldown table (`cooldown.go`, 30 s after a node answered nothing) |
| `carrier_dns:<name>` | `degraded` serving the last good set; `critical` with no address | `edge.Server.Carriers` (the same snapshot as `/api/carriers`): a carrier with `Failing` set; `detail` is its last DNS error. Literal-IP carriers never fail |
| `config_reload_failed` | `degraded` | `config.Store.ReloadStatus` (`Deps.Reload`): `LastError` is set, so the file on disk was rejected and the previous snapshot keeps running; the message carries the error. Cleared by the next successful reload |
| `config_restart_required` | `degraded` | `ReloadStatus.RestartRequired` is non-empty; `detail` lists the restart-only keys whose file value the running process does not use. Cleared by a restart (or by reverting the file) |
| `rtp_ports` | `degraded` from 90 % of the pairs in use, cleared only below 80 %; `critical` at 100 %, back to `degraded` only below 95 % | `edge.Server.PortStats`; `portsDegradedPercent`, `portsClearPercent` and `portsCriticalClearPercent` are constants, not config keys (state in `healthSource`, which sees every evaluation) |
| `shield_ban_cap` | `degraded` | `Shield.Stats().BanAddsRejected` rose since the previous evaluation; cleared when it has not risen for `banCapQuiet` = **60 s** (state in `healthSource`, which sees every evaluation) |
| `ack_missed:<plane>` (`public` or `private`) | `degraded` | `edge.Server.AckMisses`: at least `ackMissThreshold` = **3** 2xx ACK misses of that plane within `ackMissWindow` = **10 min** (`ackMissTracker` keeps the last 32 miss times per plane); the message names the advertised Contact/Record-Route URI to check for NAT/firewall reachability. Clears when the window holds fewer |
| `tls_cert_expiry` | `degraded` under 30 days to not-after (`tlsExpiryWarn`); `critical` once expired | the served top-level `tls` leaf (the same record as `/api/tls`, `Server.tlsRecord`); added by admin itself (`Server.healthConditions`, `tlscert.go`) on top of `Deps.Health`. While `tls_cert_renewed` is active its message also says a renewed certificate is on disk but could not be loaded. Absent when no leaf is loaded |
| `tls_cert_renewed` | `degraded` | the edge's periodic check (`tlsHolder.check`, every `tlsCheckInterval` = **10 min**, `tlsholder.go`) found a different valid certificate chain in `tls.cert` than the served one, but `LoadTLSPair` failed (for example a mismatched or missing key); the previous certificate stays served and both `tls_cert_renewed` and `tls_cert_disk_error` are raised. Cleared once a valid pair loads and swaps in. `healthConditions` and `/metrics` read only the cached outcome (`Deps.TLSCert`), never files. Absent when no leaf is loaded |
| `tls_cert_disk_error` | `degraded` | the same check could not load the `tls.cert` / `tls.key` pair (unreadable/malformed file or mismatched pair); the previous certificate stays served and `detail` is the error. Cleared on the next successful load |
| `admin_plain_remote` | `critical` | admin would serve plain HTTP on a non-loopback address; validation makes it impossible, so this is a sanity check |

Absent on purpose: a listener that is not bound (every listener is bound before
`ready`, and a serve error afterwards ends `edge.Server.Run` and so the process,
so a running process has none to report); drain mode (its own gauge and endpoint). No placeholder entries stand in for them.

Thresholds and notification stay in Prometheus Alertmanager. The WebUI header
shows the status as a badge linking to the Health tab (§13.7).

### 13.7 WebUI

The `//go:embed`ed `webui` directory (`webui.go`): `index.html` (markup
only), `login.html` (the sign-in page) plus `assets/` — `tokens.css` (the
shadcn/ui neutral theme plus FreeSBC status tokens), `ui.css` (components),
`theme.js` (light/dark pin), `app.js` (behaviour) and `login.js` (the sign-in
form). Only `login.html` (served at `/login`), `login.js`, `tokens.css`,
`ui.css` and `theme.js` are served without credentials, because the login page
needs them to render; `index.html` and `app.js` stay behind `requireAuth`
(session cookie or Basic, §13.4). All of it is served with `Content-Security-Policy` `default-src 'none';
script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src
'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer`, and the `Cache-Control: no-store` every
admin response carries. The page loads nothing from another origin; inline
script, style and event handlers are blocked by the CSP and rejected by
`TestUIHasNoInlineScriptOrStyle`.

The **login page** (`/login`) is a password field and a submit button. `form-action
'none'` stays: `login.js` takes over the submit and sends `POST /api/login`
with `fetch`. A 401 shows a generic "Invalid password", a 429 a separate "Too
many failed attempts, try again later" (both set with `textContent`, with a
word and not colour alone), and success runs `location.replace('/')`. It
follows `theme.js` for light and dark. The header carries a **Log out**
button that sends `POST /api/logout` and then goes to `/login`.

Five hash-routed views: an **Overview** polling `/api/status`, `/api/calls`,
`/api/drain`, `/api/health` and `/api/tls` every 5 s (port-pool meter warns at 80 % and 95 %; the TLS certificate card
is hidden unless `/api/tls` reports a loaded leaf, and its banner shows when
`expired` or `expiring_soon`; a failed
poll keeps the last data and marks the header "Connection lost"; the five
endpoints render independently, so one failing marks only its half stale;
polls are chained with `setTimeout` and each request times out after 4 s, so
they never overlap; a 401 from any API call shows a persistent "session expired" banner with a link
to the login page, which the next successful response clears), and a **Config** tab that is
read-only: it shows `/api/config/raw` in a readonly textarea, and a candidate
textarea whose **Validate** button POSTs to `/api/config/validate` and shows
the errors or the restart-only keys, next to a client-side line diff (an LCS
over the common-trimmed middle, three lines of context) of the current file
against the candidate. A **Download config** button fetches
`/api/config/raw` fresh (not the candidate text) and saves the response bytes as
`freesbc-<host>-<UTC timestamp>.yaml`; the file is unredacted and the page
says so. The Overview's **Drain mode** card shows the state, the active calls
remaining and the time since drain began, with an enter/leave button that
opens an in-page confirmation (no `window.confirm`) before it sends POST or
DELETE to `/api/drain`. The **Overview** also lists the `listeners` of
`/api/status`. A **State** tab lists the five live-state tables
(`/api/registrations`, `/api/carrier-registrations`, `/api/shield/bans`,
`/api/switch-nodes`, `/api/carriers`), each with an empty state
(`/api/shield/offenders` is API-only). It is fetched
when the tab opens and on Reload, not polled. Registrations have a user search
(300 ms debounce, back to page 1) and Previous/Next paging of 50; bans page the
same way and show the total and `ban_adds_rejected`. All are read-only. Design
rules are in `docs/admin-ui.md`.

The State tab's tables read state the edge records for this purpose, all in
memory and copied under the owning lock: a ban's reason and start time
(`banEntry`, `banlist.go`; `BanInfo`, `shield.go`), a switch node's last
penalty time (`cooldownTable.lastFail`, `cooldown.go`, set in
`cooldownTable.Penalize`, `cooldown.go`),
and a carrier's resolution mode and last DNS error
(`carrierEntry.mode` and `carrierEntry.lastErr`, `carrierdns.go`, set in
`carrierDirectory.apply`, `carrierdns.go`). The app adapts them to admin's own
types in `adminDeps` (`app.go`); admin imports neither `edge` nor `shield`.

The header carries a health badge (success, warning or destructive variant with
the status spelled out) linking to the **Health** tab: the active conditions
table (polled with the Overview) and the history (fetched when the tab opens,
on Reload, and after each poll while the tab is visible). A **Config** and an
**Audit** tab complete the set.

### 13.8 Control socket

In every run, with or without an `admin:` section, `internal/admin` serves a
local Unix stream socket carrying HTTP (`Server.controlHandler`, `server.go`;
`controlsocket.go`). The socket runs behind `recoverMW` and `controlAuthMW`
(`controlsocket.go`); `guardMW` (Host and Origin checks) and `requireAuth`
(password and cookie sessions) do not apply on this door, while the TCP door
keeps them unchanged.

**Routes.** Built from the same `Server.routes` table (`server.go`), the
control door exposes only the 16 read-only and drain routes:

- `/api/status`, `/api/calls`, `/api/registrations`, `/api/carrier-registrations`
- `/api/shield/bans`, `/api/shield/offenders`, `/api/switch-nodes`, `/api/carriers`
- `/api/tls`, `/api/audit`, `/api/health`, `/api/health/history`, `/api/config` (redacted), `/api/drain`
- `/metrics`, `/healthz`

Every other path answers **404** on the control door, including `/`, `/login`,
`/assets/`, `/api/login`, `/api/logout`, `/api/config/raw`,
`/api/config/validate` and `/debug/pprof/`. `NewControl` (`server.go`) builds a
control-only server from `Deps`, a store and a config path.

**Peer credential check.** `credListener` (`controlsocket.go`) reads the
connecting peer's effective uid once at accept via `readPeerCred`
(`peercred_linux.go` using `SO_PEERCRED` on Linux; `peercred_darwin.go` using
`LOCAL_PEERCRED` on macOS; disabled in `peercred_other.go` on other OSes) and
attaches it to the request context through `http.Server.ConnContext`
(`Server.newControlHTTPServer`, `controlsocket.go`). `controlAuthMW` runs
before routing and permits only uid 0 and `os.Geteuid()` (`defaultAllowUID`,
`controlsocket.go`); any other peer (or an unreadable credential) receives
**403** with `Connection: close` and the handler never runs. Audit events and
drain logs record the source as `unix:uid=<n>` (`requestSource`,
`controlsocket.go`).

**Path rules.** Both sides use the absolute config path without resolving
symlinks (`besideConfigSocket`, `controlsocket.go`):

- Process side (`ControlSocketPath`, `controlsocket.go`): (1) `run --control-socket PATH`
  (`off` disables the socket); (2) `FREESBC_CONTROL_SOCKET` (`off` disables);
  (3) `control.sock` inside `$RUNTIME_DIRECTORY` (`packaging/freesbc.service`
  sets `RuntimeDirectory=freesbc`, yielding `/run/freesbc/control.sock`);
  (4) `.<config base name>.sock` beside the config file.
- Client side (`ControlSocketCandidates`, `controlsocket.go`): (1) `--socket PATH`
  alone; (2) `FREESBC_CONTROL_SOCKET` alone; (3) `/run/freesbc/control.sock`,
  then `.<config base name>.sock` beside `-c`, tried in that order on every
  call.

**Bind and unlink.** `Server.bindControlSocket` (`controlsocket.go`) checks the
OS path-length limit (`maxControlSocketPath`: 103 bytes on macOS, 107 on
Linux), then `os.Lstat`s the path before any dial:

1. Missing path: bind directly.
2. Existing socket (`os.ModeSocket`): dial with `controlProbeTimeout` (500 ms).
   Connection refused means a stale socket, which is removed before binding; a
   successful connect means another process owns it (log WARN, run with no
   control socket).
3. Any non-socket file: never dial (on Linux dialing a regular file also
   returns connection refused), log WARN, leave the file untouched, and run
   with no control socket.
4. Bind: `listenUnix0600` (`peercred_unix.go`) temporarily sets the process
   umask to `0177` around `net.Listen` and restores it immediately, so the
   socket is created directly with mode `0600` without a post-bind path
   `chmod` (which would follow a symlink swapped into the directory). After
   bind, call `SetUnlinkOnClose(false)` and `os.Lstat` immediately to record
   the bound `os.FileInfo`. At shutdown, after `http.Server.Shutdown` finishes,
   the file is removed only if a fresh `os.Lstat` matches via `os.SameFile`.

Any bind, length, permission or OS-support failure logs a WARN naming
`--control-socket` (and `RuntimeDirectory=freesbc` on read-only or permission
errors, such as an older systemd unit under `ProtectSystem=strict`) and never
stops the process.

The directory holding the control socket, like the directory holding the config
file, must not be writable by other users: anyone who can place a socket at a
candidate path can also replace the config file or impersonate the running
instance to `ControlClient`. In the packaged layout `/run/freesbc` is owned by
the service under root-only `/run`.

**Client.** `DialControl` (`controlclient.go`) returns a `ControlClient`
offering JSON `Get`, `Post` and `Delete` with a 5 s default timeout
(`controlClientTimeout`, `controlclient.go`), sharing `StatusResponse`,
`DrainResponse` (`api.go`), `HealthResponse` (`admin/health.go`) and
`RegistrationsResponse` (`state.go`) with the handlers. Every call re-evaluates
`ControlSocketCandidates`, probes `/api/status` on each candidate and uses a
process only when `os.SameFile(status.config_path, -c)` holds (a missing `-c`
matches nothing). Failures return a typed `*ControlError` with code
`not_running`, `no_response`, `permission_denied` or `instance_mismatch`
(naming the running process's config file); across multiple failing candidates
the precedence is `instance_mismatch` > `permission_denied` > `no_response` >
`not_running`. `freesbc status`, `reload` and `drain` are its callers
(`internal/app/runtimectl.go`); their `--wait` puts one deadline on the whole
command (`app.Status`: on the wait for `ready`) and asks again every
`runtimePoll`.

---

## 14. Security model

### 14.1 Implemented protections

**Pre-parse read filter.** The edge installs a transport-layer filter that
runs before the SIP parser, the transaction layer, the connection pool and any
log (`Server.readFilter`, `edge.go`). It enforces a **24 KiB** size cap on every
read (`MaxReadSize`, `internal/sip/readfilter.go`, below sipgo's
32 KiB read buffer so it can fire). A read on the private socket
(`private.ip:5060`, UDP) is admitted only from a switch node's IP; a request
read there is stamped with the arrival marker (below). A public read from a
source the shield has banned — its IPv4 address or IPv6 /64, or on UDP its exact socket
(`Shield.DropBanned`, which counts it as a `banned` shield drop) — is dropped, so a ban stays silent even for what sipgo
would answer before any handler. A public read from a source whose
rate budget is spent (`Shield.AllowRate`) is dropped too, before the
parser, whether or not it would have parsed. The filter never returns an error, because
sipgo treats a filter error as fatal to the whole read loop.

**Arrival marker.** Trust is keyed on the local socket alone, never on a
source address (except on the single-IP layout's shared socket, where the
source IP of a datagram that reached the socket decides, §7.1). The filter stamps each request that reached the private socket
from a switch IP with `X-FreeSBC-Arrival: <per-process 128-bit secret>;private`
in a new byte slice (`arrivalMarker.stamp`, `arrival.go`). `Server.guard` (`edge.go`) calls
`arrivalMarker.take` (`arrival.go`) first, for every request on every transport: the
arrival is private only when the first marker header equals the secret
(constant-time); anything else is public. Every `X-FreeSBC-*` header — the
marker, `X-FreeSBC-Carrier`, a forged one, whatever its case — is removed from
a request arriving on a public socket before any handler sees it
(`stripInternalHeaders`, `arrival.go`), and again on everything forwarded
or relayed. A request that carries one is cloned and stripped on the copy,
because the original is shared with sipgo's transaction. Only FreeSBC adds
`X-FreeSBC-*` headers, and only toward the switch.

**Edge INVITE admission and REGISTER enumeration limit** (`admission.go`).
After parsing, a public out-of-dialog INVITE is relayed to the switch only from
the exact transport address of a live registration binding (client path) or
from a carrier source: a resolved `edge.carriers` address or an
`edge.carrier_sources` entry (carrier path, §6). A registration wins over a
carrier source. The switch has no clause here: it speaks only on the private
socket. Anything else is dropped before any response. A REGISTER is dropped
from a source (IPv4 address or IPv6 /64) that has had 10 distinct AoRs
rejected 403/404 within 10 minutes (`enumMaxAORs`, `admission.go`, `enumWindow`, `admission.go`). A public out-of-dialog SUBSCRIBE or MESSAGE is held to
the same registration test (`Server.admitPublicOutOfDialog`, `admission.go`),
but a carrier source is answered 405 rather than admitted. All are silent
drops keyed on the transport source only, never on From or any identity
header, and are counted in `freesbc_edge_admission_drops_total` (§7.4, §7.5,
§7.8a). Each drop except `register_aor_locked` (a dialog-less BYE or INFO and a `register_enumeration` drop included) is also a strike against its
source in the shield (`Server.admissionStrike`, `admission.go`, called from
`Server.dropSilently` (`admission.go`) with the request's transport): over
`shield.admission_ban` (default `50/5m`, hot) or its long stage `shield.admission_ban_long`
(default `30/1h`, the same strikes in a second fixed window of the same entry) the source IP (an IPv6 source: its /64) is banned for
`shield.ban` with reason `admission` (§14.1); the ban is UDP-only when the
strikes came over UDP, all-transport when they came over a stream transport,
so a scanner that stays under `shield.rate_limit` and
rotates its source port is cut off before parsing (issue #180). The long stage closes the fixed-window gap (issue #305): a source that stays under `n` per short window is still banned over `n` per hour. The remaining blind spot is a source under both thresholds (by default fewer than 31 drops in any hour), and a longer `admission_ban_long` window lowers that floor while raising false positives (a UDP phone with a lost binding sending OPTIONS keep-alives more often than every ~2 minutes) and the time an entry lives in the 16384-entry LRU. An enumeration drop is a strike because the `enumWindow` ends and the source starts again, and until then it keeps its whole rate allowance unbanned (`shield.register_ban` counts only REGISTERs carrying `Authorization`, so bare ones never reach it); the scope and exemptions are unchanged, so it opens no forgery path (forged out-of-dialog INVITEs already earn the same `udp_ip` ban). Trade-off: a NAT whose devices all hold stale accounts and none is registered is banned for `shield.ban` (UDP only over UDP) instead of blocked for REGISTER only; one registered device behind the IP exempts it, and there is no unban API. A `register_aor_locked` drop is never a strike: the lock is the accepted trade-off against a distributed brute force, the locked AoR may be a real user whose phone keeps retrying, and striking its source would widen the lockout from the AoR to that user's whole IP (issue #311). A carrier
source and any IP holding a registration binding on any port (`Location.HasIP`, `location.go`,
a per-IP binding count) are never struck, and a 2xx
REGISTER carrying a matching credential clears the source's admission strikes. A WARN once a minute
(`dropSummary`, `admission.go`, `admissionSummaryEvery`) summarises the
drops of that minute: admission drops, the malformed public reads that
`malformedStrike` struck and the failed connection setups that
`connectionStrike` struck, kept apart by kind (total with its three parts,
number of sources, the top source by combined count with its three parts). A
read the read filter dropped before the scan (banned, rate-limited), a
connection refused at accept, and an exempt source (carrier, registered IP,
a local source that named no client) are in no count. The tally holds
at most `maxSummarySources` (1024) sources, the rest only count in the totals
(a `+` after the source count marks that), and an interval with nothing to
report logs nothing. A public NOTIFY, REFER or MESSAGE that names no dialog or
subscription is answered 481 and never reaches the switch, so a made-up
To-tag cannot carry it past admission (in `Server.onInDialog`, `indialog.go`). Subscription
records are bounded per registration and in all (§15.1) and a SUBSCRIBE over
either bound gets 503, which is not a drop.

**Connection strikes** (`Server.connectionStrike`, `connstrike.go`, issue
#404). A public tls, ws or wss connection that fails before it can carry SIP
never reaches admission, so it is struck where the edge holds its source
(§7.1a): a TLS handshake that fails after the peer sent a byte
(`streamListener.prepare`), a ws/wss upgrade request that ends early, stalls
or outgrows `streamUpgradeMax` (`readUpgrade`), and a complete one that sipgo
will refuse (`upgradeRefused`, sipgo's own verdict on the buffered request).
The strike shares `shield.admission_ban` and its long stage with admission
drops and malformed reads (`shield.StrikeConnection`, offender reason
`connection`, ban reason `connection` when it makes the last strike); a stream
source completed a TCP handshake, so the ban covers every transport (kind
`ip`). Exempt: a connection on which the peer sent nothing (a TCP health check,
a port scan, a TLS client that closes after its handshake), a carrier source,
an IP holding a registration binding, and a local source (`localAddrSet`) that
named no client, so a same-host proxy is never struck. A ws/wss connection
whose upgrade request named a client in `X-Forwarded-For` strikes that client
(`streamListener.bindClient` runs first); the header of an incomplete request
is not trusted, so a local connection whose request never completed, or whose
TLS handshake failed, strikes no one. A client that fails the handshake
because it does not trust the certificate strikes like any other (an expired
or wrong certificate makes every retrying TLS client strike its IP until the
restart that loads a new one, which also clears the in-memory bans;
`docs/edge.md`, Known limitations). `slow` and `oversize` closes of an
established connection do not strike.

**Structural caps** (`OverLimit`, `internal/sip/structure.go`; issue #405).
The read filter bounds a message's bytes, not its shape: 24 KiB still holds
thousands of two-byte headers, hundreds of Via entries or one header of
24 KiB, each parsed again by the switch. After parsing, a public message is
held to fixed caps (constants, no config key): 100 header fields
(`maxHeaders`), 20 Via entries (`maxVia`), 20 Route entries (`maxRoute`), 20
Record-Route entries (`maxRecordRoute`) and 8 KiB per header
(`maxHeaderLine`). They count what sipgo parsed, which is what FreeSBC
forwards: sipgo writes one header line per parsed header, so each entry of a
comma-separated Via, Route, Record-Route or Contact list counts once, toward
its own cap and the total. sipgo v1.6.0 splits a Via list only after a
parameter, so a list of parameterless entries is one parsed Via, and each
comma left in it counts as one more entry (`viaEntries`,
`internal/sip/structure.go`). A folded header is one header. sipgo keeps no
raw header line, so a header's length is measured as sipgo writes it back
(name, `: ` and value, without the CRLF), through the header's own
`StringWrite` into a counter (`lineLen`, `internal/sip/structure.go`; no line
is built, though a Via's `StringWrite` builds its value string). That is the
line the switch parses, not the line read: whitespace sipgo trims (around
the colon, at either end of the value, and the break and indent of each
fold, joined as one space) is not counted, so a line read can be longer than
its measure by that whitespace, which is never forwarded and which the
message size caps bound; a list sipgo splits (Via after a parameter, Route,
Record-Route, Contact) is measured one entry at a time; a typed header is
measured as re-serialised, a compact name in full (`m:` as `Contact:`). Any
other header, a comma list included, is measured as read. A message over
several caps reports the first of Via, Route, Record-Route, header line and
headers, the count being the longest header's length for the header line.
The numbers: a browser INVITE (JsSIP, SIP.js, with Chrome's full audio offer)
carries about 15 headers and a carrier INVITE with its identity headers fewer
than 50; AudioCodes' default message policy allows 64 header lines, and 100
leaves room for the per-entry count. Max-Forwards (70) only bounds the hops;
a real carrier path is a handful of proxies. A dialog's route set mirrors its
Record-Route list, and the same AudioCodes policy allows 20 Record-Route
entries, so Via, Route and Record-Route take 20 each. The longest legitimate
headers are a digest `Authorization` or `Proxy-Authorization` (up to about
1 KiB), a STIR/SHAKEN `Identity` (a PASSporT of 500 to 900 bytes with its
parameters, more with rich call data) and a `Contact` with `+sip.instance`,
`reg-id` and GRUU parameters; AudioCodes' default policy allows 4096 bytes per
header, and 8 KiB is twice that. A message carrying a header near 8 KiB
cannot cross the private UDP socket anyway (sipgo's send ceiling, raised to
8 KiB per message, `raiseUDPSendLimit`, `edge.go`), so what the header-line
cap adds is the drop and the strike at the edge, before any handler reads
the message.

The check reads the parsed message, so it covers udp, tcp, tls, ws and wss
alike, at two places: a request on a public socket in `guard`, after
`CheckScanner` (`Server.requestOverCap`, `structcap.go`), and a public
party's response to a request forwarded for the switch (`respToSwitch`) in
`relayResponseHide` (`forward.go`), before anything is relayed
(`Server.responseOverCap`, `structcap.go`). The private socket is never
checked, and nothing FreeSBC adds counts: the `X-FreeSBC-Arrival` stamp is
put only on the private socket's requests, and `guard` strips every
`X-FreeSBC-*` header before the check. A request over a cap is dropped with no response. A response is not
relayed: the relay loop treats it as one that cannot be routed back
(`errResponseDropped`, `forward.go`) and keeps waiting, so the switch's
transaction ends on its timer. Each drop is a `malformedStrike`
(`admission.go`): the `shield.admission_ban` budget, offender reasons
`malformed_udp` and `malformed`, the same exemptions (a carrier source or an
IP holding a binding is dropped but not struck), the same ban scope, and the
malformed count of the once-a-minute drop summary. Drops are counted in
`freesbc_edge_structure_drops_total{limit}` and logged at Debug, with one WARN
a minute (`Server.structWarn`, `edge.go`). One message is not checked: a
CANCEL that sipgo matches to an INVITE server transaction is answered by sipgo
before any handler, but never forwarded: FreeSBC builds its own CANCEL from
the INVITE it sent (`sendCancel`, `invite_leg.go`).

**Call-path credential check** (`credentialMismatch`, `credentialcheck.go`).
A binding exists only after a 2xx to a REGISTER proved by a digest username
(`bindingProof`, §7.4), so a source admitted as a registration is an account
holder; without a check it could guess other accounts' passwords through the
switch's challenge of INVITE, MESSAGE or SUBSCRIBE, which nothing counts. For
an out-of-dialog INVITE (`onInvite`, after `admitPublicInvite` returns
`srcClient`), MESSAGE or SUBSCRIBE (after `admitPublicOutOfDialog` admits the
source as a registration; a source that is also a carrier counts as the
registration), every `Authorization` and `Proxy-Authorization` username
(`fsip.DigestIdentity`) must be the digest username of a live binding at that
exact transport and IP:port (`Location.HasDigestUser`, which compares
`Binding.DigestUser` as `credentialMatches` does and, unlike `SourceBinding`,
never falls back to another binding). An unparsable or empty username fails
too. Otherwise the edge answers 403 itself and forwards nothing. The INVITE
refusal runs before `admitEarly` and `beginDialog`, so it takes no session
slot, `invite_rate_limit` token or media port, and goes through `rejectInvite`
(`credential_mismatch`). `Binding.DigestUser` is set from the REGISTER's
digest username when `credentialMatches` held (under
`edge.allow_register_auth_mismatch` it is the digest username, not the To
user) and kept by `Location.Put` across a refresh that proved nothing by
credential. A request with no credential, a carrier-only source and any
in-dialog request are not checked. It is a refusal and not a strike on
purpose: a binding for another account needs a 2xx to a REGISTER with that
account's credential, which `register_ban_aor` already bounds; nobody is
banned, so a shared NAT pays nothing; and a forged UDP datagram naming a
victim's socket can only be refused, never strike or ban the victim. Each
refusal counts in `freesbc_edge_credential_mismatch_total{method}` and logs at
Debug (method, transport, source, the offending username; never a nonce or
response), with one WARN a minute (`credWarner`).

**Carrier transports** (`carrierconn.go`, `carrierFor`). A carrier's resolved
address is a carrier source only on that carrier's own transport, so a tls
carrier's IP over UDP (or a udp carrier's over TLS) is dropped like any
stranger; `edge.carrier_sources` stays IP-only on every public transport. A
tls carrier's certificate is verified against the configured host name with
TLS 1.2 or later, from `ca_file` alone when set (else the system roots), and a
failure refuses the call; there is no skip-verify key. FreeSBC dials only
addresses it resolved for a carrier of that transport, never a client's
(`requireFlow`), and the sipgo user agent's own TLS config trusts no root, so a
connection sipgo would dial itself cannot succeed. Connections FreeSBC opens
carry the same caps, framing, deadlines and rate token as accepted ones.

**The switch is never an open relay.** A request from the switch is delivered
only to a registered client (a valid `fsbc` token) or to an `edge.carriers`
destination, chosen by Request-URI (`Server.classifySwitchRequest`, `carrier.go`);
anything else is answered 404. There is no AoR fallback. A carrier request to
the switch always goes to `<node IP>:switch_carrier_port`, never to the client
port, so unauthenticated carrier traffic cannot reach the switch's
authenticated profile (§6).

**Shield.** Every read on a public socket is charged in the read filter
(`Shield.AllowRate`, `shield.go`, steps 1-2 below as `Shield.CheckFrom`, `shield.go`,
composes them), and every parsed request then runs through `Shield.CheckScanner`
(`shield.go`) in `guard`, which knows the source port: the ban re-check
and step 3. The private socket is trusted and bypasses the shield. In order:

1. A banned source is dropped.
2. A rate limit: `shield.rate_limit` (default `20/s per_ip`), or
   `shield.carrier_rate_limit` (default `200/s per_ip`) when the source is a
   carrier source (the predicate reads the carrier directory snapshot, so it
   follows DNS). Charged per datagram or frame, before parsing, parsable or not.
   A token bucket whose capacity equals the rate, per source: an
   IPv4 address (4in6 unmapped) or an IPv6 /64, and per transport class
   (`rateKey`, `ratelimit.go`): datagrams (udp) have one bucket, the stream
   transports (tcp, tls, ws, wss) another. A datagram source address is
   forgeable and a stream source has completed a handshake, so a forged
   datagram flood naming a victim's IP cannot drain the bucket that the
   victim's connection (its new-connection charge, each message, each WS
   frame) is charged to. When the IP bucket is empty and the limit is
   `per_ip`, `Shield.AllowRate` asks the edge's vouched predicate (built in
   `Server.Run`, `edge.go`): a live registration binding at exactly that
   transport and IP:port (`Location.HasSource`), or exactly a resolved
   `edge.carriers` address on that transport (`carrierSnapshot.isAddress`,
   `carrierdns.go`). A vouched socket is then charged to a second bucket,
   keyed on the exact socket and the class, with the same rate, so a proven
   socket keeps its rate during a flood that names its IP, each phone behind
   one NAT has its own floor, and a registered abuser is bounded by its IP
   bucket plus its floor (twice the rate). The predicate runs only on a
   denial and with no limiter lock held. A global (`per_ip` off) limit is one
   bucket with neither split nor floor. The buckets are an LRU capped at
   65536 (`bucketCap`, P2-SHD-002); beyond that the least recently used
   bucket is evicted and restarts full, a lenient reset and never a lockout
   (a ceiling above this per-source fairness is a separate global-budget
   concern).

   What this does not protect: a forger that names the exact socket of a
   vouched source (a UDP carrier on its well-known port, a client with a
   fixed public port) still shares that socket's floor; a source with no
   live binding (a first REGISTER, an expired binding, a NAT rebinding to a
   new port) and the IP-only `edge.carrier_sources` over UDP (any port would
   match, so they are never vouched) can still be starved by a forged flood
   of their IP; and a `per_ip`-less limit is one global bucket.
3. A **scanner User-Agent** is dropped — but only after the rate limiter has
   had its say, because the User-Agent is a client-controlled "ban me" signal
   that must not be allowed to skip the limiter. A carrier source is exempt
   from the scanner check, so a forged User-Agent cannot get a carrier banned.
   For any other source, what else happens depends on the transport
   (P2-SHD-001):
   - **tcp, tls, ws, wss**: the source IP (an IPv6 source: its /64) is
     banned for `shield.ban`. A handshake proved the source address.
   - **udp**: only the exact source socket (IP:port) is banned, in a separate
     table, for at most **1 minute** (`socketBanMax`, `shield.go`). One
     forged datagram therefore cannot lock out a victim's IP, and a forged
     flood that fills the socket table cannot stop real scanners' IPs from
     being banned.
   - **unknown transport, or no port**: drop only.

Signatures are 11 exact substrings (`scannerSignatures` (`scanner.go`):
`friendly-scanner`, `sipvicious`, `sipcli`, `sip-scan`, `sundayddr`,
`vaxsipuseragent`, `sipsak`, `iwar`, `sivus`, `smap`, `pplsip`), matched
case-insensitively — deliberately specific, with no bare "scanner" substring
that could match a legitimate product. **Scanner heuristics are User-Agent
only.**

**Bans.** A scanner ban lasts `shield.ban` (default 1 h) and lives only in the
shield's in-memory table, which is capped at **65536** entries (`banCap`,
`banlist.go`) with an overflow counter. A re-ban extends an existing ban to
the later of the two expiries and never shortens it (P2-SHD-008). Ban keys are
`bucketKey`s (an unmapped IPv4 address, an IPv6 /64), and every lookup unmaps
its argument, so `::ffff:192.0.2.1` is seen as `192.0.2.1` (P2-SHD-009).
A carrier source is never blocked by a ban hit (`BannedFrom`, `Banned`), so a
carrier address inside a banned /64 stays reachable. A ban also closes the banned source's
tcp/tls/ws/wss connection: `guard` closes the one the banning request came on,
and the read filter closes any other on its next read (`Server.closeStream`,
`edge.go`, P2-SHD-006). An idle connection opened before the ban stays open
until it next sends. There is no kernel enforcement and no API that lifts a
ban.

**Strike bans** (`Shield.Strike`, `offenders.go`). A plane may report a
source's failures as strikes; over the reason's threshold the source key (an
IPv4 address, an IPv6 /64) is banned for `shield.ban` with the reason as the
ban reason. The reasons
are `register` (`shield.register_ban`, default `10/10m`, hot, long stage
`shield.register_ban_long`, default `20/1h`): a failed
REGISTER credential attempt (§7.4), also counted per AoR
(`shield.register_ban_aor` and `shield.register_ban_aor_long`, `Shield.StrikeAOR`; a lock, not a ban, §7.4);
and `admission` (`shield.admission_ban`,
default `50/5m`, hot, long stage `shield.admission_ban_long`, default `30/1h`; malformed reads and failed connection setups share its budget): a public request dropped by edge admission (§7.5), a dialog-less BYE or INFO included.
`Shield.StrikeOn(src, reason, transport)` scopes the ban by transport: a
strike from UDP is counted under the offender reason `admission_udp` and
bans the IP in a separate table (`udpBans`, kind `udp_ip`) that only
`BannedFrom(..., "udp")` consults, so the read filter drops that IP's
datagrams while its TCP, TLS, WS and WSS accepts and reads go through; a
strike from tcp, tls, ws or wss is counted under `admission` and bans the
source on every transport (`bans`). The counts never add, and a narrower ban never
replaces a wider one (separate tables). A separate table also keeps a forged
UDP flood from filling the all-transport table. Strikes are counted per source key (IPv4
address, IPv6 /64) in two fixed windows (`strikeStage`, a short and a long one)
from their own first strike, over either of which the source is banned, in an LRU of at
most 16384 entries (`offenderCap`), so a flood of sources only forgets the
oldest; a carrier source is never struck; a success clears the counts of both stages
(`ClearStrikes`). Strikes on a forgeable transport are the caller's to make
safe: the REGISTER guard counts only an attempt whose nonce FreeSBC relayed
to that source in a challenge, so a forged UDP datagram can neither ban a
victim nor push forged addresses into the ban table (#17). The admission
strike has no such proof (a dropped request is by definition unanswered),
so a UDP strike can only ever ban the IP on UDP, and relies on the window
threshold, the offender cap and the exemptions for carriers and registered
IPs; a sustained forged flood naming an unregistered, non-carrier address
can silence it, and for IPv6 its whole /64, on UDP for `shield.ban`, never
on a stream transport. `GET
/api/shield/offenders` lists the sources with strikes in an open window of either stage.

**An IPv6 ban covers the /64** (#312). Strike counts, rate buckets and
connection caps already treat a /64 as one source (normally one subscriber
LAN), and a ban keyed by single /128 let a /64 rotating addresses past a
threshold get a request through per new address and fill `banCap` alone, after
which new bans failed open. The ban tables are keyed by `bucketKey`, so one
entry covers the /64; `GET /api/shield/bans` lists it as the prefix. Trade-off:
any other host in the same /64, a registered client included, is blocked too
(carrier sources excepted), and a forged UDP datagram flood naming an address
can silence that address's /64 on UDP (never its tcp, tls, ws or wss). A UDP
socket ban stays per IP:port.

**Every denial is a silent drop.** A scanner never gets confirmation that the
SBC exists.

**Message and body limits.** Reads are capped at 24 KiB, and a public
message at 100 header fields, 20 Via, Route and Record-Route entries each
and 8 KiB per header (structural caps, above); SDP is capped at
16 KiB with at most 16 media sections, 256 attributes per level and 128
payload types; REGISTER AoR user parts are capped at 128 characters and hosts
at 255, with a character allowlist that excludes CR/LF; `fsbc` tokens are
capped at 64 characters; ICE tokens are sanitised to the ice-char set. At most
`maxEarlyPerSource` (`invite.go`; 64) INVITEs per public source IP may hold
anchored media without an answer; one more is refused 503 (§7.1). Carrier
sources are exempt from that cap and bounded by `shield.carrier_rate_limit`.
Globally, `shield.max_sessions` caps the calls holding a slot (default: what
`rtp` can anchor) and `shield.invite_rate_limit` bounds new INVITEs; an
admitted peer over either gets 503 + `Retry-After` (§7.1).
The binding table holds at most 20000 bindings and 10 per AoR
(`defaultMaxBindings`, `location.go`, `defaultMaxPerAOR`, `location.go`).

**Admin.** One bcrypt-checked admin login over the WebUI, `/metrics` and every
`/api/*` route, accepted as a session cookie (browser, §13.4) or Basic
credentials (Prometheus, curl), with `/healthz` the only unauthenticated API
route (`/api/login` and `/api/logout` are the sign-in itself, and the login
page and its four assets are served without credentials, §13.7). bcrypt cost
≥ 10 is enforced at config load. A request with no credentials is refused
before any bcrypt work and not counted as a failure. Failure limiting is
10/minute per IPv4 address or IPv6 /64, shared by Basic and `/api/login`,
reserved before bcrypt so concurrency cannot exceed it; credentials already
verified and live sessions keep working while their source is locked out
(§13.4). A non-loopback `admin.listen` is a **hard validation
error** unless `admin.allow_remote: true`, which in turn requires the
top-level `tls` and serves HTTPS. `Cache-Control: no-store` on every response
but `/healthz`; `nosniff`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer` on every response.

*Auth model (decision, #200, supersedes #120).* #120 kept HTTP Basic Auth with
no login page, no logout and no idle timeout. That left the WebUI behind the
browser's native dialog, which does not follow the design tokens, cannot log
out and is handled badly by password managers. #200 adds a cookie session for
the browser only: a login form posting to `POST /api/login`, an in-memory
session (idle 30 min, absolute 12 h, at most 8, `sessionIdleTimeout`,
`admin/session.go`, `sessionMaxAge`, `admin/session.go`, `sessionMax`,
`admin/session.go`, §13.4) and
`POST /api/logout`. What is kept, and why: Basic Auth stays on `/metrics`,
`/api/*` and `/debug/pprof`, because Prometheus and curl cannot use a form;
the Host and Origin checks below stay as they are and are the CSRF defence
(with `SameSite=Strict`), so no token is added; the login reuses the same
limiter and audit events, so a session gives a guesser no extra budget; and the
`verifiedCreds` cache (**1 hour** after last use, `verifiedCredsTTL`,
`server.go`; §13.4) still serves Basic clients. A form that only collected
the password and sent `Authorization` from script was rejected: script would
have to hold the password, and the page's own assets would still need auth to
load. Limits: sessions are lost on restart; an open dashboard polls and so
keeps its session alive until the 12 h bound; a browser still holding cached
Basic credentials is not made to forget them by "Log out".

*Host check* (`guardMW`, `hostPolicy`, `guard.go`), on every route except
`/healthz`, before any auth work (no bcrypt, no limiter slot): a `Host` that
is not accepted gets **421 Misdirected Request**. That closes DNS rebinding
independent of the auth scheme: a rebound page still carries its own host
name. Accepted, case-insensitively and ignoring a trailing dot: the
`admin.listen` IP with the listen port; on a loopback listen also `localhost`,
`127.0.0.1` and `[::1]` with the listen port; each `admin.allowed_hosts` entry
with the listen port; and a bare host with no port only when the listen port
is the scheme default (443 with TLS, 80 without). `admin.listen` may be a
wildcard (`0.0.0.0` or `[::]`, which validation accepts with `allow_remote`);
then there is no single listen address to match, so any **IP-literal** `Host`
with the listen port is accepted (an IP literal cannot be DNS-rebound, since
rebinding needs a name) and names still need `allowed_hosts`.

*Origin check* (`guardMW`), on every method except GET, HEAD and OPTIONS,
before auth: `Origin` must equal `<scheme>://<request Host>` (`https` when
the listener serves TLS); with no `Origin`, `Sec-Fetch-Site: same-origin` is
accepted; anything else (foreign or `null` origin, cross-site or same-site
fetch metadata, neither header) gets **403**. Browsers always send `Origin`
on a same-origin `POST`, so the WebUI needs nothing; a script calling
`POST /api/config/validate`, `POST /api/drain` or `DELETE /api/drain` must
send a matching `Origin` header.

*Control socket* (§13.8): a local Unix stream socket served by `internal/admin`
in every run, with or without an `admin:` section, mode 0600. No password, no
token, and no Host/Origin checks apply there; instead `credListener` and
`controlAuthMW` (`controlsocket.go`) authorize the peer once at accept from its
kernel credential (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS), allowing
only uid 0 and `os.Geteuid()` and closing any other connection with **403**
before routing. Only the 16 read-only views and `/api/drain` are mounted;
`/api/config/raw`, `/api/config/validate`, login/logout, the WebUI and
`/debug/pprof/` answer **404**.

**Transport security.** TLS 1.2 minimum on every TLS surface (`tls`, `wss` and the
admin listener). Both use the one top-level `tls` identity; there is no client
certificate verification.

**Media.** SRTP/SRTCP replay protection is explicitly enabled (windows
64/128) — a replayed or tampered packet fails unprotect and is dropped, and
the call stays up. A datagram that is not RTP (or RTCP on an RTCP socket)
never reaches a latch (the sanity gate). Latching is fail-closed in strict mode until the signalling
plane arms it; on a loose leg a source signalling does not vouch for latches
only after `LatchProbation` consecutive packets of one stream (an
authenticated SDES packet excepted); after acceptance only a source signalling vouches for better
(the exact SDP address, then the SDP or SIP source IP) or an authorised
`Relatch` moves a latch, so an intruder that latched a loose leg first is
displaced by the endpoint's first packet (§8.4). Each allocation's media ports
start at a random pair and a released pair is quarantined for
`PortQuarantine`, so a call's ports do not predict the next call's (§8.2). The RTP-silence watchdog
refreshes its liveness timestamp **only after** a packet is proven genuine. The
WebRTC leg verifies the peer certificate against the signalled `a=fingerprint`
**inside the DTLS handshake** (`VerifyPeerCertificate`), so a mismatched peer
never reaches `legEstablished`, gets no SRTP keys and has no media relayed; the
relay additionally refuses to carry media for any leg whose fingerprint has not
been verified. The session is torn down on mismatch, logging neither
fingerprint. The fingerprint check does not pin the ICE-selected address:
§8.7 covers the separate denial path by which a party that holds the ICE pwd
or can observe the browser's checks on the media path can deny the browser
its media on an established call, or make the call fail before the leg is
established, without reading or injecting media. The RFC 7983 demultiplexer
drops everything that is not DTLS or SRTP, so a single hostile datagram
cannot tear down a live media path.
Keys are never copied across legs. SDES keys are generated by FreeSBC with `crypto/rand`, never copied across legs, and never logged: the edge log handler (`internal/edge/redact.go`) and the sipgo logger rewrite `inline:<key>` to `inline:[redacted]`, and `media.SDESKey` prints only its suite under every fmt verb.

**Topology hiding.** It covers every public leg. Every SDP body is
constructed, never derived, so the switch is never given a public endpoint's
address and a public party is never given the switch's; declined sections are
emitted with no attributes and no connection line. Signaling is enforced in
`hide.go` (§6.6): a carrier or a client sees only FreeSBC's public Via,
Record-Route and Contact; every Via the switch added, every foreign Route and
every `X-FreeSBC-*` header is removed; the host of From, To,
P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID, Diversion,
History-Info, Referred-By, Refer-To, Call-Info, Alert-Info and Error-Info is
rewritten to `public.ip` when it names `private.ip` or a switch node; and the
far end's responses to the switch get the switch's own Vias and URIs back. A
client additionally gets an allowlist of headers (Server, User-Agent,
Warning, `X-` and other `P-` headers, Path, Service-Route and
P-Associated-URI are dropped). A digest realm and the Call-ID are the
switch's own text and pass through unchanged (`docs/edge.md`).

**Credential handling.** The edge proxies REGISTER and its digest challenge
verbatim — for clients and for carrier registrations alike — and never holds a
credential; the edge never logs an Authorization header, a nonce or a password. `${ENV}` references in the config are expanded only in memory and
never written back. Parse errors cannot echo a secret because expansion runs
after the unmarshal, and validation errors are redacted back to the `${ENV}`
text, so neither `freesbc check` nor the admin `POST /api/config/validate` response can
be used to read an environment variable.

### 14.2 Deployment assumptions (not all enforced by the code)

- **A same-host proxy names its clients.** A ws/wss connection from a local
  address has its `X-Forwarded-For` trusted (§7.1a), so any process on the host
  that can reach the `ws` port can name an arbitrary client address and charge
  strikes to it. The `ws` port must not be reachable from outside the host, and
  a proxy on another host shares one source for every per-source limit
  (docs/edge.md).
- **In the single-IP layout the switch is identified by its source IP.** A
  forged switch source reaching the shared udp socket
  (`private.ip:<edge.listen.udp>`) takes the trusted path and skips the
  shield, and FreeSBC does not defend against this; ingress filtering is out
  of scope. The private-plane media ports are on the forwarded range too,
  latched strictly on the switch's signalled IP.
- **The private socket is trusted.** The switch is exempt from the shield
  entirely on `private.ip:5060`, and its requests are not rate limited. The
  socket must not be reachable from anywhere else. Trust is decided by the
  **local socket** a datagram reached, not by its source address (§7.1), so a
  datagram with the switch's exact source address that reaches a *public*
  listener — spoofed or not — is a public datagram: shielded, subject to
  admission, and never trusted. What still rests on the network: a host that
  can put a datagram on the private socket from a switch IP (a compromised or
  mis-firewalled private LAN) is the switch as far as the proxy can tell.
  Linux's weak host model would otherwise deliver a datagram addressed to the
  private IP and sent into the public NIC to the private socket, with a
  spoofed switch source; on Linux the private socket therefore carries a BPF
  ingress filter that accepts only datagrams received on the interface that
  owns `private.ip`, or on loopback (`privateSocketFilter`,
  `privatefilter_linux.go`, §7.1). The filter is a no-op off Linux, and the
  host settings (strict `rp_filter`, or a firewall rule dropping traffic to
  `private.ip` that did not enter on the private interface) remain the
  mitigation there; loose `rp_filter=2` is not sufficient. Switch traffic
  must arrive on the interface owning `private.ip`, or over loopback: VRF,
  asymmetric routing, tunnels and a runtime interface change are dropped
  silently (docs/edge.md, known limitations).
- **Carrier identity is the source address, with no SIP challenge.** A public
  request from an address inside a carrier source (a resolved `edge.carriers`
  address or an `edge.carrier_sources` prefix) is delivered to the switch's
  carrier port, which the switch is expected to serve without authentication.
  Over UDP the source is forgeable, so a forged datagram from a carrier's
  address inherits that trust: it can place an INVITE the switch's carrier
  profile accepts. Mitigate upstream (an ACL plus strict uRPF, RFC 3704, in
  front of public UDP) and on the switch (route carrier calls only to inbound
  dialplans; never trust FreeSBC's private IP on the client port, docs/edge.md).
  The code enforces none of this.
- **The HEP mirror carries what topology hiding removes.** A mirrored copy is
  the message as it crossed each socket, so it holds the switch addresses, the
  switch Via and Contact and the `fsbc=` tokens that never reach a carrier. HOMER
  11 does not authenticate HEP senders: put the collector on the private network
  or use `hep.transport: tls` with mutual TLS. Without `hep.redact_auth`, REGISTER
  digests and nonces are shipped (`docs/homer.md`).
- **Carrier sources follow DNS.** The addresses of a DNS-name `edge.carriers`
  entry are carrier sources and send targets for as long as they stay in the
  directory. There is no DNSSEC and no pinning, so whoever controls that answer
  can add a carrier source and redirect the carrier's calls to any public
  address. The clamp (`carrierAddrPolicy`, `carrierclamp.go`, §6.4) bounds
  where: never loopback, link-local, multicast, unspecified, FreeSBC's own
  addresses or a switch node's IP, and no private or CGNAT address unless
  `public.ip` is itself private. A carrier on a private network is written as
  a literal IP, which is never clamped.
- **The carrier registration token is deterministic and not secret**
  (`carrierToken` (`carrierreg.go`): SHA-256 over the switch node name and
  the switch's Contact). A party who can guess both can compute it. What it
  reveals to such a party is the switch's original Contact, via the restored
  Request-URI of a call it can place from a carrier source; the carrier path
  admits only carrier sources, which bounds who can try.
- **The switch is trusted** for all call logic, the registration database,
  carrier accounts and failover, and the preservation of the `fsbc=` Contact
  parameter into inbound Request-URIs. The opt-in interop test exists precisely
  to assert that sofia does preserve it.
- **`GET /api/config/raw` returns the config file verbatim** to an
  authenticated caller, deliberately. The mitigation is `${ENV}` references,
  authentication, and a private bind (or admin TLS).
- **The config file is the single source of truth**: a local user who can
  write it controls the SBC. Its permissions are not checked, and the admin
  API only reads it.
- The media plane has **no application-layer rate limiting**; its security is
  latch semantics plus SRTP authentication. Before a side latches, the
  destination IP of the relay is not the peer's choice: a client's is its
  signalling IP, a carrier's excludes the private classes and FreeSBC's own
  addresses on a public plane (§8.4). A call still reflects the switch's
  stream, one packet per packet, at the address the peer is allowed to name,
  until the silence watchdog fires.
- A stream connection with a live registration binding, a routed dialog or a
  carrier source is never closed for being idle (§7.1a); a registered client
  that goes silent keeps its connection, a descriptor and a goroutine until its
  binding expires or the connection fails. The per-source cap (256) is shared
  by everything behind one NAT address.
- There is **no operator unban**: a ban lapses only on expiry (`shield.ban`, or
  1 min for a UDP socket ban) or with a restart.
- Strict-mode latch arming compares the **source IP only**; there is no SSRC
  or payload-type validation.

---

## 15. Failure handling, cleanup and state convergence

### 15.1 Cleanup triggers per entity

| Entity | Cleanup trigger(s) | Bound |
|---|---|---|
| Edge dialog + media session + ports | a tag-matched BYE the far end accepted, the media watchdog (then BYE to both ends, `Server.byeBothEnds`, `indialog.go`), an established browser leg's ICE Failed (then `Server.byeBothEnds`, `indialog.go`), `dialog.endUnlessUp` on a failed INVITE (`dialog.go`), at shutdown `Server.byeOnShutdown` (`edge.go`; confirmed calls, BYE to both ends) then `dialogTable.closeAll` (`dialog.go`) | early dialogs bounded by `inviteTimeout` (5 min, then CANCEL + 408); confirmed ones by `rtpSilenceTimeout`, or for a browser leg whose peer stops answering checks by ICE Disconnected + Failed (35 s) |
| Edge in-flight attempt | `untrack` on handler return, or `cancelSeries` on CANCEL / backstop | the series context |
| Client binding | un-REGISTER, `granted <= 0`, WebSocket close, expiry + the 30 s prune ticker | the registrar's granted lifetime |
| Subscription record | a terminated NOTIFY, a 481, a non-2xx final to the first SUBSCRIBE, removal of its registration binding (`Location` hook), `subTable.prune` on the 30 s ticker, `closeAll` at shutdown | 32 per binding, 20000 in all (503 + `Retry-After: 30` beyond); deadline granted `Expires` + 32 s |
| Carrier registration | a 2xx to the switch's `Expires: 0` REGISTER, expiry + the 30 s prune ticker (`carrierRegTable.prune`, `carrierreg.go`) | the expiry the carrier granted in its 200 |
| Switch node cooldown | `Recover` on any final response, or lazy expiry | `switchCooldown` (30 s) |
| Switch node REGISTER breaker | `RegisterAnswered` on any response; open for `registerBreakerBackoff` (30 s, 1 m, 5 m) after 3 consecutive unanswered attempts, one half-open probe at a time | `registerBreakerThreshold`, `registerBreakerBackoff` (`cooldown.go`) |
| Carrier DNS entry | refreshed when its cache window passes; a failed refresh keeps the last good set | 300 s, or 10 s after a failure |
| WebRTC leg | `WebRTCSession.Close`, establishment failure, fingerprint mismatch, an established leg's ICE Failed | the establishment deadline (30 s), or ICE Disconnected + Failed (35 s) on an established leg |
| Shield ban | lazy expiry on lookup, the 1-minute prune tick, process exit | `shield.ban` (default 1 h); a UDP socket ban at most 1 min |
| Rate-limit bucket | prune of buckets idle for their own refill interval; LRU eviction at 65536 buckets | the bucket's interval (1 s for `N/s`, 1 min for `N/m`, 1 h for `N/h`) |
| Enumeration-limiter entry | LRU eviction at 4096 sources; its window restarts on the next rejection | `enumWindow` (10 min) |

### 15.2 Timeouts, in one place

Only `shield.*` and the other config keys are tunable; every timer below is a
code constant.

| Timeout | Value | Scope |
|---|---|---|
| `rtpSilenceTimeout` (`edge.go`) | 5 min | media silence; for a plain call, or a browser call whose ICE checks still answer, the automatic reclaim of a confirmed call whose media stopped |
| `switchCooldown` (`edge.go`) | 30 s | a switch node that answered nothing is skipped while alternatives exist |
| `switchRetireGrace` (`switchreload.go`) | 5 min (`inviteTimeout`) | the least time a switch node a reload removed stays retiring; it is dropped only after `cancelLinger` (32 s) unused as well (§7.6) |
| `ack2xxDrainWait` (`edge.go`) | 8 s | how long `drainAcks` reads an INVITE server transaction's ACKs after a 2xx final (§7.8); a non-2xx keeps it to the transaction's end |
| `udpSIPReadBuffer` (`sockbuf.go`) / `udpSIPWriteBuffer` (`sockbuf.go`) | 8 MiB / 1 MiB | requested kernel receive and send buffer of each UDP SIP socket (§4.3); capped by the host's sysctl |
| `udpServingTimeout` (`edge.go`) | 5 s | startup: every UDP listener pooled by sipgo before `ready` closes (§4) |
| `streamHandshakeTimeout` | 10 s (`stream.go`) | a new tls/wss connection's TLS handshake, a ws/wss connection's HTTP upgrade request (§7.1a; on a public listener a timeout after the peer's first byte is a connection strike, §14.1), and the dial plus handshake of a connection FreeSBC opens to a tcp/tls carrier (§6.10) |
| `streamIdleTimeout` | 60 s | a stream connection silent this long and in no use (no binding, dialog or carrier source) is closed; an in-use one is re-armed |
| `streamMessageTimeout` | 15 s from the message's first byte | one SIP message or WebSocket frame must arrive complete (slow-loris guard) |
| `streamWriteTimeout` | 10 s | one write to a stream client |
| `wsPingInterval` / `wsPongTimeout` (`stream.go`) | 30 s / 10 s | a ws/wss connection is pinged every 30 s from the end of its upgrade and closed (`no_pong`) when no pong follows a ping within 10 s, whatever it carries (§7.1a) |
| `streamMaxConnsPerIP` / `streamMaxConns` / `streamMaxCarrierConns` | 256 / 10000 / 1024 | open stream connections per source (an IPv6 /64), in all for public sources, and in all to and from carriers (dialed, or accepted from a carrier source), which do not count against the 10000 |
| `registerTimeout` (`edge/register.go`) | 32 s | one whole REGISTER series, client or carrier |
| `ackTimeout` (`edge.go`) | 32 s (Timer H) | an answer owed in an ACK that never arrived: the call is ended with a BYE to both sides (§7.9a) |
| `sessionCapRetryAfter` (`invite.go`) | 5 s | `Retry-After` of a 503 for a full session cap |
| `drainRetryAfter` (`invite.go`) | 30 s | `Retry-After` of a 503 refused because the edge is draining or shutting down |
| `shutdownByeWait` (`edge.go`) | 2 s | graceful shutdown: the wait for the BYEs `byeOnShutdown` sends to both ends of every confirmed call, before the listeners close (§4.5); each BYE's own transaction is still bounded at 5 s |
| `capWarnEvery` | 10 s per reason (`invite.go`) | spacing of the session-cap / invite-rate WARN lines |
| `inviteTimeout` (`invite.go`) | 5 min | one whole call setup (client, carrier and switch-originated paths, and re-INVITE) |
| `cancelDrain` (`invite_leg.go`) | 300 ms | inline wait of the pump (or the re-INVITE relay) for the far end's final response after a CANCEL |
| `cancelLinger` (`invite_leg.go`) | 32 s (`maxCancelLingers` 4096) | how long a cancelled INVITE's client transaction is kept in the background to match a late final (a 2xx is ACKed and BYEd; for an abandoned re-INVITE, ACKed only); a final ends it early |
| CANCEL / `ackThenBye` BYE / BYE after media end | 5 s each (`Server.sendCancel`, `invite_leg.go`, `Server.ackThenBye`, `invite_leg.go`, `Server.sendMiddleBye`, `indialog.go`) | one transaction |
| INVITE client transaction after a 2xx | Timer M, 64·T1 (32 s; sipgo; hook in `Server.watch2xx`, `invite_leg.go`) | relaying 2xx retransmissions; a later fork's 2xx is ACKed and BYEd |
| in-dialog (BYE/INFO/NOTIFY/REFER/MESSAGE/PRACK/UPDATE), SUBSCRIBE, out-of-dialog MESSAGE and carrier OPTIONS | 32 s (`Server.onInDialog`, `indialog.go`, `Server.relaySubscribe`, `subscribe.go`, `Server.forwardInSubscription`, `subscribe.go`, `Server.onMessage`, `edge/message.go`, `Server.optionsToCarrier`, `carrier.go`) | `forwardAndRelay` |
| `subExpiryMargin` (`subscribe.go`) | 32 s | how long a subscription record outlives its granted expiry; a pending record lives twice that |
| `subDefaultExpires` (`subscribe.go`) | 1 h | the lifetime assumed when neither the 2xx nor the SUBSCRIBE carries `Expires` |
| `subCapRetryAfter` (`subscribe.go`) | 30 s | `Retry-After` of a 503 for a full subscription table |
| `subCapWarnEvery` (`subscribe.go`) | 30 s per cap | spacing of the subscription-cap WARN lines |
| carrier DNS cache | 300 s (`carrierDNSTTL`, `carrierdns.go`) | a good SRV/A/AAAA answer |
| carrier DNS negative cache | 10 s (`carrierDNSNegTTL`, `carrierdns.go`) | a failed or empty lookup; the directory checks for expired entries every 5 s |
| carrier DNS lookup | 3 s (`carrierLookupTimeout`, `carrierdns.go`) | one DNS query |
| `tlsCheckInterval` (`tlsholder.go`) | 10 min | periodic reload check of the top-level `tls.cert` and `tls.key` files (§12.5) |
| `healthInterval` (`admin/health.go`) | 5 s | the admin health tracker's own evaluation tick (§13.6) |
| `ackMissThreshold` (`app/health.go`), `ackMissWindow` (`app/health.go`) | 3 misses, 10 min | when `ack_missed:<plane>` is raised and cleared |
| `ackMissWarnEvery` (`ack.go`) | 1 min per plane | spacing of the missed-ACK WARN lines |
| `ackTimeout` (`ackBudget`) | 32 s (`edge.go`) | also the wait for a 2xx ACK before `ack_timeout` ends the call (`ack.go`) |
| `banCapQuiet` (`app/health.go`) | 60 s | how long `BanAddsRejected` must stand still before `shield_ban_cap` clears |
| `shield.ban` | 1 h (config); a UDP socket ban at most 1 min (`socketBanMax`) | a scanner ban, a `register_ban` ban and an `admission_ban` ban |
| shield prune tick `Shield.pruneLoop` (`shield.go`) | 1 min | expired bans, idle rate-limit buckets, and offender and AoR entries whose stages have all ended (an unexpired lock stays) |
| binding / carrier-registration / subscription prune tick | 30 s (`Server.Run`, `edge.go`) | expired bindings (memory only; lookups already hide them), expired subscription records, and retiring switch nodes nothing has used for `cancelLinger` (§7.6) |
| `enumWindow` | 10 min, from a source's first counted rejection | the REGISTER enumeration limit (§7.4) |
| `shield.register_ban` window | 10 min (config), from a source's first strike | the REGISTER credential guard (§7.4) |
| `shield.register_ban_aor` window and lock | 10 min (config) from an AoR's first strike; a lock lasts `shield.ban` | the per-AoR REGISTER drop (§7.4) |
| `shield.admission_ban` window | 5 min (config), from a source's first admission drop | the admission-drop ban (§7.5, §14.1) |
| `shield.register_ban_long` window | 1 h (config), from a source's first strike | the long stage of the REGISTER credential guard (§7.4) |
| `shield.register_ban_aor_long` window | 1 h (config) from an AoR's first strike | the long stage of the per-AoR REGISTER drop (§7.4) |
| `shield.admission_ban_long` window | 1 h (config), from a source's first admission drop | the long stage of the admission-drop ban (§7.5, §14.1) |
| `regNonceTTL` | 15 min (`regguard.go`) | how long a challenge nonce relayed to a source keeps its attempts countable |
| `regReplayWindow` | 40 s (`regguard.go`) | how long after a challenge a UDP credential retry on the challenged branch counts as a replay sipgo absorbs |
| `media.LearnDelay` (`media/session.go`) | 3 s | a loose latch keeps sending to a plausible SDP address before switching to another learned port (§8.4) |
| `media.LatchFallback` (`media/session.go`) | 1 s | a latched source silent this long yields to a vouched source of equal or lower rank (§8.4) |
| `media.LatchProbationIdle` (`media/session.go`) | 2 s | an unvouched source's probation run (`LatchProbation`, 3 packets) restarts after this much silence (§8.4) |
| `media.PortQuarantine` (`media/portpool.go`) | 2 s | a pair released at a session's end is passed over by allocations while another pair is free (§8.2) |
| WebRTC establishment | 30 s (`WebRTCLeg.Start`'s default (`webrtcleg.go`); the edge passes none) | ICE **and** DTLS together, including the fingerprint check inside the handshake |
| WebRTC ICE connection state | 10 s / 25 s (`iceDisconnectedTimeout` / `iceFailedTimeout`, `webrtcleg.go`) | the ICE-Lite agent's disconnected and failed timers, set explicitly with `WithDisconnectedTimeout`/`WithFailedTimeout` (35 s from last check to Failed); `Disconnected` ends nothing, `Failed` on an established leg closes the media session with `CloseICEFailed` (`reason=ice_failed`); tests shorten both with `Server.setICETimeout` (`edge.go`) |
| config reload debounce `reloadDebounce` (`reload.go`) | 200 ms | fsnotify coalescing |
| admin read-header / read / write / idle | 5 / 30 / 30 / 30 s | HTTP (`Server.newHTTPServer`, `server.go`, and `Server.newControlHTTPServer`, `controlsocket.go`) |
| admin shutdown drain `adminShutdownTimeout` (`controlsocket.go`) | 5 s | in-flight HTTP requests on both the TCP and control-socket doors |
| `controlProbeTimeout` (`controlsocket.go`) | 500 ms | liveness dial when checking whether an existing control socket file is stale |
| `controlClientTimeout` (`controlclient.go`) | 5 s | default per-request timeout in `ControlClient` (`DialControl`) |
| `runtimePoll` (`app/runtimectl.go`) | 200 ms | how often `--wait` of `status`, `reload` and `drain on` asks again |
| admin auth-failure window | 1 min | 10 failures per source |
| admin verified-credential memory | 1 h after last use | at most 16 entries |
| `sessionIdleTimeout` (`admin/session.go`) | 30 min after the last request | an admin session cookie (§13.4) |
| `sessionMaxAge` (`admin/session.go`) | 12 h after login | the absolute bound on an admin session, whatever its activity |
| `sessionMax` (`admin/session.go`) | 8 live sessions | a login past the cap evicts the oldest |

### 15.3 Component fatal errors

A fatal error from the edge server or the admin server cancels the errgroup
context; every other member then suppresses its own error, so `app.Run`
returns exactly the first error and the process exits 1. The config watcher is
**never** fatal — it logs and returns nil, which means a dead fsnotify watcher
silently disables reload for the rest of the process and there is no metric or
API signal for it.

A panic in a SIP handler, in a media relay goroutine or in an admin HTTP
handler is contained by the umbrellas in §11.5; the process survives. A media
relay panic kills exactly one session.

### 15.4 Specific convergence cases

**Media silence.** The watchdog closes the session, which closes `Done`. The
per-dialog watcher calls `dialog.end(endRTPSilence)`, which closes the media
session, releases both port pairs, folds the stats into the process counters,
counts the reason and logs `"call ended"` (`reason=rtp_silence`), and then
sends a BYE to each endpoint on behalf of the other.

**Transaction timeouts.** An edge in-dialog request that never answers ends at
32 s, and for BYE that failure is converted into a **200** to the requester
plus one stateless re-send. A call-setup series ends at `inviteTimeout`.

**Call-ID collision.** `dialogTable` groups records by Call-ID and matches
every in-dialog request on both tags, so an INVITE that reuses a live call's
Call-ID opens a new record beside it and can never end the other call.
`dialogTable.begin` (`dialog.go`) refuses only a second **early** record
with the same Call-ID and caller tag (a merged request), which `beginDialog`
answers **482** (503 once shutdown has closed the table).

**Expired bindings.** An expired client `Binding` is invisible to `ByToken` and
`ByAOR` immediately (the predicate is checked on lookup), so an inbound call to
it 404s before any prune runs; the 30-second ticker reclaims memory and
republishes `freesbc_active_registrations`. A binding table that is full fails
the `Put` while the registration still
succeeded upstream, so the client believes it is registered and refreshes
normally while inbound calls 404. An expired carrier registration is likewise
invisible to lookup at once: a carrier request naming its token is then
treated as addressed to the DID (hash-user pool, Request-URI unchanged) with a
WARN.

**Carrier registration across a restart.** The token is derived from the switch
node and its Contact, so the Contact a carrier already holds survives a FreeSBC
restart. The table is empty until the switch's next REGISTER refresh restores
the binding; a carrier call that arrives first carries an unknown token and is
delivered by DID (§6).

**Carrier DNS outage.** A failed refresh keeps the last good addresses, so a
resolver outage never turns a carrier's source address into `unknown`. A DNS
failure at startup is not fatal: the carrier has no address until a lookup
succeeds, its source is not recognised and its calls are dropped by admission,
and a request for it from the switch is answered 503.

**Cooldown recovery.** A switch node recovers on **any** final response;
otherwise a cooldown simply expires. Because cooldown is skip-if-alternatives,
a fully cooled pool is dialled in its normal order rather than refused.

**Reload with a bad config.** `Load` fails, or the edge refuses the
candidate's switch nodes or carriers (`Server.PrepareReload`, §4.4), or either panics, the error is logged as
`"config reload failed, keeping previous config"`, and the previous snapshot
stays published with the edge unchanged. A reload that edits a restart-only setting is published, and
the edge keeps acting on its startup values (§4.4). Every media pool reads
its parameters once per allocation, so in-flight calls are unaffected in any
case (audit P2-MED-009).

**Media port exhaustion.** The edge answers **503** and increments
`freesbc_media_port_allocation_failure_total`.

**An answered call that cannot be anchored.** The edge completes the SIP
dialog and immediately tears it down with `Server.ackThenBye` (`invite_leg.go`),
then answers the near side 488.

---

## 16. Non-goals and unsupported behaviour

Stated because the code establishes them, not as future work.

**Media**

- **No transcoding.** No codec conversion, no repacketization, no `a=ptime`
  emission, no payload-type rewriting. An answer that renumbers a codec is
  rejected rather than bridged.
- **SDES is opt-in and TLS-only by default.** `edge.srtp` and a carrier's `srtp`
  default to `off`, where `a=crypto` is ignored. A leg whose signaling is not
  TLS/WSS never uses SDES unless `edge.allow_insecure_sdes`. There is no
  automatic retry after a 488 to our `RTP/SAVP` offer, and no rtcp-mux on an
  SDES leg.
- **No video.** The SDP subsystem is audio-only; every non-audio section is
  declined at port 0.
- **No TURN, no full ICE.** ICE-lite with exactly one host candidate.
- **No DTLS re-keying and no ICE restart.** Keys are derived once per leg; a
  renegotiating browser has its DTLS records absorbed, not applied.
- **No rtcp-mux on the plain relay path.** Only the WebRTC leg muxes.
- **A call to a browser needs `edge.listen.ws` or `wss`.** Switch-originated
  calls to a ws/wss client are offered DTLS-SRTP (§8.9); without WebRTC they
  are refused 488.
- **No RTCP accounting.** RTCP is relayed but never counted, inspected or
  rewritten.
- **One media session per call.** Early dialogs from a forking far end each get
  their own answer, and the media follows the fork that answered last and then
  the one that sent the 2xx; a 2xx from a second fork after that is ACKed and
  BYEd rather than relayed.

**Signalling**

- **Not a B2BUA.** Call-ID, tags and CSeq pass through on every path, carrier
  legs included. Topology hiding toward a carrier masks addresses, not
  dialog identifiers.
- **Masked identity is restored from the dialog record.** A far end echoes
  the masked From and To in its in-dialog requests; the switch gets its real
  URIs back (`restoreIdentity`, §6.6) only when the dialog or subscription
  record knows them, so a request that matches no record reaches the switch
  with `public.ip` in those headers.
- **No failover across SRV targets inside FreeSBC.** A carrier request goes to
  the first resolved address; failover between carriers and gateways belongs to
  the switch.
- **No carrier accounts, routing or line selection.** FreeSBC holds no carrier
  credential and applies no number transformation; those live on the switch.
- **PRACK with SDP is only an answer.** A PRACK carrying SDP is accepted
  only as the answer to an offer in a reliable 18x of an offerless INVITE;
  any other is **488**, and so is one that arrives after the 2xx confirmed the
  dialog (the answer can still come in the ACK). An offer in a PRACK is not
  supported (§7.9a).
- **No session-timer handling.** The edge never reads or inserts
  `Session-Expires`; refreshes pass through as re-INVITE or UPDATE (with or
  without SDP, §7.9a).
- **No registrar of its own.** The edge proxies registrations; the
  authoritative registrar is the switch.
- **No PUBLISH.** Admitted public sources and the switch get 405 with an
  `Allow` naming the methods handled; any other public source is dropped
  silently (`method_not_admitted`).
  SUBSCRIBE/NOTIFY, REFER and MESSAGE are proxied (§7.8a), so MWI and BLF
  work end to end when the switch accepts the subscription. The edge does not
  interpret `Refer-To` and declines REFER on carrier dialogs (603).
- **No active qualification.** There is no outbound OPTIONS keepalive;
  switch-node health is entirely passive, and an OPTIONS from the public side
  is answered locally, and only for an admitted source.
- **No TCP or SIP-over-TLS toward the switch.** The private socket is UDP
  only. A carrier may be udp, tcp or tls (§6.10). Public tcp/tls serve
  registered phones and ws/wss serve browsers.
- **No DNS toward the switch.** `edge.switch` entries are literal `IP:port`.
  DNS (SRV, then A/AAAA) exists only for `edge.carriers`, on the public side.
- **No Via-based loop detection** (RFC 3261 §16.3); the only loop protection
  is Max-Forwards plus `stripOwnRoutes`.
- **No `Path` header handling.**
- **No stray-response counter.**

**Process and operations**

- **No SIGHUP.** Reload is fsnotify-only.
- **No carrier or HEP certificate hot rotation** (the top-level `tls` pair
  rotates automatically every 10 minutes, §12.5; a carrier's `ca_file` or
  `client_cert`/`client_key` is loaded again only by a reload that changes the
  carrier keys, and HEP TLS files are restart-only) and no listener rebinding
  on reload.
- **No hot reload of the admin section**, including its password hash.
- **No persistence and no clustering.** A restart drops every call, dialog,
  binding and ban; the shared state the switch pool depends on lives outside
  FreeSBC.
- **No CDR.**
- **No call kill.** There is no admin route that ends a call.
- **No carrier DNS metric.**
- **No end-to-end IPv6 coverage.** Address handling is `netip`-based and family-agnostic
  throughout, and IPv4-mapped addresses are `Unmap`ed at every transport
  boundary; the unit tests cover IPv6 address handling, but there is no
  end-to-end IPv6 SIP or media deployment test.

---

## 17. Package ownership map

```text
cmd/freesbc/          argv parsing, signal handling, exit codes
internal/
  app/                construction and lifecycle: builds every component and runs it
  config/             freesbc.yaml: parse, validate, hot reload
  sip/                SIP protocol primitives
  sip/sdp/            SDP subsystem (parse, codec negotiation, construction)
  edge/               SIP/RTP/WebRTC proxy between public parties and the switch
  media/              RTP/RTCP relay, port pools, WebRTC leg (ICE/DTLS/SRTP)
  hep/                HEPv3 sender for the optional HOMER mirror
  shield/             per-IP rate limiting, scanner fingerprinting, in-memory bans
  admin/              operator HTTP API, local control socket and client, Prometheus metrics, embedded WebUI
  yamledit/           byte-preserving YAML text splicer (Locate, LocateLabel, Get, Apply)
  doccheck/           test-only: checks the code citations in the docs
```

Everything is under `internal/`: the only consumer is `cmd/freesbc`, so no
package carries an API promise. Dependencies run one way,
`cmd/freesbc -> {app, config}` and `app -> {admin, config, edge, hep, yamledit}` (§2).

| Package | Owns | Must not own |
|---|---|---|
| `cmd/freesbc` | argv, subcommands, signal wiring, exit codes, the process logger | anything about SIP, media or config semantics |
| `internal/app` | construction order, the errgroup, the `admin.Deps` wiring, the CLI use cases, the config edit transaction (`editConfig`, `internal/app/configedit.go`) | protocol logic; it never touches a SIP message or an SDP body |
| `internal/config` | the schema, custom scalar types, `${ENV}` expansion, defaults, every validation rule, the atomic snapshot store, the fsnotify watcher, the restart-only diff (`RestartOnlyChanges`), the list of keys (`Schema`), the risks of an edit (`EditRisks`) | any knowledge of how the edge uses a value; it imports nothing from this module |
| `internal/sip` | reusable SIP primitives only: safe header accessors, transport-source parsing with `Unmap`, default ports, listener matching, branch/token generation, REGISTER expiry parsing (`DeltaSeconds`, `GrantedExpires`), `BuildCancel`/`TeardownRequest`, the read-filter wrapper | policy, workflow, or state: "a transcription of RFC 3261/3264 with no policy of its own" |
| `internal/sip/sdp` | the bounded typed parse, codec intersection, and body construction from scratch | copying anything from another leg's body; deciding SDES policy (the package parses and builds `a=crypto`, the edge decides); DNS |
| `internal/media` | port pools, latching, the payload-agnostic relay, the silence watchdog, the ICE-lite/DTLS-SRTP browser leg, the per-process DTLS identity, packet/byte counters | SIP, SDP, or any protocol above UDP. Its doc: "It knows nothing about SIP" |
| `internal/hep` | HEPv3 encoding, the bounded queue and single writer goroutine, UDP/TCP/TLS transports with reconnect and backoff | SIP or RTCP knowledge, config, deciding what to mirror; it imports nothing from this module. `app` builds the `Sender` from `hep:`; `edge` decides what to hand it (§7.1b) |
| `internal/shield` | the in-memory ban table, per-source token buckets, scanner signatures, the carrier-source predicate hook | kernel firewall state; being a hard dependency of anything |
| `internal/edge` | proxy dialogs keyed by Call-ID and both tags, the client binding table, the carrier directory (DNS) and carrier registration table, switch-node routing with cooldown and the switch pool a reload replaces, switch-request classification, topology hiding on every public leg, admission, RFC 3261 §16 forwarding mechanics, media anchoring and SDP construction, and the HEP mirror's capture points (`hepmirror.go`: Call-ID, addresses, Authorization masking) | carrier accounts, routing or credentials; any B2BUA call state |
| `internal/doccheck` | test code only, no non-test code: `TestDocCitations` checks every code citation in README.md, AGENTS.md, CLAUDE.md and docs/ (except docs/notes/) against the source (symbol declared in the cited file, path resolves to one file, no line numbers) | anything the binary links; it imports nothing from this module |
| `internal/admin` | HTTP routing (`Server.routes`), Basic auth, cookie sessions (login, logout) and their shared limiter, the local Unix control socket (`controlsocket.go`, `peercred_*.go`) and its client (`DialControl`, `controlclient.go`), the Prometheus registry and collector, the redacted config view, the raw config round-trip, the embedded WebUI | reading edge state directly — everything arrives through `admin.Deps` closures built in `internal/app` |
| `internal/yamledit` | byte-preserving YAML editing (`Locate`, `LocateLabel`, `Get` in `yamledit_locate.go`; `Apply`, `Set`, `Delete`, `ListAppend`, `ListRemove` in `yamledit_apply.go`), safe scalar quoting (`yamledit_scalar.go`), continuation-comment extent rules (`yamledit_pos.go`), post-edit decoded-tree verification (`verifyPostCondition`, `yamledit_verify.go`) and typed refusal errors (`RefusalError`, `yamledit_errors.go`) | FreeSBC config keys, validation, file I/O, locking or CLI flags; it imports nothing from this module |
