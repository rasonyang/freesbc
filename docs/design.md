# FreeSBC Design

This document describes the code as it is implemented: structure, invariants,
ownership, ordering and the reasons. Configuration keys, defaults and
validation rules are in `docs/config.md`. Code is cited by symbol and file,
never by line number; `internal/doccheck` checks every citation.

---

## 1. What FreeSBC is

FreeSBC is a single-process, single-binary edge session border controller: no
database, no external media process, no kernel module, no clustering. All
runtime state (dialogs, registrations, carrier registration tokens, bans,
media sessions, port reservations) lives in memory and is lost on restart.

It is a **stateful SIP proxy**, not a B2BUA, implemented in one package
(`internal/edge`), between three kinds of far end and one switch:

| Far end | Reaches FreeSBC on | Notes |
|---|---|---|
| Registered clients: UDP, TCP and TLS phones, WS/WSS (WebRTC) browsers | the public sockets (`edge.listen`, bound on `public.bind`) | REGISTER is proxied to the switch; a public INVITE is admitted only from a live registration or a carrier source |
| Carriers | the public socket of their transport, or a TCP/TLS connection FreeSBC opens to them | named in `edge.carriers` or listed in `edge.carrier_sources`; the switch holds the carrier accounts and uses FreeSBC as its outbound proxy |
| The switch (FreeSWITCH or Asterisk) | the private socket `private.ip:5060`; in the single-IP layout (`private.ip` equal to `public.bind`, behind a 1:1 NAT) the public udp listener itself (`Config.PrivateAddr`), where the switch is told apart by its source IP | UDP only; addressed by literal `IP:port` (`edge.switch`), never by name |

There is no mode without the edge: a config with no valid `edge` section fails
in `config.Parse`.

### 1.1 Scope and boundaries

**The scope rule.** A feature is in scope only if it passes one of these:

1. Only the edge can see or do it: the public wire before rewrite, TLS/WSS/WebRTC termination, NAT and latching, topology hiding, media anchoring, public-side admission, or FreeSBC's own state (sockets, ports, bindings, bans, reloads).
2. The switch cannot do it well from behind the edge.

Everything else stays on the switch, and FreeSBC's contribution is a
documented switch-side example ([edge.md, "Scope rule"](edge.md#scope-rule)
lists what that covers and where each lives).

- **Public endpoints** never learn the switch's address: every SDP body the
  edge emits is constructed by `internal/sip/sdp.Build`, never derived from
  the other leg's body, and signalling is hidden (§6.6).
- **The switch** is the authoritative registrar and owns all call logic: dial
  plans, forking, carrier accounts, line selection and failover. REGISTER
  passes with its digest challenge and response verbatim; FreeSBC never holds
  a credential.
- **Carriers** are reached by the Request-URI the switch writes (§6). Their
  requests go to `edge.switch_carrier_port`, never to the client port.
- **Media**: every stream is anchored on FreeSBC's own port pair (or, for a
  browser leg, one ICE-muxed socket), never bridged end-to-end.

### 1.2 What FreeSBC owns vs delegates

| Owned by FreeSBC | Delegated |
|---|---|
| Plane classification, admission, switch selection, cooldown, RFC 3261 §16 forwarding, proxy dialog state | SIP transaction state machines, retransmission, Timer B/F/J: `emiago/sipgo` |
| Port allocation, latching, relay loops, watchdog | SRTP transforms: `pion/srtp/v3`; DTLS handshake and key export: `pion/dtls/v3`; ICE connectivity checks: `pion/ice/v4` |
| SDP codec intersection and body construction | SDP parsing: `pion/sdp/v3` |
| In-memory ban table, rate limiting, scanner signatures | (there is no kernel-level ban enforcement) |
| Config schema, validation, atomic hot-swap | YAML parsing: `goccy/go-yaml`; file-change notification: `fsnotify` |
| Admin HTTP API, WebUI, metric collection | Metric exposition: `prometheus/client_golang`; its parsing for `diag`: `prometheus/common/expfmt` |

### 1.3 Explicit structural properties

- **No transcoding.** RTP payloads cross the relay byte-for-byte. Negotiation
  preserves the offerer's payload-type numbers; an answer that renumbers a
  codec is rejected (`sdp.ErrRenumbered`) rather than rewritten.
- **No persistence.** A restart drops every call, dialog, binding and carrier
  registration token.
- **No clustering.** The switch pool's hash is local; the registration store it
  depends on lives in the switches.

---

## 2. Architecture and dependency direction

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

Packages with no outgoing arrow import nothing from this module. Consequences:

- `media` knows nothing about SIP: it is handed addresses, ports, latch modes
  and SRTP keys, and never parses a SIP message or an SDP body.
- `admin` reads the edge only through the `admin.Deps` closures that `app`
  builds in `adminDeps` (`internal/app/app.go`).
- `hep` and `yamledit` carry no policy: `app` builds the `hep.Sender` and hands
  it to the edge (§7.1b), and uses `yamledit` to edit the config file.
- `config` is read-only after publication.

### 2.1 sipgo workarounds

Each item below depends on sipgo v1.6.0 behaviour; re-check all of them when
sipgo is upgraded or downgraded:

- `raiseUDPSendLimit` (`internal/edge/edge.go`): `edge.New` raises sipgo's process-wide `sip.UDPMTUSize` to 8192, once and only when it is lower. sipgo has no per-user-agent override, and its 1300-byte default is unusable (see the doc comment).
- `installHEPTracer` (`internal/edge/hepmirror.go`): the HEP mirror taps outbound messages through sipgo's global `sip.SIPDebugTracer`, so nothing else may install a second tracer (§7.1b).
- `provTable` (`internal/edge/prov.go`): replays INVITE provisionals sipgo drops when a final overtakes them (§7.7).
- `listener.Serve` (`internal/edge/edge.go`): listeners bypass sipgo's `ListenAndServe*` helpers and are served through its `Serve*` methods (§4.3).
- `streamConn.writeWS` (`internal/edge/wsping.go`): gates WS frame writes, because sipgo writes a frame's header and payload as two unlocked writes (§7.1a).
- `sipgoHandler` (`internal/edge/sipgolog.go`): rewrites or drops sipgo log records that a remote peer can trigger or that carry its bytes (§7.1).
- Contract tests that fail if sipgo's behaviour changes: every `TestSipgo*Contract*` (log records §7.1, WS frames §7.1a, the malformed-read scan §14.1), `TestSipgoPeerErrorHandlerUnit` (`internal/edge/sipgoerrors_test.go`; §7.1), `TestProvTableSeesTransactionResponsePointers` (`internal/edge/prov_test.go`; §7.7), `TestServerTxDoesNotParkGoroutines` (`internal/edge/txlinger_test.go`; §7.3), `TestUpgradeRefusedMatchesSipgo` (`internal/edge/connstrike_test.go`; §7.1a).

---

## 3. Runtime model

### 3.1 Long-lived objects

Created once, alive for the process lifetime. State ownership and locks are in
§10 and §11.

| Object | Notes |
|---|---|
| `config.Store` | `atomic.Pointer[Config]`, created by `app.Run` |
| `edge.Server` | binds nothing until `Run`; keeps its startup snapshot as `boot` |
| `edge.topology` | built from `boot` and the private socket; only its public side set grows (§7.2). The switch nodes are not in it: they are a `switchPool` behind `Server.pool`, replaced by a reload (§7.6) |
| `edge.pubPool` / `privPool` | two `media.PlanePool`s over the one `rtp` range (`newMediaPools`, `mediapool.go`), bound to `public.bind` and the private IP; separate port namespaces |
| `edge.tlsHolder` | the shared top-level `tls` pair behind `GetCertificate` for `tls`, `wss` and remote admin HTTPS, when `tls:` is set (`tlsholder.go`) |
| `edge.carrierDirectory` | carrier name to addresses, plus the carrier source set; its view is swapped by a reload (§6.4) |
| `edge.carrierRegTable` | carrier registration token to binding (§6.8) |
| `edge.Location` | client registration bindings (§7.4) |
| `edge.dialogTable` | grouped by Call-ID, matched on Call-ID + both tags |
| `edge.subTable` | SUBSCRIBE dialogs, matched the same way, capped per binding and in all (§7.8a) |
| `edge.cooldownTable` | the passive switch-node penalty (§7.6) |
| `edge.arrivalMarker` | per-process secret behind the header that marks a read on the private socket (§7.1) |
| `edge.enumLimiter`, `warnOnce` | REGISTER enumeration limiter and admission-drop log limiter (`admission.go`) |
| `edge.regGuard` | the REGISTER credential guard (`regguard.go`, §7.4) |
| `media.DTLSIdentity` | one self-signed identity per process (`media.ProcessDTLSIdentity`), shared by every WebRTC leg; created when `edge.listen.ws` or `wss` is set |
| `shield.Shield` | created in `Server.Run`; bans and strikes in memory only |
| `admin.Server` | always created: the health ticker and the optional control socket run in every run, the TCP listener only when an `admin:` section exists at startup |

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
| shield ban or rate-limit bucket | one source (§14.1) | the `Shield` |
| `*config.Config` snapshot | one publication | immutable once stored |

### 3.3 Goroutine inventory

**Process-level (errgroup members of `app.Run`, `app.go`)**

1. `config.Watch`: never fatal; a watcher error is logged and swallowed.
2. `edge.Server.Run`: its error is fatal.
3. `admin.Server.Run`: a TCP bind or serve error is fatal, a control-socket
   error only logs WARN. It waits for every goroutine it started (health
   ticker, control socket, TCP server) before returning.

`withSignals` (`cmd/freesbc/main.go`) adds one that releases signal capture
after the first SIGINT/SIGTERM, so a second signal kills a hung shutdown.

**Edge**

| Goroutine | Started | Exits |
|---|---|---|
| per listener: closer and `ln.Serve` | `Server.Run` | `listenCtx` cancel / serve error |
| per stream listener: `streamListener.acceptLoop`, and one `prepare` per connection until it is ready to serve | `stream.go` | listener closed / connection ready or refused |
| per ws/wss connection: `streamConn.keepalive` | `wsping.go` | connection closed |
| prune ticker (30 s): client and carrier-token registrations, subscriptions, retired switch nodes | `Server.Run` | `listenCtx` cancel |
| admission-drop summary ticker (`admissionSummaryEvery`) | `Server.Run` | `listenCtx` cancel |
| carrier directory refresh (`carrierDirectory.Run`) | `Server.Run` | `listenCtx` cancel |
| TLS certificate check ticker (`tlsHolder.run`), when `tls:` is set | `Server.Run` | `listenCtx` cancel |
| per confirmed dialog: media watcher (`<-sess.Done()`, then end the dialog) | `dialog.confirm` (`dialog.go`) | session `Done` closed |
| WebRTC establishment | `Server.startWebRTC` (`edge/media.go`) | `WebRTCSession.Start` returns |
| `ackThenBye` (a 2xx FreeSBC will not relay) / `ack2xx` (its retransmission) | `Server.refuse2xx` (`invite_leg.go`); `ack2xx` also from `Server.onReInvite` (`indialog.go`) | its 5 s BYE context / after one write |
| background wait for the final of a cancelled INVITE or abandoned re-INVITE (`lingerForFinal`; at most `maxCancelLingers`) | `drainCancelledInvite` (`invite_leg.go`), `abandonReInvite` (`indialog.go`) | a final, the transaction's `Done`, or `cancelLinger` (then `Terminate`) |
| `sendCancel` (CANCEL toward a forwarded INVITE branch) | the INVITE paths, `Server.cancelCall`, `Server.abandonAttempt` | its 5 s CANCEL context |
| `sendMiddleBye` (FreeSBC ended a confirmed dialog; one per end) | `Server.byeBothEnds` (`indialog.go`); at shutdown `Server.byeOnShutdown` (`edge.go`), which waits for them | its 5 s BYE context; at shutdown also `shutdownByeWait` |
| per request: sipgo's transaction-layer goroutine running `Server.handleRequest` and the handler; `guard` grows its stack to 16 KiB once on entry (`growStack`) | sipgo | handler return (`dialogTable` owns the dialog from then on) |
| per INVITE server transaction: `drainAcks` (reads ACKs sipgo matches to it) | `guard` (`edge.go`) | after a 2xx, `ack2xxDrainWait` or the transaction's `Done`, whichever is first; otherwise the transaction's `Done` |
| shield prune loop | `shield.New` (`shield.go`) | `Shield.Close` |
| HEP writer (owned by `hep.Sender`, not by the edge) | `hep.New` from `app.Run` when `hep:` is set | `closeHEPSender` after `g.Wait()` |

**Media**

Per plain `media.Session`: 4 forward loops (RTP and RTCP, each way; `relay.go`)
plus 1 watchdog = **5 goroutines**. Per `WebRTCSession`: `publicToPrivate`, two
`privateToPublic` and a watchdog (`webrtcsession.go`), plus the leg's
`demux.readLoop` (`mux.go`), its `establish` goroutine (gone once the handshake
ends) and a DTLS closer (`webrtcleg.go`): up to **7**, excluding pion's own.

---

## 4. Process lifecycle

### 4.1 Entry point

`cmd/freesbc` dispatches subcommands through a table that each command group
registers its entries in (`registerCommand`, `dispatch`,
`cmd/freesbc/cli_dispatch.go`); usage text is built from it. Every command,
flag, exit code and JSON shape is in [docs/cli.md](cli.md). Points that matter
to the design:

- `check` parses and validates only: it opens no certificate, checks no local
  address and binds no socket, so those failures appear in `run` alone.
  `check --deploy` (`app.CheckConfig`, `deploy.go`) opens what `run` opens
  through the same helpers (`edge.LoadTLSPair`, `edge.LoadCAPool`,
  `hep.TLSConfig`); it still binds no configured port, resolves no name and
  dials nothing. With `--local-addresses` it also warns about a switch that is
  not reached from `private.ip` (§12.1, "Startup checks").
- `config set`, `config unset`, the `switch` commands that change the pool
  (`editPool`, `switchpool.go`) and the `carrier` commands that change a
  carrier or a carrier source (`editCarrier` and `editSources`,
  `carrieredit.go`) edit the file in one locked, validated, atomic transaction
  (`editConfig`, `internal/app/configedit.go`). The guardrails on an edit are
  functions of the file before and after it (`config.EditRisks`), so they hold
  whichever command made the change. The running process takes no part: its
  watcher sees one rename. `--apply` only asks it, over the control socket,
  before the write and then, with the file unlocked,
  until it reports the hash of the written bytes (`applier`,
  `internal/app/runtimectl.go`).
- `diag` (`app.Diag`, `internal/app/diag.go`) reads the file and, over the
  control socket, the process. It asks each socket path once for the status,
  talks to the first that runs the file, and after a request that gets no
  answer asks nothing more. A path that does not answer is a finding also when
  another one answers or runs another file. It exits 0 with what it could not read as findings,
  and cuts its lists until the JSON line is at most 16 KiB. `/metrics` is the
  one route it reads as text (`ControlClient.GetText`).
- `calls`, `registrations` and `bans` (`app.Calls`, `app.Registrations`,
  `app.Bans`, `internal/app/runtimelist.go`) read the tables over the control
  socket; the order, the `--limit` cut and the conversion of `started` to UTC
  are on the CLI side.
- A positional argument on `run`, `check` or `init` is a usage error: an
  operator means a config path by it, and running the default `freesbc.yaml`
  instead could serve the wrong config.
- `reload` asks the running process, over the control socket, to load its
  config file again, and reports that load (§4.4). It sends no path, config or
  option.
- **There is no SIGHUP handler.** A reload comes from a file event or from
  `freesbc reload`.
- The logger is a `slog.TextHandler` on stderr at the default level; there is
  no log-level flag.

### 4.2 Startup order (`app.Run`)

1. `config.LoadSnapshot` (`loader.go`) reads the file once and hashes and
   parses the same bytes. `config.NewFileStore` keeps both.
2. In NAT mode (`Config.NATMode`), one WARN lists the forwards the router needs
   (`Config.NATForwards`).
3. When `hep:` is set, build the `hep.Sender`. It dials nothing, so a collector
   that is down is not fatal; a bad `hep.tls` file is. Its deferred close runs
   after `g.Wait()`, so the queue is flushed after the last message.
4. `edge.New` builds every edge object from the startup snapshot (`boot`) and
   **binds nothing**.
5. Start the errgroup members: watcher, edge, then admin. The admin member
   always runs (§3.1), with the control socket path from
   `admin.ControlSocketPath` (`controlsocket.go`).
6. Block until the group context ends, then return `g.Wait()`.

Every decision above reads the `cfg` step 1 loaded, never `store.Current()`:
the watcher is already running when the admin server is built, and a reload
landing then must not give one startup two configurations.

The first non-nil error from a fatal goroutine cancels the group; the others
see that and suppress their own, so `g.Wait()` returns exactly the first error.

### 4.3 Listener binding

The listener set, built in `Server.Run` (`edge.go`), is fixed by the startup
snapshot:

| Socket | Address | Present when |
|---|---|---|
| `udp`, `tcp`, `tls`, `ws`, `wss` | `public.bind:edge.listen.<name>`; `tls` and `wss` use the certificate of the top-level `tls`. `tcp` may share its number with `udp` | its `edge.listen` key is set |
| `udp-private` | `private.ip:5060` (`config.PrivateSIPPort`; no key of its own) | always, except in the single-IP layout (§12.1), where the `udp` socket is the private socket and no private BPF filter is attached |

There are no wildcard binds: validation rejects `0.0.0.0` and `::` for
`public.ip`, `public.bind` and `private.ip`. So the topology, built once in
`edge.New` from the configured addresses, never needs rewriting after a bind
and is read lock-free (only its public side set can grow, §7.2).

Both UDP SIP sockets get fixed buffers right after the bind (`sizeUDPSocket`,
`sockbuf.go`): 8 MiB receive (`udpSIPReadBuffer`), 1 MiB send
(`udpSIPWriteBuffer`). The OS default overflows under bursts, and a GC mark
phase can keep a socket's single read loop off the CPU long enough to fill
4 MiB at high call rates (`docs/performance.md`). The kernel may cap the request
(`net.core.rmem_max` / `wmem_max`, or `kern.ipc.maxsockbuf` on macOS); a
read-back below it logs one Warn and startup continues. RTP sockets are not
resized: each carries one stream of about 50 packets per second.

`Run` first checks that `public.bind` and `private.ip` are local
(`CheckLocalAddr`, `edge.go`; any 127/8 address passes on Linux, macOS needs an
`lo0` alias). It then binds **every socket before serving any of them**; on a
failure every opened listener is closed.

It then waits (`Server.awaitUDPServing`, bounded by `udpServingTimeout`) until
every UDP listener is in sipgo's connection pool. sipgo pools a UDP listener
only inside `ServeUDP`; a request pinned to the listener's address before then
(every forward, §7.8) misses the pool, and sipgo binds a second socket on the
same address, fails with "address already in use", and the first callers after a
restart get a 503. Stream listeners need no wait, since nothing is sent pinned
to them. Only then does the `ready` channel close, so `Server.Ready` (`ready`
of `/api/status`) means every socket can both receive and send; the log line
`freesbc started` does not wait for it.

The transport read filter (`Server.readFilter`, `edge.go`; §7.1, §14.1) is
installed before any socket exists.

The edge calls sipgo's `Serve*` methods directly instead of `ListenAndServe*`,
because it serves listeners it wraps itself (`streamListener`, `dialListener`),
which those helpers cannot take.

### 4.4 Reload

Every reload runs in `config.Watch` (`internal/config/reload.go`), started by
a file event or asked for:

- `fsnotify` watches **the parent directory**, not the file, so atomic-rename
  edits are seen.
- `linkTracker.affects`: an event on the config path itself, or on the file it
  resolves to, reloads; any other entry in the directory reloads only if the
  path now resolves somewhere new. That catches a Kubernetes ConfigMap update,
  which renames a new `..data` link into place and never touches the visible
  file. When the path resolves into another directory, that directory is
  watched too.
- **The startup gap:** once the watch is in place, `Watch` compares the file's
  SHA-256 with the store's and schedules a reload when they differ, so a write
  between startup's load and the watch is loaded.
- Events are debounced by 200 ms (`reloadDebounce`).
- **On request:** `Store.AskReload` (`store.go`), which `POST /api/reload` on
  the control socket calls, hands the watcher goroutine a request. It loads
  the file whether or not it changed and answers with the `ReloadStatus` that
  load left, so the answer is never that of an earlier load of the same bytes.
  A request made before the watch is in place waits for it; once `Watch` has
  returned it is answered at once (`ErrNotWatching`).
- **A refusal stays.** `Watch` keeps the SHA-256 of the bytes an asked load
  refused until a load is published. A file event for such bytes, such as one
  still pending when the request was made, calls the hook as an asked load does,
  so it cannot publish what the request refused. Other bytes load as any edit.
- One reload runs at a time, on the watcher goroutine: `LoadSnapshot`, then the
  pre-publish hook `Server.PrepareReload` (`edge.go`), which `app.Run` passes
  in because `config` imports nothing from this module, then `store.Replace`,
  then the hook's `apply`. Any failure or panic before `Replace` keeps the
  previous config. A panic in `apply` comes after publication, so it is
  recorded as a reload that was published but not fully applied, and needs a
  restart.
- The reload log lines carry `sha256` of the bytes read: the audit trail of an
  edit. Their `err` carries no excerpt of the file and no password hash.
- If `Watch` fails before its loop starts (`fsnotify.NewWatcher`, watching the
  directory), the error is logged and reload stays off for the process's life
  (`watching: false` in `/api/status`), asked for or not.

`Store.Current()` is lock-free and never nil. A `*Config` handed to a `Store`
is never mutated; its compiled fields are filled during `validate`, before
publication.

#### What is hot vs restart-only

The table is `restartOnly` in `internal/config/restart.go`; keep the two in
step.

| Hot | Applied by |
|---|---|
| `shield.max_sessions`, `shield.invite_rate_limit` | `Server.beginDialog` (`invite.go`) reads `store.Current()` once per out-of-dialog INVITE. The effective session limit is clamped to the boot `rtp` range's usable pairs, or half of them in the single-IP layout (`Server.sessionLimit`) |
| `shield.rate_limit`, `shield.carrier_rate_limit`, `shield.ban` | the shield reads `store.Current()` on every check |
| `shield.register_ban`, `shield.register_ban_aor`, `shield.admission_ban`, and their long stages `shield.register_ban_long`, `shield.register_ban_aor_long`, `shield.admission_ban_long` | `Shield.Strike` and `Shield.StrikeAOR` read `store.Current()` per strike |
| `edge.switch`, `edge.switch_drain`, `edge.switch_carrier_port`, `edge.carriers` (each carrier's `srtp`, transport and TLS files included), `edge.carrier_sources` | the watcher's hook, below; not read from the store |

| Restart-only (`config.RestartOnlyChanges` key) | Note |
|---|---|
| `public` | `ip`, `bind` |
| `private` | `ip` |
| `rtp` | the media pools read the range from `boot` |
| `tls` | file paths only: the contents at those paths are checked every 10 minutes and swapped atomically (`tlsHolder.run`, `tlsholder.go`) |
| `edge.listen` | |
| `edge.advertise` | |
| `edge.srtp` | |
| `edge.allow_insecure_sdes` | |
| `edge.allow_register_auth_mismatch` | |
| `admin` | every key, and whether the section exists |
| `hep` | every key, and whether the section exists: the sender and the process-wide sipgo tracer are set up once (§7.1b) |

`Server.PrepareReload` does nothing when neither the switch nodes nor the
carrier view changed and nobody asked. A reload that was asked for builds the
carrier view again in any case, because a tls carrier's files can change while
the YAML does not; a file event does not, so a `shield` edit never fails over
a PEM file. The exception is an event for bytes that an asked reload refused
(above). Otherwise it fails the reload when:

- the candidate's hot `edge` keys do not validate against `boot`
  (`config.ValidateReload`, `restart.go`): a node must not be the private
  socket, and a carrier must fit the listeners and addresses the process has;
- the switch nodes change together with the private socket
  (`config.ValidateSwitchSocket`): the new nodes would be reached from the old
  socket until a restart. A change of `edge.switch_drain` alone brings no new
  address (`sameAddresses`, `topology.go`) and passes;
- in the single-IP layout, a literal carrier or carrier source covers the IP of
  a node that would be retiring (`Server.checkRetiringCarriers`,
  `switchreload.go`); the error names each such entry by its key and prints no
  address, since a `${VAR}` value could come from a config that is gone. When
  this same reload removes the node, the error says to save the removal without
  the entry first, because a refused reload leaves the node live;
- the new carrier view cannot be built (`newCarrierView`, `carrierdns.go`; it
  loads every tls carrier's files).

Its `apply` swaps the switch pool first (`Server.swapSwitches`, §7.6), so new
carrier names resolve against the new nodes, then adds a missing tcp or tls
side (`topology.addCarrierSides`, §7.2), then swaps the carrier view in
(`carrierDirectory.swap`, §6.4).

A reload that changes a restart-only setting is still published, so its hot
settings apply, and `config.Watch` logs the changed keys, diffed against the
startup snapshot. The running process never acts on the new values: the edge
reads every restart-only setting from `edge.Server.boot`, never from the store,
and the admin server holds its startup config.

`Watch` is the only writer of `config.ReloadStatus`, one whole outcome per
lock, so a reader never sees one reload's hash with another's result. A failed
reload leaves `SHA256` and the restart-only list as they were, because the
snapshot did not change. One published but not fully applied sets `Partial`,
and has `SHA256` equal to `FailedSHA256`; so does a refused reload of the bytes
already running, which only a request can make. It is exposed as `reload` in `GET /api/status`
(`docs/config.md`, "Reload classes").

### 4.5 Shutdown

Drain (§7.1) is not a shutdown step: a graceful restart drains first, waits for
`active_calls` to reach 0, and only then stops the process.

SIGINT/SIGTERM cancels the root context and `app.Run` waits in `g.Wait()`.
There is no single deadline at the app level; each component bounds its own
steps, and a second signal ends the process at once (§3.3).

**Edge** (`Server.Run`, `edge.go`), in this order:

1. `dialogs.close()`, while the listeners are still up. `Run` does not wait for
   the handler goroutines sipgo started, and this keeps an INVITE handler still
   in flight from allocating media after shutdown began or leaking it: `begin`
   refuses a new dialog (503 with `Retry-After`), the allocation paths check
   `dialog.open()` first, and `attach` closes a session it can no longer hand to
   a live dialog.
2. `byeOnShutdown` ends every confirmed call with reason `shutdown` and sends a
   BYE to both ends (`byeBothEnds`, `indialog.go`), still over the open sockets
   and connections. It returns when every BYE is answered or has failed, or
   after `shutdownByeWait` (2 s), a fixed bound because every BYE goes out at
   once.
3. `listenCancel()` closes the listeners, then `wg.Wait()` waits for them and
   for the tickers and refresh goroutines.
4. `dialogs.closeAll()` ends every dialog left, which closes every media
   session. Early dialogs end here and get no CANCEL, and so does a call that
   was answered during step 2.
5. Deferred: the shield, the sipgo client and the user agent.

**Admin** (`Server.Run`, `admin/server.go`): both HTTP servers drain in-flight
requests under `adminShutdownTimeout` (5 s). The control socket file is removed
only if `os.SameFile` confirms the path is still the inode this process bound
(`Server.bindControlSocket`, `controlsocket.go`).

**HEP sender**: `closeHEPSender` runs after `g.Wait()`, so every component has
stopped sending. It flushes the queue for at most 3 s and drops the rest.

---

## 5. Configuration

`docs/config.md` documents every key, default, validation rule and reload
class. This section is the mechanism.

`config.Parse` (`internal/config/loader.go`) runs four steps in order:

1. `unmarshalStrict`: strict YAML, so **unknown keys are errors**. A panic
   inside go-yaml is recovered and reported as a parse error.
2. `expandEnv`: `${VAR}` in every string field of the decoded struct. It runs
   after the unmarshal, so parse errors never echo a secret, and expanded values
   are never written back to disk. It records what it substituted
   (`envRedaction`) so `validate` can keep those values out of its messages.
   It replaces whole values only, so a message that cuts down, normalises or
   compares a value asks `envRedaction.refs` first, and for a `${VAR}` names it
   and prints no address that could be its value.
3. `withDefaults` (`schema.go`).
4. `validate` (`validate.go`): collects every problem instead of stopping at the
   first. It does no locality check and opens no file; `edge.Run` does (§4.3).

Code reads `store.Current()` at the point of use, once per unit of work, and
passes the snapshot down. `config.Watch` is the only caller of `Store.Replace`,
and the running process never writes the file (§4.4).

## 6. SIP processing — carrier path

The carrier path carries SIP between the switch and carriers, in both
directions, as a stateful proxy: Call-ID, tags and CSeq pass through, the
Request-URI is never rewritten on the way to a carrier, and FreeSBC holds no
carrier credential. Toward the switch it uses the private socket; toward the
carrier, the transport of its `edge.carriers` entry: the public UDP listener, or
for `tcp` and `tls` a connection FreeSBC dials itself (§6.10).

The code is `carrier.go` and the other `carrier*.go` files of `internal/edge`,
`hide.go` (topology hiding), and the carrier branches in `invite.go`,
`indialog.go`, `admission.go` and `forward.go`.

### 6.1 Classification of switch-originated requests

A request that arrives on the private socket without a To tag is classified by its Request-URI alone, never by registration state (`classifySwitchRequest`, `internal/edge/carrier.go`). In order:

1. The Request-URI, or the topmost Route that does not name FreeSBC (`firstForeignRoute`, `carrier.go`), carries an `fsbc` URI parameter: `targetClient`. Whether the token is live is the client path's business. There is no address-of-record fallback.
2. The Request-URI host[:port] equals an `edge.carriers` entry: `targetCarrier`, with the carrier's name. The match key is `carrierKey`: host lower-cased without a trailing dot, literal IPs in canonical form, port defaulting to 5060.
3. The Request-URI names one of FreeSBC's own signaling addresses (`topology.isSelf`, §7.2): `targetSelf`.
4. Anything else: `targetNotFound`. FreeSBC is never an open relay for the switch.

| Method | `targetClient` | `targetCarrier` | `targetSelf` | `targetNotFound` |
|---|---|---|---|---|
| INVITE | `inviteToClient` | `inviteToCarrier` | 404 | 404 |
| REGISTER | 404 | `registerToCarrier` | 404 | 404 |
| OPTIONS | 200 locally (unknown token → 404) | `optionsToCarrier`; 503 while draining | 200 locally; 503 while draining | 404 |
| SUBSCRIBE | `subscribeToClient` (unknown token → 404) | 405 | 404 | 404 |
| BYE, INFO, NOTIFY, MESSAGE | `directionFor` by token (no binding → 481; a MESSAGE → 404) | 405 | 404 | 404 |
| REFER | 481 (no To tag) | 405 | 404 | 404 |
| any other method (PUBLISH) | 405 | 405 | 405 | 405 |

A switch request that has a To tag takes the in-dialog path (§6.7), where the
dialog record, not the Request-URI, decides the direction; an OPTIONS with one
is answered 200 locally.

### 6.2 Inbound path: carrier to switch

The sequence is in §9.5, the admission order in §7.5. A resolved
`edge.carriers` address is a carrier source only on that carrier's own
transport, so a tls carrier's IP over UDP is not admitted; an
`edge.carrier_sources` entry matches by IP on any public transport.
`carrierFor` (`carrierdns.go`) names the carrier: an exact IP:port match wins,
then the first entry (by name) with that IP, then `unknown` for a source inside
`carrier_sources` that matches no entry. The shield's carrier test
(`carrierSnapshot.isSource`) is by IP only, so a carrier is never banned on any
transport.

`inviteToUpstream` (`invite.go`) serves both clients and carriers; a non-empty carrier name selects the carrier behaviour:

- Destination: the chosen node's carrier address, `<node IP>:<edge.switch_carrier_port>` (default: the node's own `edge.switch` port; `endpoint.carrierAddr`, `topology.go`). Client traffic never goes to the carrier port, so the switch may run an unauthenticated profile there.
- Node choice: a Request-URI with a carrier-registration token that names a live binding (§6.8) goes to that node only, with no failover, and the Request-URI is replaced by the switch's original Contact, so the switch can identify the call by its registration line (Asterisk `line=yes`, FreeSWITCH `${sip_gateway}`). Otherwise the hash-user pool chooses over the lower-cased Request-URI user, i.e. the DID (`carrierHashUser`, `carrier.go`), with the same cooldown-ordered retry as the client path, and the Request-URI is unchanged.
- FreeSBC adds `X-FreeSBC-Carrier: <name>`, also to ACK, re-INVITE and other in-dialog requests from a carrier (`stampCarrier`, `carrier.go`).
- Carriers are exempt from the per-source early-call cap `maxEarlyPerSource`; `shield.carrier_rate_limit` bounds them instead.
- A non-INVITE from a carrier source that matches no dialog record (an ACK or BYE for a call whose record is gone) is hashed by the DID to a node's carrier address, with the same Request-URI restoration and stamp (`directionFor`, `indialog.go`; `restoreCarrierRURI`, `hide.go`). `carrierFallback` (`carrier.go`) is the test: a carrier source that is not an exact live registration address.

A carrier's OPTIONS keepalive is answered locally and never reaches the switch
(503 while draining).

### 6.3 X-FreeSBC-* headers

Every header whose name starts with `x-freesbc-` (any case) is internal. Only FreeSBC adds them, and only on the private side:

- On arrival (`arrivalMarker.take`, `internal/edge/arrival.go`) every occurrence is stripped before a handler sees the request, public or private. The request is cloned when it carries one, because sipgo's own goroutines still read the original. The only one believed is the arrival marker (§7.1).
- `stripInternalHeaders` runs again on every forwarded request (`prepareForward`, `forward.go`) and every relayed response (`relayResponseHide`), so a switch that echoes one cannot pass it to a public peer. `X-FreeSBC-Carrier` is added after that.

### 6.4 Carrier directory

`edge.carriers` is both the allowlist of destinations the switch may use and the source of the carrier source set. `carrierDirectory` (`internal/edge/carrierdns.go`) resolves it:

- A literal-IP entry is static and never clamped. A name with a port resolves A/AAAA only; a name without one resolves SRV (ordered by priority and RFC 2782 weight, `orderSRV`), then A/AAAA per target, and falls back to A/AAAA on the default port when there is no SRV record (RFC 3263 §4.2).
- Every address of an answer passes the clamp (`carrierAddrPolicy.refuses`, `internal/edge/carrierclamp.go`) before the first address is taken. Always refused: unspecified, multicast, broadcast, loopback, link-local, FreeSBC's own addresses, and the IP of every switch node, live or retiring (`Server.isSwitchIP`, `topology.go`). RFC 1918, ULA and CGNAT are refused unless `public.ip` is itself private or CGNAT (`config.PrivateOrCGNAT`). Loopback is lifted only when `public.ip` or `public.bind` is loopback; there it also skips the own and switch checks, since a single-host lab shares 127.0.0.1 between FreeSBC, the switch and the carrier.
- A refused address is neither a destination nor a carrier source. An answer the clamp empties is a failed lookup. A reload that changes the switch nodes passes every cached answer through the clamp again (`carrierDirectory.reclamp`), so an address that is now a node's stops being a destination and a source at once.
- A good answer is cached for `carrierDNSTTL` (300 s), a failed or empty one for `carrierDNSNegTTL` (10 s). A failed refresh keeps the last good set and raises `carrier_dns:<name>` (§13.6). A failure at startup is not fatal: until a lookup succeeds, the carrier's INVITEs are dropped by admission and requests for it get 503.
- Each refresh publishes an immutable `carrierSnapshot` through an atomic pointer, so admission and the shield read it without locking. A snapshot embeds the `carrierView` it resolves (the carrier list, the Request-URI map, `edge.carrier_sources`, each tls carrier's `tls.Config`), so one load gives a request the config and its resolution in step. A request takes the snapshot once and passes it down; a dialog keeps what it got. The dial in `requireFlow` (`forward.go`) reads the snapshot current when it sends.
- A reload's view is published at once by `carrierDirectory.swap`. The cache of a DNS-name carrier whose `config.Carrier` value is unchanged is kept; that of one that changed or left is dropped, and a lookup for it still in flight is discarded (`carrierDirectory.apply`). The swap wakes `Run`, so new names resolve at once; until then a request to such a carrier gets 503. Nothing live is torn down.
- A request goes to the first resolved address only (`carrierDest`, `carrierreg.go`); there is no failover across targets inside FreeSBC. The order is re-drawn at each refresh, so the first address can change for a name with several equal-priority targets.

### 6.5 Outbound path: switch to carrier

The sequence is in §9.6. The switch uses FreeSBC as its outbound proxy and addresses the carrier in the Request-URI. The request goes to the carrier's first resolved address, on the carrier's public side (`carrierSide`, `carrier.go`); with no address or no side it is answered 503.

- **INVITE** (`inviteToCarrier`, `carrier.go`): one attempt, shaped like `inviteToClient`. The dialog records the carrier. An offerless INVITE is forwarded as it is (§7.9a). The carrier leg is always the plain RTP relay, never WebRTC. A failure to send is 503, a transaction timeout 408.
- **REGISTER** (`registerToCarrier`, `carrierreg.go`): §6.8. The Request-URI, Authorization and Call-ID are untouched, because the digest the switch computed covers them.
- **OPTIONS** (`optionsToCarrier`, `carrier.go`): proxied with hiding; 503 while draining, 504 on timeout.

### 6.6 Topology hiding

No public party, carrier or client, sees `private.ip`, an `edge.switch` address or the switch's identity. The rules live in `hide.go`, one set for both kinds of far end; they differ only in the header allowlist, which applies to clients alone (a carrier legitimately receives the switch's dialplan headers, such as `P-Charge-Info` or an account `X-` header, and a blanket strip would break billing). `hideLeg` picks the mode per request; `prepareForwardFor` builds the request.

**Request toward a public party:**

| Header | Rule |
|---|---|
| Via | Every Via the switch added is removed; the only one is FreeSBC's public Via. The switch's own Vias stay in the original request and are restored on the response. |
| Record-Route | All removed; FreeSBC's public entry is added, only when the request opens a dialog (INVITE, SUBSCRIBE). |
| Route | FreeSBC's own entries are stripped. Out of dialog every remaining Route is removed, since switch-preloaded routes may be private. In dialog the remaining Routes are the route set learned from the far end's own Record-Routes, and are kept. |
| Contact | FreeSBC's public address when present; a carrier REGISTER carries the rewritten binding (§6.8). |
| From, To | The URI host becomes `public.ip` (port dropped) when it is `private.ip` or the IP of a switch node, live or retiring (`maskIdentity`, `isSwitchHost`). User, parameters and tags are kept. Any other host is left alone. |
| P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID, Diversion, History-Info, Referred-By, Refer-To, Call-Info, Alert-Info, Error-Info (`identityHeaders`) | The same host rewrite, on every `sip:`/`sips:` URI in the value. The host stops at `?`, so the `Replaces` escaped in a Refer-To URI is untouched. |
| Every other header (clients only) | Removed unless it is in `clientHeaderAllowlist`: the RFC 3261 core and the headers a client acts on. Server, User-Agent, Warning, Organization, every `X-` header and every other `P-` header are dropped. |
| X-FreeSBC-* | Removed (§6.3). |
| Call-ID | Untouched: its host, if any, is the switch's business (`docs/edge.md`). |
| SDP body | Rebuilt from scratch. Other bodies pass unchanged (`docs/edge.md`). |

**Response to the switch** (`respToSwitch`, `hideResponse`): FreeSBC's public Via is popped, then the switch's original Vias are restored from the request the relay loop still holds, so its transaction matches; From and To addresses are restored to the originals. For an INVITE's or SUBSCRIBE's response that opens a dialog, FreeSBC's private Record-Route is inserted right after the public one the far end echoed, or at the end if it dropped it (`addPrivateRecordRoute`). The switch, as UAC, reverses the list, so its route set starts at the private socket and its in-dialog requests reach it.

**Response to a public party** (`respToCarrier`, `respToClient`; `hideResponse`): every Record-Route that names the private socket, or a switch IP other than a FreeSBC public listener, is removed (`hideRecordRoutes`); the entries of other hops, such as the far end's own proxies, stay. From, To and the identity headers get the host rewrite, on 1xx, 2xx and failure responses, to an INVITE and to in-dialog requests. A Contact is FreeSBC's public address. A carrier gets no allowlist, so `P-Charge-Info`, `X-` and the switch's other headers pass unchanged.

**Response to a client** (`respToClient`) differs in two ways. A REGISTER response's Contact list is the client's own bindings (`restoreContact`, `edge/register.go`). And the allowlist applies, which is what drops Path, Service-Route and P-Associated-URI from a REGISTER 200. A digest challenge passes verbatim: the realm may name the switch's domain, but the client's digest covers it, so rewriting it would break the credential.

**Identity restored toward the switch.** A far end echoes the masked From and To in its own in-dialog requests. `restoreIdentity` maps each of the two tags back to the real address the dialog or subscription record kept. `restoreURI` rewrites an address only when the record's host is a switch address, the user is the same and the host is `public.ip`, so a host the far end legitimately chose is never touched. A request with no record is forwarded as received.

### 6.7 In-dialog requests on a carrier dialog

A dialog is matched on Call-ID plus both tags (§7.7) and records its carrier in both directions. Its in-dialog requests take the same hiding rules, and the Request-URI of a forwarded one is the far end's own Contact (`retargetInDialog`, `indialog.go`).

The BYE FreeSBC sends on its own behalf (`sendMiddleBye`, `indialog.go`) masks the From and To hosts the same way toward a public target; toward the switch it carries the real pair from the dialog record.

### 6.8 Carrier registration token

The switch REGISTERs its gateway at a carrier through FreeSBC (`registerToCarrier`, `carrierreg.go`; sequence in §9.7). The carrier must later send inbound calls to a Contact that reaches FreeSBC, and FreeSBC must know which switch node registered it and what the switch's own Contact was.

- The switch node is the `edge.switch` node at the request's source address, else the first live node by name with that IP (`switchPool.switchNodeFor`). A node a reload removed (§7.6) is named only for an un-REGISTER, which only removes, so the carrier stops sending to its Contact; any other REGISTER from it is answered 503.
- The Contact toward the carrier becomes `sip:<user>@public.ip:<port>;fsbc=<token>`, plus `;transport=` for tcp and tls (`carrierContactURI`). Its header parameters (`expires`, `q`) are kept. A wildcard `Contact: *` with `Expires: 0` goes upstream as is; any other wildcard is 400.
- The token is a truncated hash of node name and Contact (`carrierToken`). It is deterministic, so a FreeSBC restart does not strand the Contact the carrier holds: the switch's next refresh recreates the same token. It is an identifier, not a secret: anyone who can guess a node name and a Contact can compute it, but the carrier path admits only carrier sources.
- On a `2xx` the binding `token → {carrier, node, original Contact, expiry}` is stored for the expiry the carrier granted (`GrantedExpires`, `internal/sip/register.go`). A `200` to `Expires: 0`, or a granted expiry of 0, removes it; a wildcard un-REGISTER removes every binding of that node at that carrier. Challenges and failures change nothing.
- The table (`carrierRegTable`) is separate from the client `Location`: a client token is random and names a public client, a carrier token is derived and names a switch registration, and neither lookup resolves the other's token.
- On a carrier request (`carrierRURI`) a token that names a live binding on a live node selects that node and restores the Contact (§6.2). A binding on a node a reload removed is treated as unknown: that node can bridge no new call. A request that arrives after a restart and before the switch's next REGISTER refresh also finds no binding. Both are treated as addressed to the DID.

### 6.9 Observability and admin

Carrier metrics are in §13.1, `GET /api/carriers` and `GET /api/carrier-registrations` in §13.3. The call list names the ends of a carrier call `carrier:<name>` and `switch:<ip:port>` (`dialogTable.calls`, `dialog.go`).

### 6.10 Stream transports to and from carriers

A `tcp` or `tls` carrier is the one stream peer FreeSBC dials (a client's flow is never dialed, §7.1). Every request to a carrier passes `requireFlow` (`forward.go`): when sipgo's pool holds no connection to the destination and it is a resolved address of a carrier of that transport (`carrierTarget`), `carrierConns.ensure` (`carrierconn.go`) opens one.

- **Why FreeSBC dials, not sipgo.** sipgo dials a stream destination with one process-wide `tls.Config` and the host it was given (here the IP), so it cannot carry a per-carrier server name, root set or client certificate. FreeSBC dials, handshakes and verifies (`carrierTLSConfig`: TLS 1.2 minimum, `ServerName` the configured host, no skip-verify), wraps the connection in the `streamConn` every accepted connection gets (§7.1a), and hands it to sipgo through a `dialListener` served beside the public listeners. sipgo then pools and reads it like an accepted one.
- `newCarrierConns` builds the tcp and the tls `dialListener` at startup, so the first stream carrier a reload brings needs no new goroutine.
- sipgo's own TLS config trusts nothing, so a dial sipgo makes itself in a race with a closing connection fails closed.
- A lost connection leaves the pool and the next request dials again, unless a reload removed or moved the carrier: then nothing is dialed and the request fails, and the old connection is no longer a carrier source, so the idle timeout closes it once no dialog uses it. Dials to one address are serialised.
- Certificates are loaded with the carrier view (§6.4), so a bad file fails startup or the reload; a reload that was asked for loads them again (§4.4). An open connection keeps its handshake.
- The leg's `side` is the listener's of that transport or, with no listener, a synthetic side at the default port marked `outbound` (§7.2), whose Via carries `;alias` (RFC 5923).
- Limits: a TLS 1.3 server that rejects FreeSBC's client certificate after the client handshake has completed is noticed only when the connection fails, so the call times out (408) rather than being refused at once. A request toward a carrier that connected to a listener itself and has since disconnected has no address to dial and fails.

## 7. SIP processing — edge plane (proxy)

The edge does not use sipgo's dialog sessions; it owns its own `dialogTable`.
Call-ID, From/To tags and CSeq pass through untouched.

### 7.1 Planes, listeners and direction dispatch

| Side | Transports | Trust |
|---|---|---|
| Public | `udp`, `tcp`, `tls`, `ws`, `wss`, each on `public.bind` and the port set by `edge.listen` | untrusted; full shield treatment |
| Private | `udp` only, the one socket `Config.PrivateAddr`; in the single-IP layout that is the public `udp` socket, and only an `edge.switch` source IP is private | trusted; exempt from the shield |

`side` (`internal/edge/topology.go`) describes one leg: plane, transport,
advertised IP and port, and `laddr`, the pinned local socket address, set for
UDP only. Its Via, Record-Route and Contact name the leg's transport, so the
double Record-Route covers a transport change between legs. The Request-URI
toward a TLS client is `sip:` with `;transport=tls`, not `sips:`, which would
require TLS on the switch leg as well. `side.via` adds `rport` on UDP only
(RFC 3581).

**FreeSBC never dials a client.** `requireFlow` (`forward.go`) fails a request
toward a stream client whose connection is not in sipgo's pool, because sipgo
would otherwise dial the destination (RFC 5626 §5.3: a NAT'd client has no
dialable address).

**Read filter** (`Server.readFilter`, `internal/edge/edge.go`). It runs before
the parser on every read and is the only place that sees the local socket a
request arrived on. A UDP datagram or WebSocket frame over `fsip.MaxReadSize` (24 KiB) is dropped; the
cap sits below sipgo's 32 KiB read buffer, so an oversized one is dropped rather
than parsed as a truncated message. A tcp or tls read is an arbitrary chunk of
the byte stream: dropping one would desynchronise sipgo's stream parser, so
there the connection bounds the message instead (§7.1a). Sockets are told apart
by the **local** address and transport of the read, so `edge.listen.tcp` may sit
on 5060 beside the private UDP socket:

- The **private socket**: only the IP of a switch node, live or retiring
  (`switchPool.fromUpstream`, §7.6), may speak on it; any other source is
  dropped. On Linux it also carries a BPF ingress filter
  (`privateSocketFilter`, `privatefilter_linux.go`) that queues only datagrams
  that arrived on the interface owning `private.ip`, or on loopback. Linux's
  weak host model would otherwise deliver a datagram addressed to the private IP
  and sent into the public NIC, with a spoofed switch source. The filter reads
  `skb->dev->ifindex`, so VRF, asymmetric routing, tunnels and a runtime
  interface change are dropped (docs/edge.md).
- The **shared socket** (single-IP layout, `Server.shared`) serves both sides,
  so `trusted` adds the source: a UDP read is `arrPrivate` only if its source IP
  is a switch node's, and every other source is a **public read** in the full
  sense of the next item, not a drop. No BPF filter is attached, because public
  traffic arrives on the same NIC. Trust here rests on the source IP, which a
  forged datagram reaching the socket carries
  ([edge.md, "Single-IP host behind a 1:1 NAT"](edge.md#single-ip-host-behind-a-11-nat)).
- Every **public listener**: a read from a banned source is dropped, and on a
  stream transport its connection is closed; a read from a source with an empty
  rate bucket is dropped (§14.1). Both sit here and not in `guard`, because
  sipgo answers some messages itself before any handler runs (a stateless 400, a
  200 to a CANCEL matching a transaction), and so that a malformed flood cannot
  reach the parser for free. `guard` charges nothing, so a request costs exactly
  one token. There is no source allowlist (phones, browsers and carriers have no
  single fixed address, and the filter cannot tell a request from a response)
  and **no switch exemption**: the switch does not use a public listener.

One REGISTER check also runs here: a public **UDP** REGISTER carrying
credentials is scanned raw (`sip.ScanRegister`, `internal/sip/regscan.go`) and
handed to the credential guard (`registerReplayRead`, `edge/regguard.go`, §7.4),
because a credential retry on the branch FreeSBC has just challenged is a
retransmission to sipgo, which answers it with the cached 401 and never runs a
handler.

**Arrival marker** (`edge/arrival.go`). sipgo hands a handler only a message's
source, never the local socket it arrived on. So when the filter accepts a UDP
**request** on the private socket, it returns a **new** byte slice (sipgo's read
buffer is never written to) with one header inserted after the request line:

    X-FreeSBC-Arrival: <32 hex chars of a per-process secret>;private

Public reads are never stamped. `guard` takes the marker **first**, for every
request on every transport (`arrivalMarker.take`): the arrival is private only
when the first occurrence equals that value (constant-time compare); anything
else is **public**. Every `X-FreeSBC-*` header is stripped either way (§6.3), on
a clone, because the original is shared with sipgo's server transaction, whose
`100 Trying` timer reads its headers from another goroutine. The handler gets
the result as `inbound{src, arr}`, so no handler re-derives the plane.

Trust is therefore keyed on the **local socket alone** (plus the source IP on
the shared socket): a datagram that reaches a public listener from the switch's
own address, spoofed or not, is a public datagram. The secret is the trust
anchor: it lives in process memory and is never logged or sent, and a leaked one
would let a public sender claim the private socket.

**`guard`** (`Server.guard`, `edge.go`) wraps every handler, in this order:

1. Grow the goroutine's stack once (`growStack`), while it is still shallow,
   instead of several times deep inside the INVITE and BYE paths.
2. Take the arrival marker.
3. Set a `recover()` that logs and counts a panic and answers 500 only when the
   transaction has had no final response (`finalTracker`).
4. Drop a request with an unparseable source silently.
5. For a public arrival only: `shield.CheckScanner` (the ban re-check and the
   scanner verdict), then the structural caps (`Server.requestOverCap`,
   `structcap.go`). A drop is silent.
6. Count the request. The method and transport labels fold into fixed sets with
   an `OTHER` bucket, so a client cannot add a label value.

**sipgo's log records.** sipgo logs at Error records that any remote peer can
trigger, some with the rejected bytes or request text in them. Every logger
handed to sipgo is therefore wrapped in `sipgoHandler`
(`internal/edge/sipgolog.go`): parse failures, failed WebSocket upgrades and the
peer-triggered transport and transaction errors are rewritten to Debug without
the peer's bytes, counted (§13.1), and summarised by at most one Warn a minute
per kind. sipgo's `non-websocket header:` records, which carry header values,
are dropped. The records carry no source address, so they are never strikes. The
matching is on sipgo's message strings; the contract tests in §2.1 fail if one
changes.

**Drain mode** (`Server.SetDraining`, `edge.go`). While draining, a new carrier
call, in either direction, is answered **503** with `Retry-After: 30`; so is an
out-of-dialog OPTIONS from a carrier source, from the switch to FreeSBC itself,
or from the switch to a carrier host (not proxied). The INVITE 503 is the
guarantee; the OPTIONS 503 only lets a trunk or the switch see the node leave.
Everything else is handled as usual: calls to and from registered clients,
in-dialog requests, REGISTER and media. The state is runtime only, a restart
starts not draining, and nothing exits when the calls reach zero: the operator
polls `active_calls` and restarts.

**Global call admission control.** `beginDialog` (`invite.go`) is the one place
every out-of-dialog INVITE passes, after admission and before any media is
allocated; a re-INVITE never reaches it. In order:

1. Drain, for a carrier call.
2. The session cap, checked and taken inside `dialogTable.begin` (`dialog.go`)
   in the same critical section that appends the record. `dialog.end` releases
   it in its single state transition, so every teardown path does. A full table
   answers **503** with `Retry-After: 5`.
3. `shield.invite_rate_limit`, one global token bucket (`Limiter.Allow`,
   `internal/shield/ratelimit.go`). A refusal ends the just-opened early dialog
   and answers **503** with `Retry-After: max(1, ceil(interval/n))`. A
   retransmission reaches the existing server transaction, so it is charged
   once.

**Unanswered calls per source.** Media is anchored before the switch has
authenticated the caller, so `inviteToUpstream` admits at most
`maxEarlyPerSource` (64) unanswered calls per public source IP (`admitEarly`,
`invite.go`) and refuses one more with **503** before anything is allocated. A
call gives its place back when it is answered or before its final goes out
(§7.7). The count is per IP, so a flood spread over many source ports is bounded
too. Carrier sources are exempt (§6.2).

### 7.1a Stream connections

`internal/edge/stream.go`. sipgo's tcp, tls, ws and wss transports accept every
connection and read it for ever: no cap, no deadline, and for ws/wss the TLS
handshake and the HTTP upgrade run inline in the serial accept loop, where one
stalled client blocks every later one. The edge therefore hands sipgo its own
listener (`streamListener`) and bounds every stream transport the same way.
Every timeout is in §15.2, every refuse and close reason in §13.1.

- **Accept.** Each raw connection is prepared on its own goroutine, and only a
  ready one reaches sipgo's `Accept`. Preparation refuses, silently by closing,
  a banned source, a connection over `streamMaxConnsPerIP` (256; an IPv6 source
  by its /64) or `streamMaxConns` (10000), and a source out of rate tokens: a
  connection costs one token, so a flood of handshakes meets the same budget as
  a flood of requests. It then completes the TLS handshake and, for ws/wss,
  receives the whole HTTP upgrade request (at most `streamUpgradeMax`, 8 KiB). A
  failed `Accept` that is not a shutdown is retried with a growing pause, so the
  listener cannot die while the process runs.
- **Connection strikes** (`connstrike.go`, §14.1). A connection that fails
  before it can carry SIP is a strike against its source: a failed TLS handshake
  after the peer sent a byte, an incomplete or oversized upgrade request, and a
  complete one that sipgo will refuse. That last verdict is sipgo's own:
  `upgradeRefused` runs the same gobwas/ws upgrader on the buffered request with
  its answer discarded, and sipgo still answers the HTTP error. A connection on
  which the peer sent nothing (a TCP health check, a port scan) never strikes.
- **Same-host proxy** (`forwarded.go`). A ws/wss connection whose source is a
  local address (`localAddrSet`, snapshotted in `New`) is a reverse proxy on the
  same host. `prepare` defers its per-source admission until
  `streamListener.bindClient` has taken the client from the upgrade request's
  `X-Forwarded-For` (`upgradeClientAddr`: the rightmost entry that is not
  local), or the socket address when there is none. Every per-source protection
  reads the client through `Server.clientIP` / `clientAP`; the connection's
  identity (sipgo's pool, `Binding.Source`, dialog routes, `requireFlow`, the
  HEP mirror), the shield's per-socket floor and every carrier test stay on the
  real socket. A non-local source's header is ignored. A local connection that
  named no client strikes no one, and the header of an incomplete request is not
  trusted.
- **Carrier connections**, dialed or accepted from a carrier source, count
  against `streamMaxCarrierConns` (1024) instead of `streamMaxConns`, so public
  junk filling the 10000 cannot block a carrier call.
- **Message bounds.** `streamConn.Read` feeds the bytes to a framer that only
  follows message boundaries (`sipFramer`, `wsFramer`); sipgo still parses. A
  message over `fsip.MaxReadSize`, or a `Content-Length` that is not a number or
  disagrees with a second one, closes the connection. On tcp/tls each message
  that starts and each keep-alive read costs a rate token, and an empty bucket
  closes the connection rather than dropping a chunk. On ws/wss the read filter
  charges one token per message read, but sipgo reads every frame of a
  fragmented message, and steps over control frames, inside one read, so
  `wsFramer` also charges each continuation and control frame.
- **Deadlines.** While a message is arriving the read deadline runs from its
  first byte (`streamMessageTimeout`) and later bytes do not reset it, so a
  client trickling a header cannot hold the connection. Between messages it is
  `streamIdleTimeout`; when it expires the connection is closed unless it is in
  use (`streamBusy`): a live registration made over it, a dialog routed to it,
  or a carrier source. A registered flow is therefore never reaped for being
  quiet. Keep-alive bytes do not defer the idle close. Every write has a
  deadline (`streamWriteTimeout`), so a client that stops reading cannot pin a
  transaction goroutine. A policy close returns `io.EOF` to sipgo.
- **WebSocket keep-alive** (`wsping.go`). A vanished browser leaves a half-open
  connection that the idle timeout spares while it holds a binding, so the
  switch would keep ringing a dead agent. Every accepted ws and wss connection
  is therefore pinged every `wsPingInterval` and closed when no pong is read
  within `wsPongTimeout`, whatever it carries; the close drops its bindings, so
  the switch's next INVITE gets a 404 at once. Two sipgo behaviours shape the
  write side (`TestSipgoWSFrameContract` guards both):
  - `WSConnection.Write` writes each frame as two unlocked `Write` calls, header
    then payload, so a ping or another transaction's frame could land between
    them. `streamConn.writeWS` holds a lone frame header (`wsFrameHeader`)
    behind a write gate until its payload arrives and writes both at once;
    `streamConn.writePing` takes the same gate.
  - `WSConnection.Read` steps over a control frame's header but not its payload,
    and a pong echoes its ping's data, so the ping is empty.
- **Close.** `streamConn.Close` runs once: it frees the slot and calls
  `Location.RemoveBySource`, which drops the bindings made over the connection
  (§7.4) and, through the removal hook, their subscriptions.

sipgo's pool also keys an accepted connection by the listener's own address, so
a policy close followed by sipgo's own close logs sipgo's `TCP ref went
negative` at Warn. It is harmless.

### 7.1b HEP mirror to HOMER

With a `hep:` section the edge ships a copy of every SIP message it receives or
sends, on every socket, to a HOMER collector (`docs/homer.md`). Call-ID passes
through the proxy, so all legs of a call land in one call flow. The mirror is
`hepMirror` (`internal/edge/hepmirror.go`). Capture never blocks and never fails
a message: `hep.Sender.Send` only queues, and a full queue drops the copy.

- **Inbound** is taken in the read filter, after the size cap, the source check,
  the ban and the rate token have accepted the bytes and BEFORE the arrival
  marker is stamped: a flood the shield drops is not mirrored, and the secret
  never leaves the process. A tcp or tls read is a chunk, so it is split into
  complete messages by Content-Length (`nextStreamMessage`); a message split
  over two reads is not mirrored.
- **Outbound** has no hook in sipgo. The only tap is the package-level
  `sip.SIPDebugTracer`, called only while `sip.SIPDebug` is true. Both globals
  are unsynchronised, so `installHEPTracer` writes them once, before any server
  runs. `SIPTraceWrite` sees every send, retransmissions and sipgo's stateless
  replies included. `SIPTraceRead` is a no-op: it fires before the read filter,
  so it would mirror what the shield is about to drop.
- **Routing by local address.** The tracer is process-wide and carries no server
  identity, so it finds the mirror through `hepRoutes`, keyed by the local
  address of the socket that wrote. `Run` registers every listener before it can
  send; a dialed carrier connection registers its ephemeral address and removes
  it when it closes. sipgo reports TLS as "TCP" and WSS as "WS"; the HEP protocol
  field is only 17 (UDP) or 6, and the local port tells the sockets apart.
- **Fields.** The local end equal to `public.bind` is reported as `public.ip`
  with the `edge.advertise` port, so the ladder matches the SIP headers behind
  NAT; on the shared socket a message to or from a switch node keeps the socket's
  own address (`hepMirror.toSwitch`). The correlation ID is the Call-ID; a
  message without one is not mirrored, since HOMER cannot place it and a
  malformed flood must not become collector load.
- **`hep.redact_auth`** masks `Authorization` and `Proxy-Authorization` in the
  mirrored copy only (`redactAuthHeaders`).

The sender's own behaviour (bounded queue, reconnect, no auth key) is in
`internal/hep`'s package doc.

### 7.2 Topology snapshot

`topology` is built once in `edge.New` (`buildTopology`,
`internal/edge/topology.go`) and read without a lock. It holds the public sides
keyed by transport (one per `edge.listen` port, advertising `public.ip` and the
`edge.advertise` port, plus a synthetic side for each tcp or tls carrier
transport with no listener, §6.10), the private side, and the two advertised
media addresses.

The public side set is the only part written after `New`: an atomic pointer to a
map that is replaced, never written in place. A reload that brings the first
carrier of a transport with no listener adds that side before the carrier is
published (`topology.addCarrierSides`, on the watcher goroutine, its only
writer). A side is never removed: a live dialog of a carrier a later reload
removes still resolves its side through it.

The switch nodes are a `switchPool` instead, which a reload replaces (§7.6): the
endpoints with a **sorted** name list (map iteration order must never leak into
routing), the retiring nodes, and the IPs of both. Nodes are **literal
IP:port**, checked by `config` validation: a name would make routing and
failover depend on a resolver at call time, and a poisoned resolver could
redirect the private leg.

`topology.isSelf` compares host and port only, defaulting a missing port to
5060; `isSelfVia` defaults it by transport (`fsip.DefaultPort`: 5061 for TLS,
and the RFC 7118 §5 HTTP ports 80 and 443 for `ws` and `wss`).

A NAT SIP ALG may rewrite FreeSBC's own address inside a message
(`docs/troubleshooting.md`), so the address alone is not enough to recognise a
Route, a Record-Route or a Via as FreeSBC's:

- A public side's Record-Route carries the flag parameter `fsbc-rr`
  (`recordRouteMarker`), distinct from the `fsbc` routing token. `isSelfRoute`
  is `isSelf` or a URI carrying the marker. It is used only for Route stripping,
  the teardown cut (`OwnRecordRoute`) and `isPublicURI`, never for a Request-URI
  or a Via. A public party can forge the marker, but each use only strips or
  cuts an entry or, in `restoreOwnRecordRoutes` (`hide.go`), replaces it with
  FreeSBC's own advertised one: it can drop that party's own hop and never makes
  FreeSBC follow a foreign route.
- A Via is recognised by `isSelfVia` or by the branch FreeSBC put on the
  forwarded request (`popOwnVia`, `forward.go`), so a rewritten sent-by is
  accepted only on a response to a request FreeSBC sent. A response dropped for
  its Via is logged at WARN once a minute (`logUnroutable`).

### 7.3 Method dispatch

Handlers are registered in `Server.Run` and dispatched by sipgo's own
`Server.handleRequest`. Its closing `TerminateGracefully` leaves a finished UDP
transaction to sipgo's timers and returns at once, so a finished transaction
parks no goroutine (`TestServerTxDoesNotParkGoroutines`).

The dispatch of an out-of-dialog request from the switch is the table in §6.1.
The rest:

| Method | Handling |
|---|---|
| REGISTER from a public source | proxied to a switch node (§7.4) |
| INVITE, no To tag | dispatched by arrival and classification (§7.5); `Require: 100rel` is no special case |
| INVITE, To tag present | `onReInvite` (§7.9) |
| ACK | stateless forward (§7.8) |
| CANCEL | only orphan CANCELs reach the handler (§7.8) |
| PRACK, UPDATE | `onPrackUpdate` (`prack.go`): **481** with no To tag or no dialog the tags name (early forks included); a PRACK with SDP that answers no owed offer → **488**; otherwise `onInDialog` (§7.8, §7.9a) |
| BYE, INFO | `onInDialog` (§7.8) |
| NOTIFY | matched against the subscription table first, whatever its `Event` (§7.8a), then `onInDialog`. From the public side one that names no subscription or dialog is **481**. One from the switch with a To tag that `directionFor` cannot route is forwarded by Call-ID alone (`relaxedNotifyDirection`, §7.8) |
| SUBSCRIBE | `onSubscribe` (`subscribe.go`, §7.8a) |
| REFER | `onInDialog`: **481** with no dialog, **603** on a carrier dialog, else forwarded unchanged (§7.8a) |
| MESSAGE | `onMessage` (`edge/message.go`, §7.8a) |
| OPTIONS from a public source | answered locally with **200** + `Allow`, never forwarded: relaying every phone's keepalive would multiply the switch's load |
| PUBLISH, anything else | `onNoRoute` (`edge.go`): **405** + `Allow` |

A public OPTIONS or unhandled method is answered only for a live registration, a
carrier source or a To tag naming a live dialog (`admitPublicLocal`,
`admission.go`); anything else is dropped silently. A public NOTIFY, REFER or
MESSAGE with a made-up To tag is 481 and never hashed upstream, so the tag
cannot carry it past admission.

Every response is sent to `req.Source()` (symmetric response routing, RFC 3581),
so it reaches a phone behind NAT.

**Advertised extensions** (`sanitizeExtensions`, `internal/edge/extensions.go`).
`Allow` in every forwarded request and relayed response is cut down to
`allowedMethods` (`edge.go`). `Supported`, `Require`, `RSeq` and `RAck` pass
unchanged: reliable provisionals (RFC 3262) and UPDATE (RFC 3311) are end to
end. FreeSBC never makes a provisional reliable itself.

### 7.4 REGISTER proxying and binding lifecycle

`registerTimeout` (32 s) bounds **one whole attempt series**, not one attempt:
on UDP a silent node is indistinguishable from a slow one, so per-node budgets
would multiply the worst-case REGISTER latency by the number of nodes.

Per public REGISTER (`onRegister`, `internal/edge/register.go`):

1. **Abuse checks.** A drop is silent: no response, nothing forwarded.
   - *Enumeration limit* (`enumLimiter`, `internal/edge/admission.go`). Counts,
     per source (an IPv4 address or IPv6 /64), the **distinct AoRs** whose
     REGISTER the switch answered 403 or 404; at `enumMaxAORs` (10) in a fixed
     `enumWindow` (10 minutes) the source's REGISTERs are dropped until the
     window ends.
   - *Credential guard* (`edge/regguard.go`). The enumeration limit never sees a
     registrar that challenges (401) every guess, so failed credential attempts
     are strikes against their source (`shield.register_ban`). `pumpRegister`
     calls `registerOutcome` on every final, before relaying it. A 401, 403, 404
     or 407 to a REGISTER carrying credentials is a strike, unless the new
     challenge says `stale=true`. An attempt counts only when its nonce is one
     FreeSBC relayed to that source within `regNonceTTL` (15 min): a forger never
     sees the challenge sent to the address it claims, so forged datagrams can
     neither strike a victim nor fill the ban table. Each attempt counts once.
     Over UDP a retry that reuses the challenged branch within
     `regReplayWindow` (40 s, sipgo's Timer J plus a margin) is absorbed by
     sipgo's transaction, so the read filter counts it (§7.1). A refresh of a
     live binding from its own source and a carrier source never count; nor does
     an exchange the registrar never answered, which at the edge is a switch
     outage.
   - *Per-AoR lock* (`shield.register_ban_aor`; `aorTable`,
     `shield/aorstrikes.go`). A distributed brute force spreads guesses for one
     AoR over many sources, each under `register_ban`, so the same strikes also
     count per AoR and lock it. While locked, a REGISTER for the AoR is dropped
     unless its source holds a live binding of the AoR or is a carrier source.
     The drop is not an admission strike: a retrying real user would lose their
     whole IP. A full table evicts unlocked entries first (`aorEvictScan`), so a
     flood of distinct AoRs cannot push a lock out early. Trade-off: an attacker
     can lock a legitimate AoR by failing on purpose from many addresses; the
     live-binding exemption and the 2xx clear limit the damage.
   - A 2xx to a REGISTER with a matching credential (`credentialMatches`, below)
     clears the source's strikes and the AoR's strikes and lock. Any other 2xx
     clears nothing. Every table is a bounded LRU; nonces are stored as hashes
     and never logged.
2. `aorOf` derives the AoR from the **To** header (RFC 3261 §10.2); one that is
   empty, oversized or holds delimiter characters is **400**
   (`fsip.NormalizeAOR`).
3. `requestedExpires`: the Contact `expires` parameter wins over the `Expires`
   header (§10.2.1); `0` marks an un-REGISTER. When neither the request nor the
   200 OK carries a lifetime, the granted value is zero and `recordBinding`
   treats it as a **removal**, so a registrar that grants no expiry leaves
   FreeSBC no way to deliver inbound calls. A `Contact: *` is accepted only alone
   and with an expiry of `0`; anything else is **400** (§10.3 step 6).
4. Token: reuse the existing binding's token for this (AoR, Call-ID), else mint
   a random one. It must stay stable for the registration's whole lifetime,
   because the switch stores the Contact and uses it as the Request-URI of every
   future inbound call.
5. Walk `upstreamOrder(user)` (`edge/topology.go`) under the one budget. A node
   that answered nothing gets the `switchCooldown` penalty (§7.6), so the next
   REGISTER tries it later, and feeds its REGISTER circuit breaker
   (`cooldownTable.RegisterUnanswered`, `cooldown.go`): after
   `registerBreakerThreshold` (3) unanswered attempts in a row the node is not
   dialed at all for 30 s, then 1 m, then 5 m on each failed probe. Past the
   window one probe is admitted at a time, and any response closes the breaker.
   When every node is refused, the edge answers 503 + `Retry-After: 30` itself.

| Header | Treatment on REGISTER |
|---|---|
| Request-URI | **unchanged**: the phone computed the digest over it |
| Contact (request) | replaced with `sip:<user>@private.ip:5060;transport=udp;fsbc=<token>` (`registeredContact`), without the client's header parameters. `transport=udp` is forced because the switch copies the stored contact into the Request-URI of an inbound INVITE, and a leftover `transport=ws` would make it try to open a WebSocket back. A wildcard is forwarded as `*`, because it names every binding of the AoR, other devices' included |
| Expires (request) | when the Contact is replaced and the request had a lifetime, one `Expires` header carries it, so a Contact-parameter un-REGISTER still removes the binding at the registrar. With no lifetime none is added, so the registrar's default applies; a wildcard and a Contact-less query keep theirs as sent |
| Contact (2xx) | when the request had a Contact: every Contact is removed and the client's own URI restored with `expires=<granted>`, since sip.js treats a Contact mismatch as a failed registration. After a wildcard none is restored. A query (no Contact) gets the registrar's list verbatim |
| Via | top Via annotated with `received`/`rport`; FreeSBC's own Via prepended |
| Route, Record-Route | Routes naming FreeSBC stripped; Record-Route **not added** |
| From, To, Call-ID, CSeq, Authorization | not rewritten in the request; credentials, challenges and nonces are never logged |

**Failover rule**: the next node is tried whenever the attempt produced **no
final response**, so a node that answered only provisionally and then died is
still failed over, unlike on the INVITE path. The cooldown penalty is applied
only when the attempt produced **zero** responses. **Any** final response,
rejections included, is a real judgement and ends the series. A 401/407 from a
node reached after failover is expected, because the pool members share a
registration store. After the loop: **504** if the budget expired, else **503**.

**Binding expiry always comes from the response**: `fsip.GrantedExpires` prefers
the `expires` parameter of **this binding's** Contact, the one carrying its
`fsbc` token, since the 200 lists every binding of the AoR (§10.3 step 8) and
another device's lifetime must not be taken for this one; then the response's
`Expires` header, then the requested value.

**What a 2xx must prove** (`bindingProof`, `internal/edge/registerproof.go`). A
binding is admission state (its source may place INVITEs), so `recordBinding`
records or refreshes one only when the REGISTER had a Contact and either:

- carried a credential whose digest username equals the To user
  (`credentialMatches`; with `edge.allow_register_auth_mismatch`, any
  credential). The registrar's 2xx is the proof that the digest was valid; or
- refreshes a live binding of the same AoR and Call-ID held by the same source
  (`refreshesBinding`, `regguard.go`).

Otherwise the 2xx is relayed unchanged but no binding is recorded, and it is
counted and logged with the reason (`rejectBinding`). Removals are not judged. A
Contact-less REGISTER is a query (RFC 3261 §10.2.1) and neither adds nor removes
a binding, whatever Expires it carries.

`Location` (`location.go`) holds the bindings under one `RWMutex`, indexed by
token, by AoR, by source address and by source IP. Every insertion goes through
`Put` and every removal through `deleteLocked`, which keep the indexes in step.
There is no eviction: over `defaultMaxBindings` (20000) in all or
`defaultMaxPerAOR` (10) a new binding is refused. `Put` prunes only its own AoR,
because REGISTER is the hottest path and a full sweep would make one
registration's cost grow with the table.

```mermaid
stateDiagram-v2
    [*] --> Active: recordBinding -> Location.Put (2xx with granted > 0)
    Active --> Active: refresh (same AoR+Call-ID) keeps Token, updates Source/ExpiresAt
    Active --> Removed: un-REGISTER or granted <= 0 -> Location.Remove
    Active --> Removed: Contact * un-REGISTER -> Location.Remove for every binding of the AoR
    Active --> Removed: stream connection close -> Location.RemoveBySource
    Active --> Expired: ExpiresAt passed (invisible to lookups)
    Expired --> Removed: Location.Prune / pruneAORLocked
    Removed --> [*]
```

`Binding.Source` is the **transport source of the REGISTER**, never the Contact
host: the far side of the client's NAT pinhole for UDP, and the pooled
connection key for a stream transport. A browser's own Contact typically names a
`.invalid` host. A stream registration is reachable only through its own
connection (RFC 5626 flow semantics), so closing the connection removes it:
keeping the binding would make FreeSBC accept calls it cannot deliver. A
REGISTER over a new connection from the same device re-indexes the binding under
the new source, so the old connection closing afterwards removes nothing.
### 7.5 INVITE classification

`onInvite` (`internal/edge/invite.go`) dispatches on the **arrival**
`guard` passed in (§7.1), then on the request:

1. **Admission** of a public INVITE with no To-tag (`admitPublicInvite`,
   `internal/edge/admission.go`). It runs before anything that could answer a
   scanner. The source is, in order:
   - exactly the transport, IP and port of a live registration binding → a
     **client** call. A registration wins over a carrier source, so a client
     behind a carrier's address is never sent down the unauthenticated carrier
     path;
   - inside a carrier source (§6) → a **carrier** call, with the carrier's
     name;
   - anything else → dropped **silently** (`dropSilently`): the handler
     returns without responding, and sipgo's `Server.handleRequest` then
     terminates the transaction, which stops its automatic 100 Trying timer
     and sends nothing. A retransmitted INVITE opens a fresh transaction and
     is dropped the same way.

   The check keys on the transport source only, never on From or any identity
   header. A public INVITE from the switch's address is judged like any other.
2. To-tag present → `onReInvite` (§7.9).
3. Arrival on the **private socket** → `invitePrivate`
   (`internal/edge/carrier.go`), by Request-URI alone (§6.1): an `fsbc` token →
   `inviteToClient`, an `edge.carriers` entry → `inviteToCarrier`, anything
   else → **404**. FreeSBC is never an open relay for the switch.
4. Otherwise an admitted public INVITE → `inviteToUpstream`: a client call at
   the node's client port, a carrier call at its carrier port, stamped
   `X-FreeSBC-Carrier` (§6).

Every path opens its record with `beginDialog` (`invite.go`; refusals in
§7.7). An offerless INVITE is forwarded as it is in every direction; the offer
is the callee's first SDP (§7.9a).

### 7.6 Upstream ordering, failover, cooldown

Nodes are ranked by rendezvous hashing (`upstreamDialOrder`,
`internal/edge/topology.go`): the user part and each node name (`IP:port`) are
hashed with FNV-1a 64, combined, and the nodes sorted by score. Cooling nodes
go to the tail in the same order. The user is **lower-cased** first, because a
phone that REGISTERs as "Alice" and calls as "alice" must reach the switch
holding its binding. When every node is cooling the whole set counts as
available: a cooldown is a suspicion, not a verdict.

The nodes in `edge.switch_drain` (`endpoint.drained`) come after every
undrained node, and each of the two groups is ordered as above: available nodes
before cooling ones, and the whole group in hash order when all of it cools. A
cooling undrained node therefore comes before a drained one: a cooldown is a
suspicion that lasts 30 s, a drain the operator's statement that the node is
out of service. The cost is paid when every undrained node is dead and silent:
an INVITE reaches a drained node only after each node before it has failed (at
once on a transport error, after 32 s for a silent one), a SUBSCRIBE or MESSAGE
not at all (only the head of the order is tried), and a REGISTER once the
REGISTER breakers of the undrained nodes are open. Health is `critical` then,
and an undrain brings the node back at once.

The drain is read nowhere else on the request path: a drained
node is live, starts requests and keeps its carrier registrations. It is part
of the `switchPool`, not of the cooldown table, so no response undrains a node
and one request sees one state.

The hashed user is the From user, falling back to the To user and then the
Call-ID (`hashUserFor`, `invite.go`), so a user's calls land on the node its
REGISTER landed on. A carrier's call hashes the Request-URI user, the DID
(`carrierHashUser`, `carrier.go`).

`cooldownTable` (`internal/edge/cooldown.go`) is keyed by node **name**. A node
that answered nothing cools for `switchCooldown` (30 s); any final response
clears it. The same table holds the REGISTER circuit breaker (§7.4), which
stops REGISTERs being dialed to a node; INVITEs use the cooldown alone, which
only reorders. There is deliberately **no active probing**. When an INVITE
fails over is in §7.11.

**Reload.** `Server.pool` is an atomic pointer to the current `switchPool`. A
request loads it once (`Server.switches`, `topology.go`) and takes its dial
order and every endpoint from that one pool, so a reload during a failover
series cannot leave an attempt without a destination. A reload of
`edge.switch`, `edge.switch_drain` or `edge.switch_carrier_port` stores a new pool
(`Server.swapSwitches`, `switchreload.go`, §4.4). New out-of-dialog requests
hash over the new list at once, which moves only the users of the nodes added,
removed, drained or undrained; the shared registration database absorbs that. A dialog or
subscription keeps the route it recorded and never migrates.

A removed node is in no dial order any more but **retires**:

- Its IP stays in the pool, so the read filter still trusts it (§7.1),
  topology hiding still masks it (`isSwitchHost`, `hide.go`) and the carrier
  clamp still refuses it (§6.4). In the single-IP layout a reload that puts a
  carrier on its IP fails meanwhile (`Server.checkRetiringCarriers`, §4.4).
- It starts nothing new, or every call it placed would keep it in use. A new
  request from it (`Server.fromRetiringNode`, `switchreload.go`) is answered
  503: an INVITE, a SUBSCRIBE, an out-of-dialog request in `onInDialog` other
  than a NOTIFY, and a carrier REGISTER other than an un-REGISTER. A carrier
  registration it made pins nothing any more (§6.8).
- Its in-dialog requests, responses, ACK, CANCEL and OPTIONS are unchanged,
  but a subscription on it is never extended: `forwardInSubscription`
  (`subscribe.go`) answers a refresh from either end 481, so the subscriber
  subscribes afresh over the live nodes.
- `Server.sweepRetiring` (`switchreload.go`), on the 30 s prune tick, drops it
  once `switchRetireGrace` (5 min, the longest an INVITE series that took the
  old pool can dial it) has passed **and** no live dialog or subscription has
  used its IP for `cancelLinger` (32 s, because a call's transactions can
  outlast its dialog). Its cooldown and breaker state go with it. A node
  re-added before that is live again.

`Server.poolMu` serialises the reload's store with the sweep's.

### 7.7 Dialog record

A dialog is identified the RFC 3261 §12 way: **Call-ID + the caller's tag +
the callee's tag**. `dialogTable` (`dialog.go`) groups records by Call-ID, and
every lookup but one then matches tags:

- `lookup` finds a **confirmed** record whose tags the request names in either
  orientation, which also says which end sent it. A request missing either tag
  names no dialog.
- `early` finds the **in-flight** record a CANCEL applies to, by Call-ID, the
  INVITE's From tag and its CSeq number (RFC 3261 §9.1), so a CANCEL that merely
  guessed a live Call-ID cannot end someone else's call, and one for the second
  of two attempts never ends the first.
- `begin` appends the record and takes the session slot (§7.1) in one critical
  section. It refuses an INVITE that merges with an **early** record of the
  same Call-ID, caller tag and CSeq number (RFC 3261 §8.2.2.2, **482**). An
  INVITE with another CSeq is a new attempt, not a copy: it opens its own record
  and takes its own slot, even while the first has no final yet. A confirmed
  record with the same identifiers is left alone too, so an INVITE can never
  tear down another call by reusing its Call-ID.
- `newestRoutedByCallID` is the one lookup that ignores tags. Its only caller
  is the relaxed NOTIFY routing of §7.8.

The `dialog` holds **one `sdpOrigin` per leg**: the id is fixed for the
session's life and the version goes up by exactly one per body that leg is sent
(RFC 3264 §8), so an endpoint never sees jumps caused by bodies built for the
other leg. It also keeps the carrier's name (`setCarrier`), which selects the
carrier rules of §6 for every later request, and the real caller and callee
addresses that `restoreIdentity` puts back toward the switch (§6.6).
**Every mutable field of the record is guarded by the table's mutex**; the
attached `mediaSession` guards its own fields with its own mutex.

**Offer state.** `beginUpdateOffer` and `beginReInviteOffer` (`dialog.go`)
refuse (**491**) while an UPDATE offer is pending or an answer is owed, and
`beginUpdateOffer` also while a re-INVITE offer is pending. Crossing re-INVITEs
are let through (§7.9). `dialog.owed` is the `owedAnswer`
(`offerless.go`) of a delayed-offer exchange (§7.9a); at most one is
outstanding.

**A final frees the offer slot first.** A requester may send its next offer
the moment it has the final to the last one. So the UPDATE or re-INVITE that
claimed the slot releases it **before** its final goes out, relayed
(`beforeFinal`, `forward.go`) or generated; the handler also releases it on
return, for an end without a final. Two cases keep it longer. A re-INVITE whose
2xx carries an offer holds it until the ACK brings the answer (the `owedAnswer`
releases it). A re-INVITE abandoned at the backstop holds it until
`abandonReInvite` (`indialog.go`) returns, because the far end has the offer
until the CANCEL takes effect.

**Forks (early dialogs).** While the record is early, every response is
attributed to a fork by its To tag. An `earlyFork` (`dialog.go`) holds that
fork's own answer body, codecs, media address, `o=` identity and **route**. The
route is written before the fork's first response is relayed, which lets a PRACK
or UPDATE in an **early** dialog be matched and routed (`lookupEarly`); a
re-INVITE, BYE, INFO or NOTIFY still needs a confirmed record.

- A fork's first body is negotiated against the **original** offer; a later
  body on the same fork is answered with the same bytes again. An UPDATE
  answered in an early dialog replaces that body (`noteForkUpdate`), so the
  later 18x and the 2xx restate the new one.
- There is **one media session per record**. The media follows whichever fork
  answered last, and then the one that sent the 2xx (`followFork`,
  `edge/media.go`).
- A body-less 2xx on a fork that never answered reuses the answer the media is
  following, for a far end whose 183 and 200 carry different To tags.

```mermaid
stateDiagram-v2
    [*] --> dialogEarly: begin(callID, callerTag)
    dialogEarly --> dialogEarly: response on fork (To tag)
    dialogEarly --> dialogConfirmed: confirm(calleeTag, route) before relaying the 2xx
    dialogEarly --> dialogEnded: endUnlessUp / end
    dialogConfirmed --> dialogEnded: end
    dialogEnded --> [*]
```

`confirm` runs **before the 2xx is relayed**, so the ACK the caller sends the
instant it sees the 2xx always finds the record. It refuses when the state is
not early, no media was ever anchored, or the call has been cancelled. It
starts one goroutine per call, which waits for the session's `Done` and then
ends the dialog. `end` is idempotent: the state transition under the mutex
elects the one caller that does the work and whose `endReason` is recorded.
`endUnlessUp` ends only a still-early dialog; every INVITE path runs it through
`inviteFlow.release`.

**A final frees the attempt first.** A caller may send its next INVITE the
moment it has a final, as it does with credentials after a 401. So
`inviteFlow.release` (`invitefail.go`) ends the early record (session slot,
media ports) and gives back the place under `maxEarlyPerSource` **before** any
non-2xx final goes out, relayed or generated; the handler also defers it, for an
end without a final. A final that is dropped rather than relayed releases
nothing. The 487 after the caller's own CANCEL is the exception: sipgo sends it
while the call is still being torn down, so the attempt keeps its slot and place
until that is done (at most about `cancelDrain`), but does not merge with the
next INVITE, whose CSeq differs.

**Provisionals a final overtakes (sipgo workaround).** sipgo starts one
goroutine per response, so a 180 or 183 read just before a 200 can reach the
INVITE client transaction after it, which then drops the 1xx (RFC 6026 §7.2).
`provTable.observe` (`prov.go`), the transport layer's `OnMessage` handler, runs
in the read goroutine in wire order and records up to 32 responses per INVITE
transaction, registered before its request is sent. When `pumpInvite`
(`invite_leg.go`) reads a final it first relays every recorded provisional that
arrived before it and that the channel did not deliver, so a 183's fork answer
is recorded before the 2xx. The observer runs after the transaction layer
started the response's goroutine, so the final may not be recorded yet; then
every recorded provisional precedes it. A 1xx that arrived after the final is
never replayed. Re-INVITE relays and forked 2xx after the first are not
covered. Remove it when sipgo delivers responses to one transaction in arrival
order (upstream: emiago/sipgo#306).

**2xx retransmissions and late forks (Timer M).** The INVITE client transaction
is **not** terminated after a 2xx: sipgo keeps it in the RFC 6026 Accepted
state until Timer M (64·T1) and passes every later 2xx to the hook `watch2xx`
(`invite_leg.go`) installs. A retransmission of the confirmed dialog's own 2xx
is relayed again, never re-negotiated, so one lost 200 on the caller's leg does
not fail the call (RFC 3261 §13.3.1.4, §16.7 step 10). A 2xx from **another**
fork is a second dialog with no media anchor: FreeSBC ACKs and BYEs it once
(`refuse2xx`) and only re-ACKs its retransmissions. The same applies to a 2xx
it cannot anchor and to one that races a CANCEL.

**No callback keeps an ended dialog alive.** A transaction lives about 32 s
after it finishes, and a stopped `time.Timer` keeps its closure until the
runtime cleans its heap. So callbacks registered on them capture a `dialogHook`
(`dialog.go`), never the `*dialog` or anything bound to it. `dialog.end`
releases the hook; a later CANCEL or timer then does nothing, and a late 2xx is
ACKed and BYEd from the far side alone. Otherwise memory would scale with the
call rate (`TestEndedDialogNotRetainedByTransactionHooks`).

An `inviteAttempt` (`dialog.go`) holds the request **as forwarded**, so a CANCEL
carries the same top-Via branch, and the cancel function of the whole
**series**, never of one attempt. The stale entry deliberately survives between
two attempts, so a CANCEL arriving in that window still ends the series.

**There is no SIP-level dialog expiry timer.** Without a BYE, a confirmed dialog
is reclaimed only when its media session ends (§8.5, §8.7); an early one is
bounded by `inviteTimeout` (5 min). When media ends the dialog, `byeBothEnds`
(`indialog.go`) sends **each endpoint a BYE on behalf of the other** (RFC 3261
§15), built from the record, with a CSeq one above the highest the other
endpoint used. Otherwise both would keep a silent call, and the switch's own
later BYE would get 481.

**A missing 2xx ACK (`ack.go`).** When the 2xx of an initial INVITE is relayed,
the record notes the ACK the caller's plane owes and starts a 32 s timer (64·T1,
RFC 3261 §13.3.1.4), unless an owed answer already has its own backstop
(§7.9a). A miss is noted once per call, in one of three ways:

- The callee's BYE arrives while the ACK is owed (its own 64·T1 fires just
  before ours, and RFC 3261 §15 allows no other BYE before the ACK) and the ACK
  is still missing after `byeAckGrace` (500 ms: the ACK and the BYE are
  independent flows that can cross): `ack_timeout`, terminated by the callee.
  This is checked before the relayed BYE's outcome, since a caller whose ACK is
  lost often misses the BYE too.
- The timer fires: `ack_timeout`, terminated by the proxy, then `byeBothEnds`.
- `owedExpired` fires with the ACK also owed: it stays `answer_timeout` but is
  counted as a miss.

The WARN line names the advertised URI the ACK should have reached. Re-INVITE
2xx ACKs are not watched.

**Why a call ended.** `end` takes an `endReason` (`dialog.go`), a closed set that
is both the `reason` log value and the label of
`freesbc_edge_calls_ended_total`:

| Reason | Meaning |
|---|---|
| `bye_caller`, `bye_callee` | a BYE from that side whose final `byeEndsDialog` accepts (§7.8) |
| `bye_unanswered` | the far side never answered the relayed BYE (§7.8) |
| `rtp_silence` | the media silence watchdog (`media.CloseSilence`) |
| `dtls_failure` | a browser leg that failed to establish or whose peer was not verified (`media.CloseLegFailed`: ICE, DTLS or fingerprint) |
| `ice_failed` | an established browser leg whose ICE agent entered Failed (`media.CloseICEFailed`) |
| `media_fault` | any other close the dialog did not ask for, such as a relay goroutine's panic (`media.CloseFault`) |
| `reinvite_refused` | a re-INVITE 2xx whose answer cannot be anchored |
| `ack_timeout` | the caller never ACKed the 2xx; see above |
| `answer_timeout` | `owedExpired` (`offerless.go`), the 32 s backstop for an answer owed to a delayed offer (§7.9a) |
| `answer_unusable` | the answer to a delayed offer in an ACK or PRACK, or the 2xx answer to an UPDATE, cannot be anchored |
| `shutdown` | `byeOnShutdown` (`edge.go`), which also sends both ends a BYE; `closeAll` for a call answered during its wait (§4.5) |

`internal/media` reports why a session closed without knowing about SIP: the
winning close stores a `media.CloseCause` before `Done` fires, so a later
`Close` cannot rewrite it. `terminated_by` in the `call ended` line is the side
that sent the BYE, or `proxy` for every timer, media, refusal and shutdown
reason. An early dialog that `endUnlessUp` ends is neither logged nor counted.

After `stats` the line has three values per side, `rtp_public_*` and
`rtp_private_*` (`mediaSession.addrs`, `edge/media.go`). They are read outside
`dialogTable.mu`, as they are for `/api/calls`, which has the last two:

| Value | Meaning |
|---|---|
| `seed` | the address the side signalled in its latest applied SDP, also when FreeSBC does not send there: a pinned client (§8.4), a refused address. Empty for a browser |
| `target` | where FreeSBC sent the side's RTP (`SendTarget`): the latched source, before a latch the seed or its pinned form, empty when nothing was sent. For a browser, the address in the ICE pair selected last (§8.7) |
| `port` | FreeSBC's local RTP port toward the side |

So `target` alone does not say whether a side latched; `RTPPacketsRx` in `stats`
does.

**A silent public leg (`mediawatch.go`).** A public leg that should be sending
and has had no RTP packet accepted for `mediaWatchWait` (10 s) logs one Warn, `no
RTP accepted from the public side of a call that should have two-way media`,
and counts once in `freesbc_edge_media_never_latched_total`. It ends nothing; the
silence watchdog does that (§8.5). The clock runs only while all of this holds,
and starts from zero each time it becomes true (`updateMediaWatchLocked`):

- the call is confirmed and owes no SDP answer (§7.9a);
- a browser leg is established;
- the SDP last applied from **both** sides is `sendrecv` and not on hold with
  `0.0.0.0` (`talks`). Any other direction counts as held, because many phones
  hold with `sendonly` and then send nothing. `0.0.0.0` from a browser is no
  hold: it means no candidate yet (RFC 8840 §4.1.1). A refused re-INVITE applies
  nothing, so it leaves the clock alone.

When the clock runs out it reads the leg's packet count once, and the call is
done with the watch: RTP accepted at any time, early media included, means no
Warn. It is a timer that captures the `dialogHook`; there is no goroutine and
nothing on the packet path. The Warn has the public side's three values, `after`,
`webrtc`, `carrier`, `rtp_rejected` and `srtp_rx_drops` (§8.10). Both counts at
0 do not prove that nothing arrived, since some drops are counted nowhere.

**Why an INVITE was refused.** A final response the edge itself sends to an
out-of-dialog INVITE is counted by `rejectInvite` or `rejectBusy` (`invite.go`)
in `freesbc_edge_invite_rejects_total{reason}`:

| Reason | Response | Cause |
|---|---|---|
| `early_cap` | 503 | `maxEarlyPerSource` reached for a client source (§7.1) |
| `draining` | 503 + `Retry-After: 30` | drain mode is on and the call is a carrier call (§7.1) |
| `shutting_down` | 503, with `Retry-After: 30` when refused by `beginDialog` | the dialog table is closed (§4.5) |
| `loop_detected` | 482 | the INVITE merges with one still in progress: same Call-ID, From tag and CSeq number |
| `no_public_side` | 488, 480, 503 | no listener for the INVITE's transport, or for the client's or carrier's leg |
| `webrtc_disabled` | 488 | a call to a ws/wss client with no DTLS identity |
| `no_target` | 404, 503 | a switch INVITE naming no client token or carrier, or from a retiring node (§7.6), a client with no binding, a carrier with no resolved address |
| `too_many_hops` | 483 | Max-Forwards exhausted |
| `media_failed` | 488 | no common codec, a renumbered answer, an unparsable or unanchorable body |
| `port_exhausted` | 503 | `media.ErrPortsExhausted` |
| `upstream_failed` | 503; 480 for a client; 408 for a client or carrier whose INVITE transaction timed out | no far end gave a final response |
| `timeout` | 408 | the INVITE's own budget ran out |
| `session_cap` | 503 + `Retry-After: 5` | `shield.max_sessions` calls already hold a slot (§7.1) |
| `invite_rate` | 503 + `Retry-After` | `shield.invite_rate_limit` exhausted (§7.1) |
| `credential_mismatch` | 403 | a registration source's credential names a username no live binding at its transport and source has proved (§14.1) |

Not counted here: a silent admission drop
(`freesbc_edge_admission_drops_total`), a response relayed from the far side, a
re-INVITE refusal, and the 487 sipgo sends for the caller's own CANCEL.

**Why an INVITE never connected.** Every out-of-dialog INVITE that ends without
a confirmed dialog writes one `invite failed` line (`Server.inviteFailed`,
`invitefail.go`) and counts in
`freesbc_edge_invite_failures_total{leg,direction,class}`; the caller's own
CANCEL is logged at Debug and not counted, and a 3xx is not a failure. `leg` is
the far end the INVITE was heading for. A far-end final is read as received,
before hiding strips its `Reason` header. `reason_phrase` and `sip_reason` come
from the far end and are cut at 256 bytes; no SDP or credential is logged.

### 7.8 Forwarding mechanics

`prepareForward` (`forward.go`) implements RFC 3261 §16.6 on a clone, so the
inbound request stays intact for the response path. What is not obvious:

- `rport=` is filled **only when the client asked for it** with an empty
  `rport` parameter; `received=` is added when the top Via's host differs from
  the real source.
- `stripOwnRoutes` removes **leading** Route values naming FreeSBC in a loop:
  after a transport change there are two of them.
- Max-Forwards: a request that **arrived** with 0 is **483** (RFC 3261 §16.3
  step 3). The header is replaced, not decremented in place, because sipgo's
  `Clone` shares the header pointer with the original and every failover
  attempt re-forwards that original.
- `X-FreeSBC-*` headers are stripped here; what FreeSBC stamps for the switch is
  added after it returns.
- **RFC 5658 double Record-Route** on dialog-opening requests (INVITE,
  SUBSCRIBE), never on in-dialog ones: the origin-facing value is prepended
  first, so the destination-facing one ends up on top. A UAS builds its route
  set from the request's list in order, a UAC from the response's list in
  reverse (RFC 3261 §12.1). Only the private side sees the pair (§6.6).
- `Laddr` comes from the side, which pins the UDP socket the request leaves by.

A request toward a carrier or a client goes through `prepareForwardFor`
(`hide.go`), which applies the hiding rules of §6.6 on top; `hideLeg` picks the
mode per request.

Every outbound request uses `noBuild` (`forward.go`), a no-op
`sipgo.ClientRequestOption`: passing *any* option suppresses sipgo's default
request-building pass, which would otherwise add its own
Via/From/To/Call-ID/CSeq.

**Response relay** (`relayResponseHide`, `forward.go`) fails when the top Via is
neither FreeSBC's advertised address nor carries the branch of the request it
forwarded, or when popping it would leave none. A response to the switch may be
left with none, because the switch's own Vias are put back (`popOwnVia`). The
destination is the original request's source. `errResponseDropped` means "keep
pumping".

**100 Trying is never forwarded** (`Forwardable`, `sip/request.go`): the server
transaction generates its own, and a switch that sends 100 with a single Via
would make it unroutable.

**ACK** is forwarded **statelessly** (`onAck`, `indialog.go`), because a 2xx ACK
is a separate end-to-end transaction and sipgo refuses an ACK in
`TransactionRequest`. An ACK that cannot be routed is dropped with no response.

- An ACK whose top Via matches a live INVITE server transaction goes to that
  transaction, never to the ACK handler: every non-2xx ACK, and the 2xx ACK of
  a client that wrongly reuses the INVITE branch. sipgo parks a goroutine on it
  and logs `ACK missed` unless somebody reads `tx.Acks()`, so `guard` starts
  `drainAcks` (`edge.go`) for every INVITE. It absorbs the ACK of a non-2xx (the
  edge's own client transaction ACKs the far end's hop) and forwards the ACK of
  a 2xx. After a 2xx it stops at `ack2xxDrainWait` (8 s) instead of Timer L
  (32 s), so as not to hold a goroutine per INVITE that long.
- An ACK body is only ever the answer to an owed offer (§7.9a), matched on the
  answerer's plane and the INVITE's CSeq; any other body is dropped. The rebuilt
  body is kept in `dialog.lastAck`, so a retransmitted ACK, sent when the first
  never reached the callee, restates it without touching the media again.
  `ackMu` makes a duplicate ACK that arrives at once wait for the first.

**CANCEL.** When sipgo matches a CANCEL to a live INVITE server transaction it
answers 200, then fires the `OnCancel` hook **while holding the transaction's
FSM lock**, and sends the caller's **487** itself only after the hook returns
(`ServerTx.actCancel`, sipgo `sip/transaction_server_tx_fsm.go`). The hook
(`bridgeCancel`, `invite.go`) therefore does no network I/O. It **synchronously**
marks the record cancelled, and from that instant `confirm` refuses, so a 2xx
racing the CANCEL is ACKed and BYEd, never relayed after the 487. A goroutine
then sends the CANCEL (`sendCancel`, `invite_leg.go`) and cancels the series
context as soon as it is on the wire, which releases the media promptly.

An attempt is **tracked before its INVITE is sent**, so no CANCEL can fall
between the send and the bookkeeping. A CANCEL that takes an attempt whose
INVITE is not on the wire yet is not sent at once: it would overtake the INVITE,
be answered 481 and leave the INVITE ringing. `markSent` (`dialog.go`) tells the
sender to CANCEL the moment the INVITE is out.

The `onCancel` handler (`indialog.go`) only ever sees an **orphan** CANCEL. It
answers **200** if its Call-ID, From tag and CSeq number name an attempt it cancelled and
**481** otherwise. RFC 3261 §16.10 would have a proxy forward an unmatched
CANCEL statelessly; FreeSBC deliberately does not. Every INVITE it forwards has
a record, so such a CANCEL has nothing downstream to cancel, and relaying it
would let any source that knows a Call-ID inject CANCELs toward the switch.

A cancelled or timed-out attempt (`abandonAttempt`, `invite_leg.go`) keeps its
client transaction so the far end's final is still matched and ACKed (RFC 3261
§17.1.1.3): the pump waits `cancelDrain` (300 ms) inline, then a goroutine
(`lingerForFinal`) waits up to `cancelLinger` (32 s). A 2xx that crossed the
CANCEL is thus still ACKed and BYEd. Past `maxCancelLingers` (4096) at once the
transaction is terminated after the inline wait.

**FreeSBC's own ACK/BYE** (`ackThenBye`, `invite_leg.go`) are built with
`TeardownRequest` (`sip/request.go`), which follows the 2xx's route set, cut at
FreeSBC's own entries, for loose and strict routers. A first route that names a
hostname is never resolved, which keeps the edge free of DNS on dialog traffic;
the request then goes to the 2xx's transport source.

**INVITE backstop (Timer C).** When `inviteTimeout` expires, the pump CANCELs the
pending branch (RFC 3261 §16.8) and `giveUp` (`invite.go`) answers the caller
(§7.12).

**BYE / INFO / NOTIFY / REFER / MESSAGE / PRACK / UPDATE** (`onInDialog`,
`indialog.go`) are forwarded without Record-Route under a **32 s** budget, with
the Request-URI restored to the far end's own Contact (`retargetInDialog`):
sofia tolerates the SBC's URI, a strict UA does not.

- When a **BYE** cannot be forwarded or is never answered, FreeSBC re-sends it
  once statelessly and answers the requester **200**: a 408 would tell the
  switch its hangup failed, and sofia would keep the leg.
- A BYE ends a dialog only when its tags name that confirmed dialog **and** the
  far end agreed (`byeEndsDialog`): a 2xx, a 481 or 408 (which end the dialog
  for the sender too, RFC 3261 §12.2.1.2), or no answer at all. A 401/407 challenge
  leaves the call up.
- A request with no To-tag from the switch is classified by Request-URI (§6.1).

**NOTIFY** takes the generic path whatever its `Event`: the endpoint interprets
BroadSoft `talk`/`hold`, `conference` or `refer`, not the proxy. One with a
To-tag is matched against `subTable` first (§7.8a). FreeSWITCH's NOTIFY on an
**early** dialog (`Event: talk` answering a ringing phone) matches no confirmed
dialog and is routed by the `fsbc=` token in its Request-URI. With no To-tag, one
from the switch goes to the client its token names (MWI, `Event:
message-summary`); a token that names no binding is **481** (RFC 6665 §4.1.3).
From a public source it is always **481**.

A NOTIFY from the switch with a To-tag that `directionFor` cannot route gets one
relaxed lookup (`relaxedNotifyDirection`, `indialog.go`). FreeSWITCH's
`uuid_phone_event` NOTIFY (`Event: talk` resuming a held call) copies its To
header verbatim from the `sip_full_to` channel variable, so its To-tag can be
another leg's. Such a NOTIFY is forwarded by Call-ID alone to the public side of
the newest confirmed dialog with that Call-ID, tags unchecked, and is **481**
only when there is none. The To header is forwarded verbatim: FreeSBC does not
fabricate dialog state. The first on a dialog logs a WARN and later ones Debug,
since FreeSWITCH retries about once a second. The relaxation is for the private
plane only; every other request keeps exact tag matching.

**Direction resolution** (`directionFor`, `indialog.go`):

- A request whose Call-ID and tags name a confirmed dialog is routed by that
  record, **provided it arrived on the plane of the endpoint its tags say sent
  it**.
- Otherwise, from the switch: by the binding token in its Request-URI; no
  binding → **481**.
- Otherwise, from a public source: hashed to a switch node, a carrier's request
  (a carrier source that owns no live registration, `carrierFallback`,
  `carrier.go`) by the Request-URI user to the **carrier** port, a client's by
  `hashUserFor` to the client port. This fallback never 481s and tears nothing
  down; the switch answers. What may reach it is limited in §7.8a.

**Inbound target resolution** (`bindingForRequest`, `invite.go`): the `fsbc` token
from the Request-URI, or from the topmost foreign Route, where a strict-routing
element may have moved it; an empty one or one over 64 characters is rejected.
There is no address-of-record fallback.

### 7.8a SUBSCRIBE, REFER and MESSAGE

**SUBSCRIBE** (RFC 6665, `subscribe.go`) creates a dialog of its own, separate
from any INVITE dialog, and its NOTIFYs arrive on the plane the SUBSCRIBE did
not. FreeSBC Record-Routes it like a call and keeps one record per subscription
in `subTable`, so a NOTIFY is routed only when it matches a subscription FreeSBC
carried.

- A public out-of-dialog SUBSCRIBE is admitted by transport source alone
  (`admitPublicOutOfDialog`, `admission.go`): the exact address of a live
  registration. A carrier source gets **405**; anyone else is dropped silently
  (`subscribe_not_admitted`). It goes to the node its From user hashes to. The
  subscription is charged to the binding at that source whose user equals the
  From user, else to the first live one.
- From the switch with no To-tag it is classified by Request-URI (§6.1): a
  client token is delivered, a token naming no binding is **404**, a carrier
  destination **405**.
- No `Event` header → **489**.
- With a To-tag it is a refresh or an unsubscribe and must match a record, else
  **481**.
- The binding is read at admission and the record made later
  (`beginSubscription`), so the binding is checked again after the insert. If it
  was removed in between, the record is ended and the requester told **480**
  (public) or **404** (switch).
- The 2xx confirms the record **before** it is relayed, so the subscriber never
  sees a 2xx for a subscription whose NOTIFYs would not route. A 2xx that cannot
  confirm its record is still relayed. SDP in a response is stripped.

**Record and matching.** `subTable.lookup` (`subscribe.go`) matches by Call-ID and
both tags and accepts a request only from the plane of the end its tags name,
and only of the method that end sends: SUBSCRIBE from the subscriber, NOTIFY from
the notifier. A NOTIFY may beat the relayed 2xx; it then matches the **pending**
record by the subscriber's tag and teaches it the notifier's tag and Contact. The
destination follows a NAT remap: a public subscriber's address is updated from
the source of each of its requests, and for a switch-initiated subscription the
client's binding is resolved by token at send time, with the stored address as
the fallback. Bodies are untouched.

**Lifetime.** A pending record lives `2 * subExpiryMargin` (64 s). The 2xx makes
it active until the granted `Expires` plus `subExpiryMargin` (32 s), so a 2xx
with `Expires: 0` still lets the notifier's final NOTIFY route. `Expires` is the
2xx's, else the request's, else `subDefaultExpires` (1 h). A NOTIFY answered 2xx
follows its `Subscription-State`: `terminated` ends the record, `expires=` moves
the deadline. A record also ends on a **481** to either request, on any non-2xx
final to the first SUBSCRIBE, and when its registration binding is removed.
`Location` hands the tokens of deleted bindings to `subTable.dropTokens`
**after** it releases its own lock, so `Location.mu` is never held when
`subTable.mu` is taken (§11.2).

**Bounds.** `maxSubsPerBinding` (32) records per registration binding and
`maxSubscriptions` (20000) in all, checked atomically with the insert. Over
either, or during shutdown, the SUBSCRIBE is **503** with `Retry-After: 30`
before anything is forwarded. This is not an admission drop, since the peer was
admitted.

**REFER** (RFC 3515) is in-dialog only and forwarded unchanged; the transfer
target's call is that endpoint's own INVITE, admitted like any other (§7.5), and
the sipfrag NOTIFYs ride the call's dialog. With no To-tag or no matching dialog
it is **481** from either plane. On a carrier dialog it is **603** and never
forwarded, since its `Refer-To` would name an address behind the topology
hiding.

**Unmatched public requests.** The fallback of `directionFor` hashes a public
request that names no dialog to the switch. That would let a REFER, MESSAGE or
NOTIFY with a made-up To-tag past admission, so these three are **481** at the
edge. A BYE or INFO is still hashed to the switch, for a registered client or a
carrier whose dialog record is gone (after a restart), but only when
`admitDialogless` (`admission.go`) finds its source is one of those; any other
source gets **481** and is counted as `dialogless_not_admitted`.

**OPTIONS and unhandled methods** from a public source are answered locally
only for an admitted one (`admitPublicLocal`, `admission.go`): a live
registration, a carrier source, or a To tag that names a confirmed dialog.
Anyone else is dropped silently, before the drain check, so a stranger learns
nothing while draining either. The trade-off: a phone with an expired binding,
or one probing before its first REGISTER, gets silence.

**MESSAGE** (RFC 3428, `onMessage`, `edge/message.go`) is proxied with its body
untouched. In-dialog MESSAGE and any MESSAGE from the switch take `onInDialog`;
an out-of-dialog one from the switch whose token names no binding is **404**. A
public out-of-dialog MESSAGE is admitted like a SUBSCRIBE
(`message_not_admitted`). A body or `Content-Length` over `maxMessageBody` (1300
bytes) is **413**, checked after admission so an unregistered source still gets
silence. A `Content-Length` longer than the body makes sipgo drop the message
silently; a shorter one truncates the body before the test. A Contact in a
response to a MESSAGE or REFER is rewritten to name FreeSBC.

### 7.9 re-INVITE

`onReInvite` (`indialog.go`) handles every INVITE with a To tag.

1. The tags must name a confirmed dialog with a media session, else **481**.
   Forwarding the body as it is would be the exact leak the function exists to
   prevent.
2. `beginReInviteOffer` claims the offer slot, else **491**; the slot is freed
   before the final goes out, with two exceptions (§7.7). A re-INVITE
   with an empty body continues as §7.9a describes; the rest is for one with
   SDP.
3. The offer is rebuilt against the session's **existing** anchor ports; nothing
   is allocated. One that cannot be rebuilt (no relayable codec, a browser
   re-offer without `a=rtcp-mux`) is **488**.
4. The first body-bearing response of **this transaction** is rebuilt as an
   answer, and later ones repeat **that** body, never another re-INVITE's, so
   crossing re-INVITEs from both sides (glare) each keep their own plane's
   answer.
5. On the **2xx** the anchor follows the exchange (`applyReInvite`, RFC 3264
   §8.3.1-8.3.2). The latch is re-armed only for a side whose address actually
   moved: a hold or a session-timer refresh that restates the address leaves it
   alone, and a side that signalled port 0 or `0.0.0.0` keeps the address it
   had. A browser side is never re-pointed: ICE owns it.
6. A **2xx whose answer cannot be anchored** is ACKed (RFC 3261 §13.3.1.4), the
   requester is answered **488**, and the call ends with a BYE to both sides:
   the two ends now disagree about the session.
7. 2xx retransmissions are relayed again until Timer M, as for the initial
   INVITE.
8. A forward that cannot be sent is **503**, a transaction timeout **408**. At
   the backstop (`inviteTimeout`) `abandonReInvite` answers **408**, CANCELs the
   forwarded re-INVITE and keeps its transaction as for a cancelled INVITE
   (§7.8). A 2xx that crossed the CANCEL is ACKed but never BYEd: the dialog is
   live, and a missing ACK would make the far end end it.

Every in-dialog body toward a **browser** restates the same DTLS-SRTP block: the
ICE-Lite credentials, the fingerprint and the DTLS role already in use (RFC 5763
§5, RFC 8842 §5.3). Changing any of them would look like an ICE restart and tear
the media path down. `a=setup:actpass` appears only in the initial offer; from
the browser's answer on, every body carries the negotiated role (RFC 8842 §5.5).
A browser re-offer that changes its own ICE credentials (an ICE restart) is not
supported.

On an SDES leg (§8.9) the same `a=crypto` line keeps the keys and a new one
re-keys in place. FreeSBC repeats its own key in its offers, and an offer that
would drop SRTP is **488** with the keys left as they were. The same holds for
UPDATE, PRACK and delayed offers.

### 7.9a PRACK, UPDATE and delayed offers

**PRACK and body-less UPDATE** (`onPrackUpdate`, `prack.go`). The tags must name a
dialog FreeSBC holds, in the early state too, else **481**; there is no hashing
fallback. The request then takes `onInDialog`, routed by the fork's route while
early. A body FreeSBC did not rebuild never crosses: SDP in a response to a
PRACK, UPDATE, INFO, NOTIFY, BYE or a carrier OPTIONS is removed, except the 2xx
answer to an UPDATE with SDP, which is rebuilt. A reliable 18x needs no special
handling.

**UPDATE with SDP** (`beginUpdate`, `update.go`) is an offer run on the re-INVITE
helpers: `beginUpdateOffer` claims the offer slot, else **491**, and the slot
is freed before the final goes out (§7.7); the body is
rebuilt on the existing anchor ports; the 2xx's answer is rebuilt and applied.
A non-2xx answer changes nothing. An offer that cannot be rebuilt is **488**. An
answer that cannot be anchored is **488** to the requester and ends the call: BYE
to both ends of a confirmed dialog, or a cancelled INVITE for an early one. In an
early dialog the exchange works on the fork the tags name (§7.7).

**Delayed offers** (`offerless.go`). An INVITE or re-INVITE without SDP is
forwarded as it is. The offer is the callee's first SDP in a reliable 18x or the
2xx; FreeSBC relays it as its own offer, and the caller's answer, in the ACK or
the PRACK, as its own answer. No media is pointed or latched before the answer
is applied.

- *Initial INVITE.* `offerlessFork` allocates the session on the first fork body
  and stores the built offer as the fork's answer, so a retransmitted 18x or the
  2xx restates it. A second fork that offers once the session exists is refused
  (`errOfferTwice`: its 2xx is ACKed and BYEd). SDP in an **unreliable** 18x is
  not an offer the caller can answer (RFC 3261 §13.2.1), so it is removed from
  the relayed 18x and nothing else happens.
- *Answer in the ACK.* The ACK's body is replaced by the rebuilt answer. An ACK
  cannot be refused, so when the body is missing or unusable the ACK is
  forwarded without one and the call ends with a BYE to both sides.
- *Answer in the PRACK.* A PRACK with SDP is accepted only when an answer is owed
  on the fork its tags name, from the answering plane; otherwise it is **488**
  and never forwarded. An offer in a PRACK is not supported (use UPDATE). The
  answer is applied when the callee's 2xx to the PRACK arrives.
- *Re-INVITE.* The 2xx's offer is rebuilt toward the requester on the existing
  ports. The owed answer is recorded before the 2xx goes out, and the offer slot
  is kept until the ACK.
- *Backstop.* If no ACK has supplied the answer `ackTimeout` (32 s, RFC 3261
  Timer H) after the 2xx was relayed, `owedExpired` ends the call with a BYE to
  both sides, so a lost ACK cannot leave a half-negotiated session or a stuck
  offer slot.

### 7.10 Carrier legs

§6 describes carrier calls. In the dialog machinery a carrier call uses the same
`dialog` record, `inviteLeg` and `pumpInvite` as a client call:

- `calleeKind` (`invite_leg.go`) says who answers, and so which media side each
  fork's answer points: `calleeUpstream` the private one, `calleeClient` and
  `calleeCarrier` the public one. A carrier leg is never a WebRTC leg.
- **Carrier → switch** (`inviteToUpstream`): a call to a registration's Contact is
  pinned to the registering node alone, while that node is live (§6.8). The
  early-call cap does not apply.
- **Switch → carrier** (`inviteToCarrier`, `carrier.go`): one attempt, to the
  carrier's first resolved address. Line selection and failover are the
  switch's.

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

The loop is in `inviteToUpstream` (`invite.go`). **Retry only when the node
produced nothing at all and the attempt failed at the transport level.**
`!responded` is an invariant, not a heuristic: a node that answered had its
answer negotiated and its media relay started, so a second attempt would apply a
second answer and start the relay twice. A transaction that ended without a
transport error (the shared budget, a node that went quiet after answering) is
not something another node fixes either. A 486 is the callee's own judgement and
is never retried. Calls to a client or a carrier have a single target and no
loop.

### 7.12 Response synthesis by path

`giveUp` (`invite.go`) sends the final a caller is owed when none was relayed:
nothing after the caller's own CANCEL (sipgo sent its 487), **408** at the
backstop (RFC 3261 §16.7 step 6), **487** after an orphan CANCEL, and otherwise
the path's own status:

| Path | No final response | Path-specific refusals before forwarding (all: §7.7) |
|---|---|---|
| `inviteToUpstream` (client or carrier → switch) | **503** | — |
| `inviteToClient` (switch → client) | **408** when its INVITE timed out (Timer B), **480** when its transport failed | **404** no binding for the token; **480** no public side for the binding's transport; **488** a ws/wss client when no `edge.listen.ws`/`wss` is set |
| `inviteToCarrier` (switch → carrier) | **408** when its INVITE timed out (Timer B), **503** otherwise | **503** no resolved carrier address, or no public side for the carrier's transport |

The pump's own **488**, for an answer it cannot anchor, is the caller's one final
(`pumpResult.finalised`). When that answer came in a **provisional** the branch is
CANCELled too, or it would ring on.

---

## 8. Media path

### 8.1 What FreeSBC does to media, precisely

| Operation | Where | Notes |
|---|---|---|
| **Relay** — bytes forwarded uninterpreted | plaintext RTP and RTCP on the plain `Session` path | no SSRC, payload-type or sequence rewriting, no jitter buffer. The only header read is the latch's sanity gate and probation (§8.4) |
| **Termination** — a protocol endpoint FreeSBC itself terminates | the DTLS handshake, SRTP/SRTCP and the ICE-Lite agent of a browser leg; SRTP/SRTCP of an SDES leg (§8.6) | the peer's cryptographic association ends at FreeSBC |
| **Transformation** — re-keying and rewriting | SRTP↔RTP on a browser or SDES leg; SDP construction (§8.8) | SRTCP is unprotected and re-protected like SRTP; its contents are never inspected |
| **Transcoding** | **none, anywhere** | payload-type numbers must survive end to end, which is why `sdp.ErrRenumbered` rejects a renumbering answer |

RTCP is never rewritten: no SSRC or report-block fixing, and RTCP CNAME crosses
in cleartext on a plain leg. RFC 4733 DTMF (`telephone-event`) is a payload like
any other; it is in the supported codec set solely so it survives negotiation.

### 8.2 Port pools

A `PlanePool` (`portpool.go`) owns one **bind** plane. The edge runs two
(`newMediaPools`, `edge/mediapool.go`): **public**, bound to `public.bind`, and
**private**, bound to `private.ip`; neither leg can ever be told to send media to
the other plane's address. Both draw from the one `rtp` range. In the
two-address layout each bind IP is its own port namespace. In the single-IP
layout both bind one address: a port one pool holds fails the other's bind and is
skipped, and a call takes two pairs.

The pair containing a UDP port, even or odd, that FreeSBC's own SIP sockets hold
on the bind address is never used. Other processes' ports are skipped when the bind fails.

`rtp` and the bind address are restart-only, because the address SDP advertises
is part of the topology built at startup.

**No allocation after shutdown began.** The offer builders check
`dialog.open()` before allocating, and `dialog.attach` (`dialog.go`) closes a
session it can no longer hand to a live dialog and returns `errShuttingDown`.

**Allocation** (`sweep`, `portpool.go`) walks the range's pairs from a
**random first pair** (`crypto/rand`), so the ports one call gets say nothing
about the next call's. **RTP is always even and RTCP always RTP+1.** A WebRTC leg
binds only the even port and **reserves the odd one without binding it**.
Exhaustion returns `ErrPortsExhausted`.

**Quarantine.** A pair a session releases is passed over for `PortQuarantine`
(2 s), so a packet still in flight to the old call, or a sender that kept
spraying it, does not meet the next call on that port. It is soft: when no other
pair is free a second lap takes quarantined pairs, so capacity is unchanged. A
reservation that was never used is dropped without quarantine.

The pool mutex covers only the **reservation**. Reserving before binding keeps "no
duplicate allocation" true under a burst of simultaneous calls; binding outside
the lock means a sweep past ports other processes hold never stalls another
allocation on the plane.

**Sizing: one pair per call per plane**, browser calls included, so the `rtp`
range bounds concurrent calls at `(max-min+1)/2`, less the pairs holding a SIP
socket, and at half of that in the single-IP layout. `config.SessionPairs` is the
one count the default `shield.max_sessions`, its validation, the `rtp` checks and
`Server.sessionLimit` share.

### 8.3 `media.Session` — the four-socket relay

A `Session` is the plain RTP path used for phones, carriers and the switch. It
owns two port pairs (side A from the public pool, side B from the private pool),
a latch per socket, four relay goroutines, a watchdog and one `done` channel.

```mermaid
stateDiagram-v2
    [*] --> sessAllocated: AllocateAcross
    sessAllocated --> sessRunning: Start (CompareAndSwap)
    sessAllocated --> sessClosed: Close (Swap)
    sessRunning --> sessClosed: Close (Swap)
    sessClosed --> [*]
```

Each transition is a single atomic operation, so the relay starts at most once
and `Close` is idempotent and safe from any goroutine. **A session that is
allocated but never started has no watchdog**, so an INVITE abandoned before the
answer holds its ports until someone calls `Close`.

The per-packet loop, per direction and kind (`Session.forward`, `relay.go`):

```
read from the `from` side's socket        (up to maxPacketSize = 1508 bytes)
larger than maxPacketSize? -> drop        // never forward a truncation
SDES side:
  inLatch.permit(src, pkt)?  no -> drop    // sanity gate + latch, no state change
  unprotect in place; failure -> drop
  inLatch.decide(src, pkt, proven)? no -> drop
plain side:
  inLatch.decide(src, pkt)?  no -> if own, lastRx[from] = now; drop    // sanity gate, probation, latch
lastRx[from].Store(now)                    // only after proof
counters.recordRx(from, rtpKind, len)
srtpOut[to] != nil    -> protect in place; failure -> drop
outLatch.dest() valid? -> write from the `to` side's own socket
```

Every relay loop, the `WebRTCSession` ones included, reads into one buffer of
`relayBufSize` = `maxPacketSize + 1 + srtpMaxOverhead` bytes: one byte more than
the largest datagram relayed, because a UDP read truncates silently and the extra
byte is how an oversize one is detected, plus room for the SRTP transforms to run
in place. The per-packet path allocates nothing.

Packets are sent **from the `to` side's own socket**, so the far remote sees the
port it already talks to. A panic in a relay goroutine closes one session, never
the process (`recoverRelayPanic`).

### 8.4 Latching

```mermaid
stateDiagram-v2
    [*] --> Unarmed: latch created with mode strict or loose
    Unarmed --> Seeded: seed (SetRemote, from SDP)
    Seeded --> Latched: decide(src, pkt) succeeds
    Unarmed --> Latched: decide(src, pkt) succeeds (loose mode only)
    Latched --> Latched: decide(src, pkt) from a better-ranked source
    Latched --> Seeded: relatch (re-INVITE / new answer authorised)
    Seeded --> Seeded: relatch
```

The latch is in `media/session.go`. `seed` records the signalled address as the
expected source **and** as a provisional destination, never touching a latched
remote. `decide` is the gate the relay calls per packet. `relatch` clears
everything learned, from any state, and seeds the new address, so the side keeps
receiving after an authorised move even if it never sends first (a recvonly peer,
an IVR waiting to hear audio). RTCP follows the RTP port plus one.

**The sanity gate** (`validRTP` and `validRTCP`, `media/gate.go`) comes before
everything else, in both modes: a datagram on an RTP socket must be at least the
12-byte fixed header with version 2, one on an RTCP socket at least 8 bytes with
version 2 and a packet type in 192-223 (RFC 5761 §4). SRTP and SRTCP pass it,
their headers being in the clear. A datagram that fails is dropped and counted as
a refusal whatever its source, so it latches nothing. From the source the latch
already holds (`latchVerdict.own`: a peer's STUN binding indication or empty UDP
keep-alive while on hold) it is no intruder: it logs no Warn, and on a plain side
it refreshes `lastRx` (§8.5). The browser leg has no latch and no gate; its
demultiplexer classifies by first byte (§8.7).

**Ranks.** Every source is ranked by how well signalling vouches for it
(`latchRank`):

1. **exact**: the exact IP **and** port the side's SDP signalled;
2. **signalled**: the expected IP from another port (a NAT that rewrote the port),
   or the IP the side's SIP came from (`SetSignallingSource`; a phone behind NAT
   whose SDP carries its private address sends RTP from that public IP);
3. **any**: every other source, in loose mode only, and only by earning it
   (below). Strict mode rejects a source whose IP is not the expected one, and
   every source before an expectation exists.

A packet from the latched source is always accepted. Any other is accepted only if
it ranks **strictly above** the latched source (or, before latching, above
nothing), and then it takes the latch. So a vouched source latches with its first
packet, and an equally ranked newcomer is dropped while the latched source keeps
sending, which is the post-latch hijack rejection. An *any* source can only fill
an empty latch, and has to earn it:

- **RTP: probation.** It must send `LatchProbation` (3) consecutive packets from
  one address and port with one SSRC. A packet from another source or SSRC, or one
  after `LatchProbationIdle` (2 s) of silence, starts a new count. The earlier
  packets are dropped but neither counted nor logged, since they are the normal
  start of a hard-NAT endpoint's stream.
- **RTCP: rides on RTP** (`latch.besideRTP`). RTCP is too sparse to count packets,
  so an *any* source takes an RTCP latch only when its IP is the one its side's
  RTP latch holds.
- **SDES: authentication is proof.** The relay decrypts before it lets the latch
  move (§8.6), so an authenticated packet latches at once. `latch.permit`, the
  pre-decrypt check, applies the gate and the ranks.

What this buys: an off-path source that sprays the loose public port before the
phone speaks wins nothing with fewer than `LatchProbation` RTP packets of one
stream from one socket (a sweep of one packet per port latches nothing), and at
most an *any* latch, which the phone's first packet from its SDP address or its SIP
IP takes back.

**Silence fallback** (`LatchFallback` = 1 s, `latch.takes`), the one exception to
"strictly above": once the latched source has sent nothing for that long, a
vouched source of no higher rank, never an *any* one, takes the latch. So a few
stray packets from the exact address cannot end a live stream from another port
for the rest of the call, and a NAT port change heals. When the latch falls back
away from an exact source, the exact SDP address is proven to be a live socket of
the peer, so `latch.dest` keeps sending to it until `relatch` or a seed of a
different address. That stops a peer that echoes from the SDP address from making
the two sources alternate.

**Delayed learning** (`LearnDelay` = 3 s, `latch.dest`): when the SDP address **is**
the IP the side's SIP came from, there is no NAT between them and the endpoint
should be sending from it. A below-exact latch then becomes the destination only
`LearnDelay` after it latched; until then audio keeps going to the SDP address. A
symmetric endpoint never waits, one whose port was rewritten loses at most 3 s of
inbound audio, and a packet sprayed from the phone's own IP (another host behind
the same NAT) does not redirect the call's audio. Modelled on rtpengine's delayed
endpoint learning. Otherwise learning is immediate.

**What a `c=` may and may not steer.** Until a side latches, the relay sends to the
seed, so the seed's IP must not be the peer's free choice. Everywhere, the
unspecified address (RFC 3264 §8.4 hold), multicast, IPv4 broadcast and link-local
addresses are never installed (`unicastMediaAddr`). A loopback address becomes a
destination only when the plane's own bind or advertised address is loopback;
otherwise a client's SDP could point the media socket at a service on FreeSBC's
own host. `sdp.Parse` refuses the same classes one step earlier, and reports an
unspecified address as `Audio.Hold`. Two more rules apply on the public plane only:

- **A registered client** is *pinned* (`Session.PinSeedToSignallingSource`): it is
  sent media at the IP its signalling came from and the port its SDP gives,
  whatever address the SDP names, and nothing while that IP is not known. A NAT'd
  phone that writes its private address therefore still hears early media, and a
  `c=` naming the private LAN, the switch or a third party steers nothing. The SDP
  address still arms the source check. The edge pins every plain public side that
  is not a carrier.
- **A carrier** is not pinned: its media server often has another IP than its
  signalling. `publicDestPolicy` (`edge/mediapool.go`) refuses the private classes
  (RFC 1918, IPv6 ULA, CGNAT 100.64.0.0/10) and FreeSBC's own addresses; a refused
  seed arms the source check and sends nothing until the carrier's first packet
  latches. The private classes are allowed only when `public.ip` is itself in one
  of them (a lab). It is deliberately not keyed on `public.bind`, which differs
  from `public.ip` only behind a 1:1 NAT, exactly where the protection must stay.

Neither rule touches a latched address: a real packet's source is used as it is.

Plane defaults:

| Plane / leg | Mode | Why |
|---|---|---|
| Public leg (side A): phone or carrier | **loose**, with the far end's SIP source IP as a signalled source (for an outbound carrier call, the carrier's resolved address) | a phone behind a hard NAT cannot be trusted to signal the source its RTP comes from |
| Private leg (side B): the switch, on plain and WebRTC sessions | **strict** | the switch's signalled address is trustworthy, and strict already tolerates a rewritten port |
| WebRTC public leg | none | the DTLS fingerprint fixes the peer's identity and SRTP authenticates every packet; the ICE-nominated pair is only the current destination (§8.7) |

**Reporting.** The latch logs nothing itself, because it holds `latch.mu`;
`latchReporter.observe` (`media/latchlog.go`) acts on the verdict after the lock is
released. A first latch logs at Debug, a move at Info. Every refusal is counted
(§8.10); one that finds another source latched also logs the Warn `media packets
rejected by latch`, at most once a second per session and ten a second per plane,
with `reason`:

- `latched`: no better ranked than the held source, and the silence fallback does
  not apply;
- `source`: in strict mode the IP is not the expected one, or on an RTCP latch an
  unvouched IP that the side's RTP latch does not hold;
- `invalid`: the datagram failed the sanity gate.

### 8.5 Silence watchdog

`lastRx` holds **one timestamp per sending side**, and the watchdog (`watchdog`,
`relay.go`) closes the session when **either** is older than the timeout: a call is
reclaimed when one end has gone silent, even while the other keeps streaming (the
switch playing music on hold to a phone that vanished with its BYE lost). RTP and
RTCP both count, so a receive-only side that sends RTCP receiver reports stays
alive (RFC 3264 §5.1 keeps RTCP flowing on hold), and so do the keep-alives of the
latched source on a plain side (§8.4). A held endpoint that sends nothing at all is
reclaimed. The timeout is the constant `rtpSilenceTimeout` (`edge.go`), 5 minutes.

On an SDES or browser leg `lastRx` is refreshed **only after successful SRTP
authentication**, so a party who knows the latched source address cannot keep a
dead call alive. On a plain leg a datagram forged from the latched `IP:port` does
refresh it. This is accepted: a plain leg has no authentication, and well-formed
RTP from the same party would have the same effect.

The watcher that ends the dialog and BYEs both ends (§7.7) exists only for a
**confirmed** dialog; an early one is reclaimed by `endUnlessUp` and
`inviteTimeout`.

### 8.6 SRTP

SRTP exists on two kinds of public leg: a browser leg, keyed by DTLS (RFC 5764), and
an **SDES leg** (RFC 4568), a plain `Session` keyed by `a=crypto` lines when
`edge.srtp` or the carrier's `srtp` allows it (§8.9). The switch side is always
plain.

An SDES leg keeps the ordinary port pair and latch, with no rtcp-mux.
`Session.SetSDESRemote` sets the key the peer protects with and `SetSDESLocal` the key
FreeSBC protects with. The same key again is a no-op; a new key replaces the context
in place. As soon as either key is set, a direction without its key drops, so the
side **fails closed**. The relay authenticates before the latch may move, so a packet
that fails authentication neither latches the leg nor counts as activity.

`SRTPContext` (`srtp.go`) wraps pion's lockless context behind a mutex, because the
RTP and RTCP goroutines of one direction share it. Replay protection is explicitly
enabled, since pion's default is none, with windows of **64** for SRTP and **128**
for SRTCP. `tokenReplayDetector` uses the `CheckSeq`/`Accept` API of pion's detector
because `Check` allocates a closure per packet.

**A plaintext RTP packet carrying a Cryptex (RFC 9335) header-extension profile,
`0xC0DE` or `0xC2DE`, is refused by `protectRTPInto`**: those profiles mean "encrypted
header extension" to the receiving side, and Cryptex is not negotiated, so the SRTP
could never be unprotected.

A protect or unprotect failure drops the packet with no log and no distinction
between a bad auth tag, a replay and a malformed packet, and the call stays up. An
SDES leg counts it (§8.10); a browser leg does not.

### 8.7 WebRTC leg (browsers only)

The leg deliberately does **not** use `pion/webrtc.PeerConnection`. FreeSBC owns the
media session, the SDP and the leg lifecycle; pion supplies protocol primitives only:
`ice.Agent`, `dtls.Conn` and `srtp.Context`.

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

A second `Start`, or a `Start` after `Close`, is a no-op, so no second ICE agent can be
built over the same socket. The first error recorded wins. `Close` during establishment
releases everything: `establish` hands every handle it creates to the leg through
`WebRTCLeg.keep` (`webrtcleg.go`), which refuses once the state is `legClosed`, and
`establish` then closes that handle itself.

`establish` runs under **one 30 s deadline covering ICE and DTLS together**, handshake
included, so a peer that opens the flow and then goes quiet cannot pin the port:

- **ICE** is a genuine ICE-lite agent with host candidates only, **no STUN and no TURN
  servers**. SDP advertises exactly one host candidate at `public.ip`; gathering exists
  only to give the agent a local candidate to answer checks from. A lite agent is
  always controlled, so `agent.Accept` is correct whichever end offered.
- **Demultiplexing** (`mux.go`) is by RFC 7983 first byte: 20-63 DTLS, 128-191
  SRTP/SRTCP, **everything else dropped**, because a single hostile datagram must not
  tear down a live call's media path. A full buffer drops the packet rather than
  blocking the read loop, which would stall the other endpoint too.
- **DTLS** skips chain verification, since the peer certificate is self-signed by
  design; the binding to the session is `a=fingerprint`. As server it requires a client
  certificate, so there is always something to fingerprint.
- Keys are exported exactly once. **Re-keying and ICE restart are not supported**: a
  browser that renegotiates has its DTLS records absorbed rather than applied.

**DTLS identity.** One self-signed ECDSA P-256 certificate per process
(`media.ProcessDTLSIdentity`, `dtlscert.go`), built only when `edge.listen.ws` or `wss`
is set and shared by every session. WebRTC binds the certificate to a call through the
fingerprint, not through the certificate being unique or trusted.

**DTLS role.** FreeSBC is the DTLS client only when the browser explicitly sent
`a=setup:passive`. `actpass`, `active` and an absent `a=setup` make it the **server**,
the conventional pick for a gateway with a stable address (RFC 5763 §5).

**Offerer leg** (a call the switch places to a browser, §8.9). It has local ICE
credentials but no remote half, and offers `actpass`. The browser's answer supplies the
remote credentials, fingerprint and role through `WebRTCLeg.SetRemote`
(`webrtcleg.go`); `actpass` and `holdconn` are refused as roles an answer may not take,
a restated identical remote is a no-op and a different one is `ErrRemoteMismatch`.
`Start` on a leg whose remote was never supplied fails at once rather than running ICE
against empty credentials until the deadline.

**Fingerprint verification** is the only binding between the signalling identity and
the media path, and **media is gated on it**: both relay directions drop every packet,
without refreshing the watchdog, until the peer's certificate matched. The check runs
inside the handshake, so a mismatch fails it with `ErrFingerprintMismatch` before any
key is derived. Because pion calls that hook only when the peer sent a certificate, the
leaf is matched again before keying, in either DTLS role. The edge re-checks after
`Start` and logs neither fingerprint on a mismatch.

**ICE credentials** are secrets, never logged at normal levels. Two kinds of party can
move the pair outbound media follows: anyone who learns the pwd can have its binding
requests answered, and anyone who can observe the browser's checks on the media path can
replay one from another address without the pwd (pion keeps no record of inbound request
transaction IDs, and MESSAGE-INTEGRITY does not cover the source address). Keeping the
pwd out of the logs closes only the first.

The relay's destination is whatever pair the ICE agent nominated, and its remote address
often is not the one the SIP came from: a browser behind a symmetric NAT, a TURN relay or
a VPN egress sends its checks from, and takes its media at, a source its signalling never
used. That is a healthy call's shape, not a hijack's.

Such a party cannot read or inject media: what it receives is ciphertext, and its own
packets fail SRTP authentication. But it can take the media away from the browser,
because pion's `Conn.Write` uses the currently selected pair for every packet, and the
lite agent switches that pair on a later nominating request without a priority check.

- **On an established call** a browser that keeps nominating its pair moves it back with
  its next check, so audio is one-way only while the requests keep coming. A browser that
  does not nominate again leaves the pair on the other address. Once that party stops, the
  agent hears nothing more from the selected pair and reports ICE Disconnected after
  `iceDisconnectedTimeout` (10 s), which ends nothing because the next check can recover,
  and Failed after `iceFailedTimeout` (25 s more), which closes the session with
  `CloseICEFailed` and BYEs both ends (§7.7).
- **Before establishment** the DTLS flights go to that party instead. Its own certificate
  does not match the fingerprint, and if it only keeps moving the pair the handshake fails
  at the deadline. Either way the call ends with no keys derived and no media relayed.

pion runs the ICE state callback on its notifier goroutine, so the close there uses
pion's `Close`, never `GracefulClose`, which waits for that notifier and would deadlock.

The browser's address in the pair selected last (`WebRTCLeg.RemoteAddr`) is stored when
pion reports the pair, because pion forgets the pair when ICE fails and the `call ended`
line is written after that (§7.7). It is for operators; the relay does not read it.

`WebRTCSession` (`webrtcsession.go`) joins the leg to a pair from the private pool. On
the public side **rtcp-mux is assumed**: RTP and RTCP are separated by the RFC 5761
payload-type range (`isRTCP`, `stats.go`). **rtcp-mux is not supported on the plain
`Session` path**: a peer that muxed RTCP onto the RTP port would have it fed into the RTP
forward loop.

### 8.8 SDP construction

`internal/sip/sdp` is a typed, bounded parse of only the parts an SBC acts on. No
received SDP text is ever edited or copied: `sdp.Build` writes every body field by field
from typed values. That is what makes two guarantees structural: a private switch address
can never appear in a public body, and browser ICE candidates can never reach the switch.

**Parsing**

- Limits: `MaxSize` 16 KiB, `MaxMediaDescriptions` 16, `MaxAttributes` 256 (session level
  and per media section), `MaxCodecs` 128.
- The **first `m=audio` section whose port is non-zero** is used, so a declined stream
  followed by a live one still works.
- Connection addresses must be literal IPs. **Hostnames are rejected, never resolved**:
  the proxy must not perform DNS on behalf of an untrusted body.
- Only direction, `ice-ufrag`, `ice-pwd`, `setup`, `fingerprint`, `rtcp` (the port only),
  `rtcp-mux` and `crypto` are understood besides the codec lines. Everything else,
  including `candidate`, `ssrc`, `extmap` and `ptime`, is dropped.
- An `a=rtpmap` encoding name must be 1-64 letters, digits, `-`, `_` or `.`; that is what
  lets `Describe` put codec names in log lines.
- ICE tokens accept the RFC 5245 ice-chars plus `-` and `_`, because FreeSBC's own
  credentials are base64url, with the RFC 5245 §15.4 lengths. Any other byte, CR/LF above
  all, rejects the whole token (`sanitizeICEToken`, `internal/sip/sdp/sdp.go`).
- Fingerprints accept only `sha-256`, `sha-384` and `sha-512`.

**Codecs.** Policy lives in the **edge**: `supportedCodecs` (`internal/edge/codecs.go`) is a
closed set (`pcmu`, `pcma`, `opus`, `telephone-event`). `Negotiate(offer, answer)` returns
the intersection in **offer order with offer payload numbers and answer fmtp**. It fails with
`ErrNoCommonCodec` when nothing but `telephone-event` is shared, and with `ErrRenumbered`
when the answer puts an offered encoding on a payload number the offer never gave it, since
honouring that would mean rewriting every RTP packet's PT byte. Codecs are matched on the
offered number first, so an offer that carries one encoding on several numbers (RFC 3264
§6.1) is not mistaken for a renumbering.

`a=fmtp` is re-rendered from a per-codec allowlist of typed parameters (`fmtpAllow`,
`fmtp.go`), at parse and again at build, so free text, addresses and bare CRs from one leg
cannot reach the other. Unknown parameters and malformed values are dropped.

**Building**

| Line | Plain RTP leg | WebRTC leg (`DTLS: true`) |
|---|---|---|
| `o=` | `FreeSBC <id> <version> IN IP4/IP6 <Address>` | same |
| `c=` | FreeSBC's advertised address for that plane | same |
| `m=audio` proto | `RTP/AVP`, or `RTP/SAVP` with `a=crypto` lines | `UDP/TLS/RTP/SAVPF` |
| ICE | — | `a=ice-lite`, `a=ice-ufrag`, `a=ice-pwd`, one host `a=candidate`, `a=end-of-candidates` |
| DTLS | — | `a=fingerprint`, `a=setup:<role>` (`actpass` in FreeSBC's initial offer to a browser, otherwise `active`/`passive`) |
| `a=rtcp-mux` | never | always. Correct only because a browser offer or answer without it is refused 488 (`requireRTCPMux`, `checkOfferedWebRTC`; RFC 5761 §5.1.1) |
| `a=rtcp` | **never emitted**: RTCP rides the RFC 3550 default of RTP+1 | never emitted: RTCP is muxed |
| `a=ptime` | **never emitted**: the proxy does not repacketize | same |

`MarshalDeclining(offer)` answers with one `m=` line per offered section **in the offer's
order** (RFC 3264 §6), every section but the live audio declined at port 0. A declined
section's media type and transport are normalised, its format is a constant per transport,
and it has **no attributes and no connection line**, which keeps a peer's keys, candidates
and addresses from riding along.

### 8.9 Media anchoring

Media is **always** anchored; there is no SDP pass-through path. Every call, whichever far
end it has, has one public-plane leg anchored at `public.ip` and one private-plane leg
anchored at `private.ip`. `mediaSession` (`edge/media.go`) holds a `media.Session` **xor** a
`media.WebRTCSession`.

- **Public far end → switch** (`buildUpstreamOffer`, `edge/media.go`): a WebRTC leg if the
  offer is WebRTC and the edge serves ws/wss, else a plain pair across the two pools. Once
  the session is attached to the dialog, every failure leaves it to the dialog's `end`.
- **Switch → public far end** (`buildPublicOffer`, `edge/media.go`): a carrier or a udp, tcp
  or tls phone gets the plain relay. A client registered over **ws or wss** is a browser and
  gets a DTLS-SRTP offer from an offerer leg (§8.7). Nothing starts until the browser
  answers; its answer must be a WebRTC body with `a=rtcp-mux` and an answerer's role
  (`checkOfferedWebRTC`), else 488.
- **Answers, per fork** (`forkAnswer`, `edge/media.go`; §7.7): the caller's body is built at the
  caller plane's anchor, and the callee-facing side is pointed at the address the answer
  signalled (`pointMedia`). When that side already followed a **different** address (another
  fork), the latch is re-armed first, because a latch armed to the old address would decline
  the new one's media as a hijack; an answer restating the same address leaves it alone. The
  caller's side keeps the address its offer seeded.
- **In-dialog rebuild** (`anchorFor`, `edge/media.go`): the existing address and port. Direction
  passes through **unreversed**, because FreeSBC is a relay in the middle: a caller putting the
  call on hold with `sendonly` must present as `sendonly` to the far end.
- **Delayed offer** (§7.9a): the same two builders run on the callee's first SDP with the roles
  swapped, and the relay starts only when the caller's answer is applied.

**SDES state.** `mediaSession.sdes` (`sdesLeg`, `internal/edge/sdes.go`) is nil when the policy
is `off`, and `a=crypto` lines are then ignored. `legSRTPPolicy` takes the policy from
`edge.srtp` for a client or the carrier's `srtp`, and allows it only over TLS or WSS signalling
unless `edge.allow_insecure_sdes` is set; `required` on an insecure leg becomes
`srtpImpossible`, which refuses every offer and answer. A body from the public side is parsed
into an `sdesPlan` that `commit` applies only when the exchange takes effect, and a re-offer is
validated before it is forwarded, so a refusal (**488**) leaves the keys in force. `commit` sets
the peer's key before FreeSBC's own, so a packet under the peer's new key is accepted before
anything is sent under ours.

### 8.10 Statistics

`media.Stats` carries packets and bytes, rx and tx, per side; A is always the public leg and B
the private one. **RTCP is relayed but not counted in rx and tx.** Drops are counted by cause:
`SRTPRxDrops` and `SRTPTxDrops` (SDES legs: authentication, replay, a missing key), and
`RTPRejected` and `RTCPRejected` (refused by the sanity gate or the latch). `SRTPRxDrops`
includes SRTCP. Oversize datagrams, the packets of an unfinished probation run and a browser's
packets that fail SRTP authentication are counted nowhere.

Rx counts the length after inbound decryption; tx counts the bytes written after outbound
encryption, and **only when the write succeeded**, so on a browser or SDES leg the public-side tx
exceeds the private-side rx by the SRTP overhead.

---

## 9. Sequence diagrams

"Switch" is the FreeSWITCH or Asterisk node behind the private socket. The
rules of the carrier path are in §6.

### 9.1 SIP REGISTER through the edge plane

```mermaid
sequenceDiagram
    participant P as Phone (UDP)
    participant G as onRegister
    participant FS as Switch (edge.switch node)

    P->>G: REGISTER sip:example.com (To: 1001@example.com, Contact: phone, Expires: 600)
    Note over G: token = existing or NewToken(), 32 s budget for the whole attempt series
    G->>FS: REGISTER (R-URI unchanged, Via with received/rport, Contact sip:1001@private.ip:5060 with transport=udp and fsbc=TOKEN)
    FS-->>G: 401 Unauthorized + WWW-Authenticate
    G-->>P: 401 (challenge byte-for-byte unaltered, our Via popped)
    P->>G: REGISTER + Authorization
    G->>FS: REGISTER + Authorization (verbatim, R-URI still unchanged)
    FS-->>G: 200 OK (Contact with expires=120)
    Note over G: recordBinding, granted = 120 from the RESPONSE (the Contact carrying this token)
    G-->>P: 200 OK (client's own Contact restored, expires=120)
```

A stream phone (tcp, tls, ws, wss) registers the same way. Requests toward it
ride its own inbound connection, and the binding goes away when that
connection closes (`Location.RemoveBySource`, `location.go`).

### 9.3 WebRTC browser → switch, through the edge plane

```mermaid
sequenceDiagram
    participant B as Browser (WSS)
    participant H as inviteToUpstream goroutine
    participant E as WebRTC establishment goroutine
    participant FS as Switch

    B->>H: INVITE (SDP: UDP/TLS/RTP/SAVPF, ICE, fingerprint, rtcp-mux)
    Note over H: beginDialog, then buildUpstreamOffer allocates the leg and the private pair
    H->>E: leg.Start and sess.Start, on contexts that outlive the handler
    Note over H: tx.OnCancel registered once for the series, then d.track(attempt) before sending
    H->>FS: INVITE (body built from scratch: private.ip:privPort, RTP/AVP, agreed codecs, double Record-Route)
    FS-->>H: 180 Ringing
    H-->>B: 180 (Contact rewritten to the public side)
    FS-->>H: 200 OK (SDP answer)
    Note over H: negotiate, point the media, dialog.confirm (before the 2xx is relayed), start the media watcher
    H-->>B: 200 OK (a=ice-lite, a=candidate host, a=fingerprint sha-256, a=setup:passive, a=rtcp-mux)
    B->>H: ACK (forwarded statelessly to the switch)
    B->>E: ICE connectivity checks (pion agent, Lite/controlled)
    B->>E: DTLS handshake, peer cert checked against the offer fingerprint
    Note over E: mismatch: the handshake fails, no keys, no relay, session closed
    E->>E: ExportKeyingMaterial -> SRTP contexts, leg verified, relay starts
    B-)FS: SRTP in, plain RTP out
    FS-)B: plain RTP in, SRTP out
```

### 9.4 Switch → registered client

```mermaid
sequenceDiagram
    participant FS as Switch
    participant Hc as inviteToClient goroutine
    participant P as Registered phone

    FS->>Hc: INVITE sip:1001@private.ip:5060 with fsbc=TOKEN (private socket)
    Note over Hc: classifySwitchRequest = client, token -> Binding (unknown or expired: 404, no fallback to the AoR)
    Hc->>P: INVITE sip:1001@ the binding.Source address (no token in the R-URI, Contact = public side, Record-Route = public only, SDP plain RTP, or a DTLS-SRTP a=setup:actpass offer for a browser)
    P-->>Hc: 180 Ringing
    Hc-->>FS: 180
    P-->>Hc: 200 OK (SDP answer)
    Note over Hc: SetSignallingSource and SetRemote on the public side, rtp.Start(), dialog.confirm (before the 2xx is relayed)
    Hc-->>FS: 200 OK (SDP at private.ip:privatePort)
    FS->>Hc: ACK
    Hc->>P: ACK
```

A binding whose transport has no public listener yields **480**.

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
    Note over H: carrier calls skip admitEarly, beginDialog(planePublic), d.setCarrier, buildUpstreamOffer
    Note over H: carrierRURI: fsbc token of a carrier registration -> that node only, R-URI = the switch's original Contact. No token -> hash(lower-cased R-URI user)
    H->>FS: INVITE to node IP:switch_carrier_port (carrier's Vias kept, double Record-Route, Contact = private.ip:5060, SDP at private.ip:privPort, X-FreeSBC-Carrier: carrier-a)
    FS-->>H: 180 / 200 OK (SDP answer)
    Note over H: respToCarrier: private and switch Record-Routes removed, From, To and identity hosts masked, Contact = public side
    H-->>C: 200 OK (SDP at public.ip:pubPort)
    C->>G: ACK (matched by dialog record, stampCarrier adds the header again, sent to the carrier port)
```

Client calls take the same function with `carrier == ""`: they go to the
switch's client port, are bounded by `maxEarlyPerSource` and carry no
`X-FreeSBC-Carrier` header.

### 9.6 Switch → carrier call

```mermaid
sequenceDiagram
    participant FS as Switch
    participant H as edge inviteToCarrier goroutine
    participant C as Carrier (first resolved address)

    FS->>H: INVITE sip:DID@sip.carrier-a.com (outbound proxy: R-URI host[:port] = an edge.carriers entry, Route to private.ip:5060 stripped)
    Note over H: invitePrivate -> classifySwitchRequest = carrier, carrierDest -> first resolved addr (none: 503), offerless INVITE is forwarded body-less
    Note over H: beginDialog(planePrivate), setCarrier, buildPublicOffer(d, body, false)
    H->>C: INVITE (R-URI unchanged, one public Via, Record-Route = public only, foreign Route removed, From/To/PAI/Diversion hosts of the switch masked to public.ip, Contact = public.ip:port, SDP at public.ip:pubPort)
    C-->>H: 401/407 or 180/200
    Note over H: respToSwitch: our Via popped, the switch's original Vias, From and To restored, 1xx/2xx get our private Record-Route inserted after the public one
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
    Note over R: classify = carrier, node = switchNodeFor(source), token = carrierToken(node, Contact)
    R->>C: REGISTER (R-URI, Authorization, Call-ID untouched, Via hidden, Contact sip:gw@public.ip:5060 with fsbc=TOKEN)
    C-->>R: 401 (relayed untouched), then 200 OK (granted expiry on the Contact carrying TOKEN)
    R->>T: put {token, carrier, node, original Contact, expires = granted}
    R-->>FS: 200 OK (original Contact restored, expires = granted)
    C->>R: INVITE sip:gw@public.ip:5060 with fsbc=TOKEN (later, see 9.5)
    Note over R: lookup(token) -> node and original Contact, delivered to that node's carrier port with R-URI = original Contact
```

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
    S->>H: tx.OnCancel -> cancelCall (under sipgo's tx lock: no I/O)
    Note over H: cancelSeries marks the call cancelled and takes the attempt, go sendCancel
    S-->>P: 487 Request Terminated (generated by sipgo once the hook returns)
    H->>FS: CANCEL (built from the FORWARDED request, same top-Via branch)
    Note over H: only then is the series ctx cancelled, so the pump stops now and not at the INVITE's Timer B
    FS-->>H: 487 Request Terminated
    Note over H: drainCancelledInvite (300 ms): the transaction layer ACKs the upstream 487, it is never relayed
    Note over H: dialog.end -> media session closed, ports released
```

An orphan CANCEL (one sipgo did not match to the server transaction) is
looked up by Call-ID, **From tag and CSeq number**. When one does not match,
the attempt stays, nothing is sent upstream, and the answer is **481**.

### 9.9 Normal BYE teardown

```mermaid
sequenceDiagram
    participant P as Phone
    participant H as onInDialog goroutine
    participant FS as Switch

    P->>H: BYE (Route set from the double Record-Route)
    Note over H: directionFor: Call-ID + both tags name the dialog, its privateRemote wins over the hash
    H->>FS: BYE (no Record-Route, R-URI retargeted to the far Contact)
    FS-->>H: 200 OK
    H-->>P: 200 OK (relayed, our Via popped)
    Note over H: byeEndsDialog -> d.end() on the dialog the tags named, media closed, ports released
```

If the forward fails, FreeSBC makes one stateless re-send attempt and answers
**200** anyway; media is still released.

---

## 10. State ownership

| Entity | Owner | Created where | Transitions | Invariants | Who may mutate | Cleanup trigger | Lock |
|---|---|---|---|---|---|---|---|
| **edge binding** (`Binding`) | `Location` (`edge/location.go`) | `recordBinding` (`edge/register.go`) | active → refreshed (same token) / expired / removed | expiry always comes from the registrar's **response**; `Source` is the transport source, never the Contact host | handler goroutines, the stream close hook, the prune ticker | un-REGISTER, a granted lifetime of zero, connection close, expiry (30 s prune) | `Location.mu` |
| **carrier registration** (`carrierBinding`) | `carrierRegTable` (`carrierreg.go`) | `registerToCarrier` on a 2xx with a granted lifetime | live → refreshed (same deterministic token) / expired / removed | separate from `Location`, so a client token never resolves a carrier token or the reverse; a lookup treats an expired entry as absent | `registerToCarrier`, the prune ticker | expiry (30 s prune), a `200` to `Expires: 0`, a wildcard un-REGISTER (`removeNode`); lost on restart, rebuilt by the switch's next refresh | `carrierRegTable.mu` |
| **carrier directory** (`carrierSnapshot`) | `carrierDirectory` (`carrierdns.go`) | `newCarrierDirectory` in `edge.New` | replaced whole by each refresh and by a reload (`swap`, §6.4); a failed refresh keeps the last good set | each snapshot embeds the config view it resolves, so names and source prefixes never mix two configs | the refresh goroutine; the config watcher through `swap` | process exit | readers none (atomic pointer); `carrierDirectory.mu` for every store |
| **edge dialog** (`*edge.dialog`) | `dialogTable` (`dialog.go`) | `dialogTable.begin`; a second early record with the same Call-ID, caller tag and INVITE CSeq is refused (482) | `dialogEarly → dialogConfirmed → dialogEnded` (or early → ended) | matched on Call-ID + both tags; **one media session per record**; `confirm` runs before the 2xx is relayed and refuses without media; `end` removes exactly this record | any handler goroutine, via the table's methods; the Timer M hook | tag-matched BYE the far end did not refuse, media watcher, `endUnlessUp`, `closeAll` | `dialogTable.mu`. `confirm` registers the session with the metrics under it, so a racing `end` always finds the session registered; `end` drops it before `sess.Close()` |
| **edge inviteAttempt** | the dialog's `inFlight` slot | `d.track` per attempt, **before** the INVITE is sent | tracked → `markSent` → overwritten by the next attempt → taken by `cancelSeries` or cleared by `untrack` | holds the request **as forwarded** and the **series** cancel; `cancelSeries` guarantees exactly one canceller and never lets a CANCEL overtake its INVITE | handler goroutines; the OnCancel hook and the backstop through `cancelSeries` | `defer d.untrack()`; `cancelSeries` | `dialogTable.mu` |
| **switch cooldown and REGISTER breaker** | one `cooldownTable` (`cooldown.go`) on `Server` | `edge.New` | cooldown absent ⇄ `until[name]`; breaker closed ⇄ open ⇄ half-open probe | keyed by the node's `IP:port` name, never by anything a client supplies; all-cooling falls back to dialling everything | handler goroutines only | `Recover` on any final response; lazy expiry; `forget` when a retiring node is dropped (§7.6) | `cooldownTable.mu` |
| **media Session** | the dialog that allocated it | `media.AllocateAcross` (`media/session.go`) | `sessAllocated → sessRunning → sessClosed` | forward-only; `Start` starts the relay at most once; `Close` is idempotent and safe from any goroutine; an unstarted session has **no watchdog** | the signalling goroutine through its setters; `Close` from anywhere | `dialog.end`, the watchdog, `recoverRelayPanic` | atomics (§11.3) and one `latch.mu` per latch |
| **port allocation** | `PlanePool.inUse` (`media/portpool.go`) | `allocatePairWith` / `allocateSingle` | reserved → released (quarantined, §8.2) | RTP even, RTCP = RTP+1; a muxed WebRTC socket still reserves the odd port; a partial `AllocateAcross` releases side A; in the single-IP layout the two pools share one address and learn of each other's ports through EADDRINUSE | the pool only | `Close` of the session or leg, the `AllocateAcross` failure path | `PlanePool.mu` |
| **SRTP context** | one direction of one browser leg | `newSRTPContextFromKeys` (`media/srtp.go`) after the DTLS handshake | installed once → dropped with the leg | keys come only from the DTLS key export and are never copied across legs | the leg's `deriveSRTP`, exactly once | dropped with the leg | `SRTPContext.mu`; the leg holds the pair under `WebRTCLeg.mu` |
| **WebRTC leg** | `WebRTCSession` (which closes it) | `NewWebRTCLeg` | `legAllocated → legEstablishing → legEstablished \| legFailed → legClosed` | forward-only; first error wins; no re-keying, no ICE restart; the Failed handler fires once, and only on an established leg | the leg itself | `WebRTCSession.Close`, the failure path in `Start`, a fingerprint mismatch, or an established leg's ICE Failed | `WebRTCLeg.mu`; handles are snapshotted under it and closed outside it; the ICE callback closes with `agent.Close`, never `GracefulClose` |
| **shield ban entry** | `banList` (`shield/banlist.go`), three per `Shield`: `bans`, `socketBans`, `udpBans` (§14.1) | `ban`, from `CheckScanner`, `Shield.Strike` and `Shield.StrikeOn` | absent → banned (extendable) → expired → removed | hard cap per table; carrier sources are never scanner-banned or struck | `ban`, `banned` (lazy delete), `prune` | lazy expiry on lookup, the 1-minute prune tick | `banList.mu` |
| **rate-limit bucket** | the one `rateLimiter` per `Shield` | first `allow` or `take` for the key (source and transport class, or a vouched socket's floor) | fresh (full) → drained → refilled | the limits are passed per call, so a reload applies at once | `allow`, `take`, `prune` | dropped once idle for its own refill interval (so it is full); least recently used evicted at the cap; the global bucket is never pruned | `rateLimiter.mu` |
| **config snapshot** | `config.Store` (`config/store.go`) | `config.LoadSnapshot` | published → superseded | a published `*Config` is **never mutated**; its compiled lists are filled by `validate` before publication | only `Replace` | garbage collection | atomic pointer |

---

## 11. Concurrency model

The long-lived goroutines are listed in §3.3.

### 11.1 Ownership rules that hold by discipline, not by type

- **The edge topology is immutable after `edge.New`**, which builds it before
  any goroutine that can read it exists; that ordering is what lets handlers
  read it without a lock. The two exceptions, the public side set and the
  switch pool, are replaced whole through atomic pointers and never written
  in place (§7.2, §7.6).
- **`edge.Server.srv` and `client` are written in `Run` without
  synchronisation**, which is safe because no handler runs before the
  listeners serve; tests use the `Server.ready` channel (`edge.go`) as the
  happens-before edge. `Server.shield` is assigned under `shieldMu`, because
  the admin API reads it from another goroutine.
- **Edge handlers return after the final response.** The dialog and its media
  then belong to `dialogTable`, not to a goroutine.
- A sipgo `ClientTransaction` is single-use and is `Terminate`d after each
  attempt.
- **`internal/sip` and `internal/sip/sdp` contain no mutexes, atomics,
  channels, goroutines or timers**: pure functions over messages and bodies.

### 11.2 Mutexes

Only the locks with an ordering rule or a scope wider than their own struct.

| Lock | Rule |
|---|---|
| `edge.Location.mu` | also covers every binding its indexes point to. The removal hook runs after it is released, so it is never held when `subTable.mu` is taken |
| `edge.dialogTable.mu` | covers the map, the session-slot count behind `shield.max_sessions` **and every mutable field of every dialog** |
| `edge.subTable.mu` | covers every field of every subscription record. A leaf lock: only the atomic gauge is touched under it |
| `edge.carrierDirectory.mu` | serialises a refresh's outcomes with a reload's `swap`; never held across a lookup |
| `edge.cooldownTable.mu` | covers the cooldowns, the last failures and the REGISTER breakers |
| `edge.Server.shieldMu` | the assignment of `shield` in `Run` against `ShieldStats` |
| `edge.Server.poolMu` | a reload's `swapSwitches` against `sweepRetiring`; readers load `pool` without it |
| `edge.tlsHolder.mu` | loads and disk checks; TLS handshakes read the certificate without it |
| `edge.regGuard.mu` | a leaf lock, taken from the read filter and `pumpRegister` |
| `media.PlanePool.mu` | held to reserve a candidate, never across a bind |
| `media.latch.mu` (×4 per session) | an RTCP latch takes its side's RTP latch's lock while holding its own (`latch.besideRTP`); an RTP latch never takes its RTCP latch's, so the order is fixed |
| `media.SRTPContext.mu` | pion's `*srtp.Context` has no lock of its own |
| `media.WebRTCLeg.mu` | agent, mux, demux, SRTP contexts, ICE-failure state, error and state |
| `shield.offenderTable.mu` | released before a ban is recorded, so it never nests with `banList.mu` |

### 11.3 Atomics, channels, CAS

- `media.Session.state` and `WebRTCSession.state` are the state machine: one
  `CompareAndSwap` in `Start` makes the relay start exactly once, one `Swap`
  in `Close` makes teardown idempotent.
- `lastRx` (one atomic per sending side) is the only channel between the
  relay loops and the watchdog.
- The `done` channels of `Session` and `WebRTCSession` are both the
  watchdog's exit signal and the signalling plane's teardown notification.
- `WebRTCLeg.ready` is closed once, by `Start`'s success path or by `Close`,
  and its close is the happens-before edge that makes `err` visible. `Err()`
  blocks on it unconditionally.
- `WebRTCLeg.verified` is set only once the peer certificate matched the
  signalled fingerprint; the relay refuses media for a leg without it.
- `config.Store` hands an asked reload to the watcher goroutine over an
  unbuffered channel, so a request is either taken, and then answered, or not
  made. Another channel, closed when `Watch` returns, releases the waiting
  ones.
- The config snapshot, the carrier snapshot, the switch pool, the public side
  set and the TLS certificate are atomic pointers to values that are replaced
  whole, so readers take no lock.

Every sipgo response-pump loop in the edge plane carries the same note:
sipgo never closes the response channel, so the `!ok` arm is unreachable; the
loop sets `responses = nil` so a permanently-ready closed channel could not
spin.

### 11.4 Blocking shape

- **Edge handlers do not block for the call's duration.** After the final
  response the dialog is ended by a tag-matched BYE, by its media watcher
  goroutine, or at shutdown by `byeOnShutdown` and `closeAll`.
- **A pre-answer INVITE handler holds one goroutine, a dialog record and a
  media session** until a final response, a CANCEL or the backstop
  (`inviteTimeout`, `invite.go`).
- **Each INVITE leaves one ACK drainer goroutine** (`drainAcks`, `edge.go`)
  that outlives the handler: after a 2xx it ends at `ack2xxDrainWait` (8 s),
  otherwise when sipgo's server transaction does (Timer H or I, 32 s at
  most).
- **Carrier DNS never blocks a request**: handlers read the published
  snapshot.

### 11.5 Panic containment

| Umbrella | Scope |
|---|---|
| `Server.guard` (`edge.go`) | every registered edge handler; logs, counts, and answers 500 unless a final already went out |
| `media.recoverRelayPanic` (`media/relay.go`) | every relay goroutine; closes **that session only** |
| `Server.recoverMW` (`admin/server.go`) | every HTTP handler; the stack goes to the log, never into the 500 body; `http.ErrAbortHandler` is re-panicked per the stdlib convention |
| `config.unmarshalStrict` (`config/loader.go`) | the go-yaml decoder inside `Parse`; a decoder panic becomes a parse error |
| `config.noPanic` (`config/reload.go`) | each hot reload in `Watch`: a panic before publication is a failed reload and the previous snapshot stays; one in the hook's `apply`, after publication, is recorded as a failed reload and the watcher goes on |

---

## 12. Networking and deployment topology

### 12.1 Bind vs advertised addresses

The topology is two addresses, each written once. They may be one address,
`private.ip` equal to `public.bind`, behind a 1:1 NAT: the single-IP layout
(`config.Config.SharedSocket`, `validateSharedSocket` (`validate.go`),
`Server.shared` (`edge.go`)).

- **Public side.** Every public socket binds `public.bind` (default
  `public.ip`). Everything advertised to phones, browsers and carriers (Via,
  Contact, Record-Route, SDP `c=`, a carrier REGISTER's Contact) names
  `public.ip` and, for signalling, the listener's advertised port:
  `edge.advertise.<transport>` when set, else the port it bound
  (`Config.AdvertisedPort`). `isSelf`, `isSelfVia` and `isPublicURI` match a
  public side on that advertised pair only: it is the only one FreeSBC
  writes, and `public.ip` with the listen port belongs to the router behind
  NAT. Media gets no offset: SDP names the real `rtp` ports, so the range
  must be forwarded 1:1.
- **Private side.** One fixed UDP socket, `private.ip:5060`
  (`config.PrivateSIPPort`), is both the bind and the advertised address.
- **Single-IP layout.** The public udp listener serves both sides, and
  `private.ip:<edge.listen.udp>` is the private address
  (`Config.PrivateAddr`). The sides are still told apart in every comparison
  that matters, because the advertised IPs differ on the same port:
  `private.ip` toward the switch, `public.ip` toward everyone else.
- **Media.** One `PlanePool` per bind address over the one `rtp` range
  (`newMediaPools`, `mediapool.go`), so they never hand out the same socket.
  In the single-IP layout they are one port namespace: a bind that fails
  because the other pool holds the port moves the sweep on, a call takes two
  distinct pairs, and `sessionLimit` counts half the range.
- **Startup checks.** `run` fails if `public.bind` or `private.ip` is not
  assigned to a local interface (`CheckLocalAddr`, `edge.go`): a bind to
  anything else fails late, and an address that is not ours would be
  advertised to peers that can never reach it. Plain `check` opens and binds
  nothing; `check --deploy --local-addresses` runs the same address check.
  When `private.ip` passes it, that check also asks the kernel which source it
  would pick for each `edge.switch` node (`PrivateIPToward`,
  `internal/app/init_detect.go`: a connected UDP socket, no packet) and warns
  when that source is on another interface than `private.ip`, or when there is
  no route (`switchRouteWarnings`, `internal/app/deploy.go`). The source need
  not be `private.ip`: the private socket binds it, while the kernel picks an
  interface's primary address for an unbound socket, so comparing addresses
  would warn on a second or floating address that works. A node on this host
  is skipped: for a local destination the kernel picks a source of its own,
  such as `127.0.0.1` toward `127.0.0.2`, and the layout works. `run` does not
  make this check.

### 12.2 NAT assumptions

- **Media**: symmetric RTP with latching. The public edge leg is `loose`
  because a phone behind a hard NAT cannot be trusted to signal the source
  its RTP comes from (§8.4).
- **Signalling**: every response goes to the request's transport source
  (RFC 3581), which is what keeps a NAT pinhole usable. `rport` is requested
  on our own Via on UDP only.
- **Bindings** record the transport source address of the REGISTER: the far
  side of the client's NAT pinhole for UDP, the pooled connection's key for
  the stream transports.
- **Carriers** are assumed not to be behind a NAT that rewrites their source,
  because inbound carrier requests are recognised by source address (§6).
- **No TURN and no full ICE.** The WebRTC leg is ICE-lite with a single host
  candidate, so `public.ip` must be publicly reachable. That candidate pins
  only FreeSBC's own side: the browser-side media address is whichever pair
  gets nominated, and the address the SIP came from fixes nothing there
  (§8.7).

### 12.3 Firewall and port-range assumptions

- Open on the public address: the `edge.listen` ports, or their
  `edge.advertise` ports forwarded to them, and the `rtp` range with
  unchanged numbers. Nothing checks reachability.
- Open on the private LAN: `private.ip:5060` toward the switch, the `rtp`
  range on `private.ip`, and from FreeSBC to each node's `edge.switch` port
  and its carrier port.
- A call takes one RTP/RTCP pair (2 ports) from each pool.
  `freesbc_media_ports_in_use` and `_total` count **pairs**, summed over the
  two pools.
- SIP over UDP is sent above the RFC 3261 §18.1.1 guidance, up to **8 KiB**
  (`raiseUDPSendLimit`, `edge.go`), relying on IP fragmentation to survive
  the path. A realistic switch INVITE plus proxy headers clears 1300 bytes,
  and the RFC's remedy, switching to TCP, is unavailable when both ends are
  UDP.

### 12.4 No kernel firewall integration

FreeSBC manages no kernel firewall state; every ban lives in memory (§14.1).

### 12.5 TLS

| Surface | Certificate | Client auth |
|---|---|---|
| Edge `tls` and `wss` listeners | top-level `tls.cert`/`tls.key` through the shared `tlsHolder` (`tlsholder.go`) | — |
| Admin HTTPS, only when `admin.allow_remote` is set (a loopback admin serves plain HTTP) | the same `tlsHolder`, through `Deps.UseTLS` | — |
| WebRTC DTLS | one per-process self-signed ECDSA P-256 certificate (`generateDTLSIdentity`, `media/dtlscert.go`) | `RequireAnyClientCert`, so there is always something to fingerprint |

The first two require TLS 1.2 or later. They serve the certificate through
`tls.Config.GetCertificate` with `Certificates` left empty, so clients
without SNI also see a rotation. A missing or unreadable `tls` file is a
startup error of `run`, not a fallback to a self-signed certificate. The DTLS
certificate is never verified as a chain: the browser's identity is its
`a=fingerprint` (§8.7).

**No certificate file is watched.** The top-level `tls` files are polled every
10 minutes (`tlsHolder.run`), and `tlsHolder.check` swaps the pair when the
full chain differs. Open connections are untouched, and any load error keeps
the previous certificate. The paths themselves are restart-only. Carrier TLS
files are read in `edge.New`, in each reload that changes `edge.carriers`
or `edge.carrier_sources` (§6.4) and in each reload that is asked for (§4.4);
editing a `ca_file` alone loads nothing until then.
HEP TLS files are read at startup only. On Linux Go loads the system roots
once per process, so a change there needs a restart.

No revocation is consulted anywhere: Go checks no CRL or OCSP responder and
there is no key for one. A revoked carrier certificate stays trusted until it
expires or its issuer is removed from trust (`ca_file` or the system roots).

### 12.6 What the code enforces vs what deployment must guarantee

| Assumption | Status |
|---|---|
| `public.ip` is the address phones, browsers and carriers reach | **Assumed**; validation only requires a specific IP (no wildcard) |
| `public.bind` and `private.ip` are local addresses | **Enforced at `run`** (`CheckLocalAddr`; a loopback address passes when the kernel binds it: any 127/8 address on Linux, an `ifconfig lo0 alias` on macOS) |
| `private.ip` ≠ `public.bind` | **Enforced**, except in the single-IP layout, which needs `public.ip` ≠ `public.bind`, a private shared address, `edge.listen.udp` set and not translated, a private switch, and no carrier source over a switch address |
| Only the switch speaks on the private socket | **Enforced by the read filter** (`Server.readFilter`, `edge.go`): any source that is not a switch node IP is dropped before parsing. In the single-IP layout the shared socket instead treats a switch node source IP as the switch and every other source as public. A LAN host that is itself a node address is trusted |
| The private LAN between FreeSBC and the switch is trusted | **Assumed.** SIP to the switch is plain UDP and carries per-call Via/Contact data |
| Every inbound carrier's signalling IPs are an `edge.carriers` address or listed in `edge.carrier_sources` | **Assumed.** An INVITE from any other unregistered public source is dropped silently (§7.5); `edge.carrier_sources` may be no wider than IPv4 /8 or IPv6 /32 |
| A carrier name's DNS answer is honest | **Assumed**, within the clamp of §6.4 (`carrierAddrPolicy`, `edge/carrierclamp.go`). There is no DNSSEC, and any other public address in the answer is trusted |
| A public phone or browser calls from the transport address it registered from | **Assumed** (true for a phone that keeps its NAT pinhole with its own REGISTER refreshes, and for sip.js, which keeps one WebSocket). A client whose source changed since its last REGISTER is refused silently until it re-registers |
| The switch never identifies or trusts a request by FreeSBC's IP on its client port | **Not enforceable by FreeSBC.** Client calls also arrive from `private.ip`; trusting that address on the client port lets them skip digest authentication. Identify carriers by `X-FreeSBC-Carrier` or the registration line, or, on FreeSWITCH and only on the carrier port, by the DID. On Asterisk the DID only chooses the dialplan destination of a call that is already identified, and must not identify an endpoint without `auth=` |
| Only the carrier port may skip authentication, and only for `private.ip` | **Assumed.** FreeSBC delivers only requests admitted from a carrier source to `edge.switch_carrier_port`, never client traffic; the switch or a host firewall must stop any other LAN host from reaching that port |
| The switch addresses each carrier exactly as the `edge.carriers` entry reads, through FreeSBC as outbound proxy | **Enforced**: a request whose Request-URI is neither a live client token nor an `edge.carriers` entry gets 404, so FreeSBC is not an open relay |
| `admin.listen` binds loopback | **Enforced**, opt out with `admin.allow_remote: true` (which requires `tls`) |
| The process runs non-root with CAP_NET_BIND_SERVICE if a listen port is below 1024 | **Shipped, not enforced** (`packaging/freesbc.service`); a hand-run process is unrestricted |
| Config file mode 0600 | **Not enforced**; FreeSBC only reads the file. The service setup in `docs/install.md` uses `root:freesbc` mode 0640, so the service cannot rewrite its own config |
| A single routable media address (no TURN) | **Assumed** |
| A peer's SDP cannot point FreeSBC's public media socket at the private LAN or a third party before it sends | **Enforced** on the public plane (§8.4, `publicDestPolicy` in `edge/mediapool.go`), unless `public.ip` is itself private (a lab) |
| Switch nodes are UDP at literal IPs | **Enforced** by validation |
| Switch pool members share one registration database | **Assumed** for client registrations: after a failover the phone's answer to the new node's challenge must be valid there too. A carrier registration needs no sharing: a request with a live token goes to the registering node only, while that node is in `edge.switch` |
| RTP/RTCP ranges reachable end to end; IP fragmentation survives the path | **Assumed** |
| Edge stream listeners (tcp, tls, ws, wss) are resource-capped | **Enforced** by constants (§7.1a). The process file-descriptor limit is **assumed** to exceed the 10000-connection cap plus the RTP ports |
| Changing a restart-only setting needs a restart | **Warned**: the reload is still published, with a warning listing the keys (`config.RestartOnlyChanges`); the running edge keeps its startup values |

---

## 13. Observability

### 13.1 Prometheus metrics

All metrics live on a private registry (`Server.registry`,
`internal/admin/metrics.go`): the Go collector, the process collector (Linux
only, apart from `process_start_time_seconds`) and one `collector` that
samples `admin.Deps` on every scrape and keeps no state of its own. Labels
are bounded sets: a Call-ID label would create a permanent series per call.
Every value of a listed set is exported from zero, unless noted.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `freesbc_active_calls` | Gauge | — | confirmed dialogs |
| `freesbc_media_ports_in_use` / `freesbc_media_ports_total` | Gauge | — | RTP/RTCP pairs in use and in all, both pools summed |
| `freesbc_shield_drops_total` | Counter | `reason` ∈ {`banned`, `scanner`, `rate`} | shield drops. `banned` counts public reads the read filter drops for a ban plus requests whose ban landed after their read; a connection refused at accept is `freesbc_edge_stream_refused_total{reason="banned"}` instead |
| `freesbc_build_info` | Gauge (always 1) | `version` | the running version |
| `freesbc_admin_health_status` | Gauge | — | overall health (§13.6): 0 ok, 1 degraded, 2 critical; evaluating it on a scrape also feeds the history |
| `freesbc_active_registrations` | Gauge | — | live client bindings |
| `freesbc_admin_auth_failures_total` | Counter | `reason` ∈ {`bad_credentials`, `rate_limited`} | admin credentials that did not verify, and requests answered 429 (§13.5) |
| `freesbc_edge_subscriptions` | Gauge | — | SUBSCRIBE dialog records, pending or active |
| `freesbc_active_sip_dialogs` | Gauge | — | edge dialogs started and not yet ended |
| `freesbc_edge_sessions` | Gauge | — | calls holding a session slot, ringing or up; the number `shield.max_sessions` caps |
| `freesbc_tls_cert_expiry_timestamp_seconds` | Gauge | `path` (the `tls.cert` file) | not-after of the served `tls` leaf, Unix seconds; absent when no listener loaded it |
| `freesbc_tls_cert_disk_differs` | Gauge | — | 1 when the cert file on disk holds a different chain than the served one and the pair could not be loaded; read from the edge's cached 10-minute check, never from the file; absent when no leaf is loaded |
| `freesbc_config_restart_required` | Gauge | — | restart-only keys changed on disk and not applied until restart (§4.4) |
| `freesbc_config_reload_failed` | Gauge | — | 1 while the last reload failed and the previous config is still active |
| `freesbc_edge_draining` | Gauge | — | 1 while the edge is in drain mode |
| `freesbc_active_media_sessions` / `freesbc_active_webrtc_sessions` | Gauge | — | sessions of confirmed calls |
| `freesbc_registration_total` | Counter | — | bindings recorded |
| `freesbc_registration_failure_total` | Counter | — | series exhaustion, a rejected registration, a full binding table |
| `freesbc_sip_requests_total` | Counter | `method` (one of the 14 sipgo names, else `OTHER`), `transport` (`UDP`/`TCP`/`TLS`/`WS`/`WSS`, else `OTHER`) | every request the shield admits; not exported from zero |
| `freesbc_sip_responses_total` | Counter | `class` (`1xx`…`6xx`) | every response the edge sends or relays; not exported from zero |
| `freesbc_rtp_packets_rx_total` / `_tx_total`, `freesbc_rtp_bytes_rx_total` / `_tx_total` | Counter | — | finished sessions plus every live session's counters sampled at scrape time (`Metrics.rtpTotals`). `Metrics.mediaMu` makes "leave the live set, fold into the finished total" one step against a scrape, so a session is never counted twice and the series never goes backwards |
| `freesbc_rtp_packets_rejected_total` | Counter | `plane` ∈ {`public`, `private`} | RTP packets the media latch refused. RTCP refusals are in the per-call `RTCPRejected` only. A rate that tracks the packet rate while rx stands still is a latch refusing a live stream ([troubleshooting](troubleshooting.md#rtp-silence-reasonrtp_silence)) |
| `freesbc_udp_receive_buffer_errors_total` / `freesbc_udp_in_errors_total` | Counter | — | Linux only: the kernel's `RcvbufErrors` and `InErrors`, IPv4 + IPv6 (`readUDPStats`, `udpstats.go`). The kernel keeps them per network namespace, so they cover every UDP socket in it, and `InErrors` already includes `RcvbufErrors`. A datagram dropped on a full receive buffer never reaches `freesbc_rtp_packets_rx_total`, so equal rx and tx do not exclude kernel loss; these series do. Unreadable counters export nothing |
| `freesbc_udp_socket_drops_total` / `freesbc_udp_socket_rx_queue_bytes` | Counter / Gauge | `socket` (`public`, `private`, or `shared` in the single-IP layout) | Linux only, per UDP SIP socket (`readUDPSockets`, `udpstats.go`): the `drops` and `rx_queue` columns of `/proc/self/net/udp` and `udp6`. `drops` is `sk_drops`: mostly a full receive buffer, also checksum and socket-filter drops. `rx_queue` is the backlog at the instant of the scrape, not a peak. A socket not found exports nothing |
| `freesbc_media_port_allocation_failure_total` | Counter | — | `ErrPortsExhausted` |
| `freesbc_webrtc_ice_failure_total` | Counter | — | every establishment failure that is not a DTLS one; an established leg's later ICE Failed is `freesbc_edge_calls_ended_total{reason="ice_failed"}` instead |
| `freesbc_webrtc_dtls_failure_total` | Counter | — | `ErrDTLSHandshake` and `ErrFingerprintMismatch` |
| `freesbc_sip_handler_panics_total` | Counter | — | recovered handler panics |
| `freesbc_sip_parse_failures_total` | Counter | `transport` ∈ {`UDP`, `TCP`, `TLS`, `WS`, `WSS`, `OTHER`} | reads sipgo's parser rejected |
| `freesbc_sip_upgrade_failures_total` | Counter | `transport`, the same set | ws/wss connections sipgo closed because the request was not a WebSocket upgrade |
| `freesbc_sip_peer_errors_total` | Counter | `kind` ∈ {`stream_read`, `keepalive_pong`, `request_tx`, `stateless_400`, `response_tx`} | sipgo Error records a remote peer triggered, rewritten to Debug (§7.1) |
| `freesbc_edge_stream_connections` | Gauge | `transport` ∈ {`tcp`, `tls`, `ws`, `wss`} | open public stream connections |
| `freesbc_edge_stream_refused_total` | Counter | `reason` ∈ {`global_cap`, `ip_cap`, `banned`, `rate`} | connections refused at accept (§7.1a) |
| `freesbc_edge_stream_closed_total` | Counter | `reason` ∈ {`idle`, `slow`, `oversize`, `malformed`, `handshake`, `rate`, `no_pong`} | connections closed by stream policy (§7.1a) |
| `freesbc_edge_register_unanswered_total` | Counter | — | REGISTER attempts a switch node answered with nothing |
| `freesbc_edge_register_breaker_rejects_total` | Counter | — | client REGISTERs answered 503 undialed because every node's REGISTER breaker was open (§7.4) |
| `freesbc_edge_register_binding_rejected_total` | Counter | `reason` ∈ {`no_contact`, `no_auth`, `auth_aor_mismatch`} | 2xx REGISTERs that recorded no binding because the request did not prove its Contact, credential or AoR (§7.4) |
| `freesbc_edge_credential_mismatch_total` | Counter | `method` ∈ {`INVITE`, `MESSAGE`, `SUBSCRIBE`} | requests refused 403 by the credential check (§14.1) |
| `freesbc_edge_register_auth_failures_total` | Counter | — | failed REGISTER credential attempts struck against their source (§7.4), replays counted in the read filter included. The sources are in `/api/shield/offenders`, not in a label |
| `freesbc_edge_admission_drops_total` | Counter | `reason` ∈ {`invite_not_admitted`, `register_enumeration`, `subscribe_not_admitted`, `message_not_admitted`, `dialogless_not_admitted`, `options_not_admitted`, `method_not_admitted`, `register_aor_locked`} | public requests refused by admission (§7.3–§7.5, §7.8a). `dialogless_not_admitted` is a BYE or INFO naming no dialog, the one reason that is answered (481) |
| `freesbc_edge_structure_drops_total` | Counter | `limit` ∈ {`via`, `route`, `record_route`, `header_line`, `headers`} | public requests, and public parties' responses to the switch, dropped over a structural cap (§14.1), carrier sources included |
| `freesbc_edge_calls_ended_total` | Counter | `reason` ∈ {`bye_caller`, `bye_callee`, `bye_unanswered`, `rtp_silence`, `dtls_failure`, `ice_failed`, `reinvite_refused`, `answer_timeout`, `answer_unusable`, `media_fault`, `shutdown`, `ack_timeout`} | confirmed calls that ended, by the reason of the `end` that won (§7.7) |
| `freesbc_edge_ack_missed_total` | Counter | `plane` ∈ {`public`, `private`}: the side that failed to ACK a 2xx | missed ACKs (§7.7) |
| `freesbc_edge_media_never_latched_total` | Counter | — | calls whose public leg had no RTP packet accepted after 10 s in which it should have been sending, at most one per call (§7.7). A held call is not counted |
| `freesbc_edge_invite_rejects_total` | Counter | `reason` ∈ {`early_cap`, `shutting_down`, `loop_detected`, `no_public_side`, `webrtc_disabled`, `no_target`, `too_many_hops`, `media_failed`, `port_exhausted`, `upstream_failed`, `timeout`, `session_cap`, `invite_rate`, `draining`, `credential_mismatch`} | final responses the edge itself sends to an out-of-dialog INVITE (§7.7) |
| `freesbc_edge_invite_failures_total` | Counter | `leg` ∈ {`carrier`, `client`, `switch`}, `direction` ∈ {`inbound`, `outbound`}, `class` ∈ {`4xx`, `5xx`, `6xx`, `timeout`} | out-of-dialog INVITEs that ended without a confirmed dialog and not by the caller's own CANCEL (§7.7) |
| `freesbc_hep_packets_sent_total` | Counter | — | SIP messages written to the collector. The three `hep` metrics are exported only when `hep:` is set |
| `freesbc_hep_packets_dropped_total` | Counter | — | copies refused because the send queue was full or closed, and queued ones given up at shutdown |
| `freesbc_hep_errors_total` | Counter | `kind` ∈ {`write`, `encode`} | dial or write failures, and copies that are oversize or unaddressable |
| `freesbc_shield_bans` | Gauge | `kind` ∈ {`ip`, `udp_ip`, `udp_socket`} | live bans in each ban table. Each table has its own cap of 65536 (`banCap`, `banlist.go`), so alert per table |
| `freesbc_shield_ban_adds_rejected_total` | Counter | `kind`, the same set | bans refused because that table was at its cap |
| `freesbc_edge_carrier_requests_total` | Counter | `carrier` (an `edge.carriers` name or `unknown`), `direction` ∈ {`inbound` (carrier to switch), `outbound` (switch to carrier)}, `method` (folded like `sip_requests_total`) | carrier requests (§6); not exported from zero |
| `freesbc_edge_carrier_registrations` | Gauge | `carrier` | live carrier registrations per `edge.carriers` name |

There is no carrier DNS metric and no unban API.

With `admin.pprof: true` the admin listener also serves `net/http/pprof`
under `/debug/pprof/`, behind the same `requireAuth`; with it off that path
answers 404. A CPU profile or trace lifts the 30 s write deadline for its own
response.

### 13.2 Log levels

- `Error`: a panic, a failed config reload, media port exhaustion, or a
  subsystem that exited.
- `Warn`: a fault that degrades service, or hostile traffic. What a remote
  party can trigger is throttled: once per ban or AoR lock, once per source IP and
  reason for admission drops (`maxWarnedSources`, `admission.go`), at most
  one per node per 30 s for an unanswered switch, one per minute for a missed
  2xx ACK and for parse failures, one per second per session (ten per
  plane) for packets a latch refused, and one per call for a silent public leg.
- `Info`: lifecycle, reloads, and one line per call and registration step.
- `Debug`: the drops and misses the throttles hold back.

The process log level is `Info` and there is no flag to change it. sipgo logs
through the same logger with `caller=sipgo`. Credentials, digest nonces, ICE
passwords and DTLS fingerprints are never logged. That includes a message the
parser rejects: sipgo's own `failed to parse` record carries the raw bytes,
so `sipgoHandler` rewrites it to a length and a reason class (§7.1).

### 13.3 Admin HTTP API

All routes come from one route table (`Server.routes`, `server.go`). The TCP
door mounts every route behind `recoverMW` and `guardMW` (`guard.go`); the
control socket mounts a subset (§13.8). `recoverMW` sets
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
`Referrer-Policy: no-referrer` on **every** response, and
`Cache-Control: no-store` on every response except `/healthz`. `guardMW` runs
the Host and Origin checks (§14.1, Admin) before any auth work, on every
route but `/healthz`.

Every route needs a session cookie or Basic credentials (§13.4) unless the
table says **no auth**. A route is GET only unless it says otherwise; a wrong
method is 405 with `Allow`. Times are RFC 3339 UTC, and a list is always an
array, never `null`.

| Pattern | Response |
|---|---|
| `/healthz` (**no auth**, any method) | `{"status":"ok"}` |
| `/login` (**no auth**; GET, HEAD) | the sign-in page (§13.7) |
| `/api/login` (**no auth**; POST) | takes JSON `{"password"}`, at most 4 KiB. **204** with `Set-Cookie: freesbc_session`; 401 with no `WWW-Authenticate` for a wrong password; 429 over the limiter's budget; 400 for a malformed or oversized body, which is not counted as a failure |
| `/api/logout` (**no auth**; POST) | idempotent: deletes the session the cookie names, if any, and clears the cookie; always **204** |
| `/metrics` (any method) | Prometheus text |
| `/api/status` (any method) | `{"pid","config_path","version","started","ready","uptime_seconds","active_calls","ports":{"in_use","total"},"listeners":[…],"listener_info":[{"transport","bind","advertised","private","shared"}],"reload":{…}}`. `config_path` is absolute, symlinks not resolved; `ready` is true once the edge serves every socket (§4.3); the listeners are the sockets the edge bound, not the reloaded config's. In the single-IP layout the udp listener has `shared: true` and there is no private entry. `reload` is `{"last_ok","restart_required","last_error","last_error_at","sha256","failed_sha256","problems":[{"code","key","message","line"}],"watching","partial"}` (§4.4): the times and `last_error` are null until they apply, `sha256`, `failed_sha256` and a problem's `key` and `line` are left out without a value, and `partial` is there only, as `true`, when the failure is of a reload that was published and not fully applied |
| `/api/calls` (any method) | array of `{"id","call_id","from","to","started","duration_seconds","rtp_public_target","rtp_public_port","rtp_private_target","rtp_private_port"}` (`CallItem`, `api.go`), unpaged and unsorted, `started` in the process's zone: the confirmed dialogs `active_calls` counts. `from`/`to`, caller first, are `edge:public` / `edge:private` for a client call and `carrier:<name>` / `switch:<ip:port>` for a carrier call. A target is where that side's RTP is sent now (§7.7), empty while nothing is sent |
| `/api/tls` | `{"loaded": false}` when no listener loaded the `tls` pair; else `{"loaded": true,"subject","sans","issuer","not_before","not_after","key_type","key_size","key_curve","fingerprint_sha256","cert_file","key_file","loaded_at","listeners" (`tls`, `wss`, `admin`),"days_to_expiry" (truncated toward zero, negative once expired),"expired","expiring_soon" (under 30 days, not expired),"disk_differs","disk_error"}`. The two disk fields are the cached outcome of the edge's 10-minute check. Never the key or PEM |
| `/api/registrations` | `?user=&limit=&offset=`: `{"items":[{"aor","user","transport","source","client"?,"expires_in" (seconds)}],"total","limit","offset"}`, sorted by AoR, source, transport, then the registration's Call-ID. `client` is present only for a client address a same-host proxy reported. `user` is a case-insensitive substring of the user part (at most 256 bytes); `limit` defaults to 100 and is clamped to 1000; a bad value is 400; `total` counts the matches. No Contact, token or Call-ID |
| `/api/carrier-registrations` | array of `{"carrier","user","token","node","expires_in"}`: the switch's live registrations at carriers. `token` is the opaque `fsbc` value in the carrier Contact |
| `/api/shield/bans` | `?limit=&offset=`: `{"items":[{"source","kind","reason","since","remaining" (seconds)}],"total","limit","offset","ban_adds_rejected"}` (`BansResponse`, `state.go`), all three ban tables merged, newest first. `kind` is `ip`, `udp_ip` (that source on UDP only) or `udp_socket`; `source` is an IPv4 address, an IPv6 /64, or IP:port for `udp_socket`; `reason` is `scanner`, `register`, `admission`, `malformed` or `connection` |
| `/api/shield/offenders` | `?limit=`: `{"items":[{"source","reason","strikes","remaining","long_strikes","long_remaining","since"?,"long_since"?}],"total","limit"}`, most short strikes first. `reason` is a strike class of §14.1 (`_udp` suffix for a UDP strike) or `register_aor`, whose `source` is the AoR and whose `remaining` is the lock's when it is locked. `since` and `long_since` are omitted while that window is closed |
| `/api/switch-nodes` | array of `{"address","state" ("healthy" or "cooling_down"),"cooldown_remaining" (seconds),"last_failure" (or null),"draining","retiring"}`: the `edge.switch` nodes by address, then the retiring ones (§7.6) |
| `/api/carriers` | array of `{"name","host","transport","mode" ("literal", "srv", "a", or "" until resolved),"addresses":[{"address","in_use"}],"resolved_at","expires_at" (or null),"cache_age_seconds" (or null),"failing","last_error"}`, sorted by name. While `failing`, `expires_at` is the next retry and the addresses are the last good set |
| `/api/drain` (GET, POST, DELETE) | `{"draining","since" (or null),"active_calls"}`. POST enters drain mode, DELETE leaves it; both are idempotent (a repeated POST keeps the original `since`), and only an actual change is logged and audited |
| `/api/audit` | the audit ring (§13.5), newest first: array of `{"time","type","source","result"}` |
| `/api/health` | `{"status":"ok"\|"degraded"\|"critical","conditions":[{"id","severity","message","since","detail"?}]}`; the status is the worst active severity (§13.6) |
| `/api/health/history` | `{"events":[{"time","id","event":"raised"\|"cleared"\|"changed","severity","message"}]}`, newest first, the last 200 |
| `/api/config` | the running snapshot in the config's own shape, `admin.password_hash` masked (`redactConfig`, `admin/redact.go`); no other value is treated as secret |
| `/api/config/raw` | the file on disk, **verbatim and unredacted** on purpose, `application/x-yaml` |
| `/api/config/validate` (POST) | `{"valid","errors","restart_required"}`, always 200; a body above **1 MiB** is 413 |
| `/assets/<file>` (any method) | an embedded WebUI asset, **no auth** for the login page's files (§13.7); 404 for anything else, never a listing |
| `/` (any method) | the WebUI page |

`POST /api/config/validate` (`Server.handleConfigValidate`,
`config_validate.go`) makes the checks a reload makes (§4.4), writes nothing
and never calls `Store.Replace`. Only the check of a carrier at a retiring
node's IP is missing, because it needs the edge's pool. `${ENV}` values the
validator would echo are redacted, so the response cannot be used to read an
environment variable. `restart_required` compares the candidate with
`Deps.Running()`, the snapshot the process started with, not
`store.Current()`, which a hot reload may have advanced past what the edge
actually runs.

The admin API has no config write path: the operator edits the file and
`config.Watch` picks the change up.

### 13.4 Authentication and its limiter

`admin` is restart-only, so there is no hot password rotation. The user name
is always `admin` (`config.AdminUser`).

`Server.requireAuth` (`server.go`) runs per request, in this order:

1. A **valid session cookie** serves the request and touches its idle timer.
   An unknown or expired ID is never counted as a failure: the ID is 256
   random bits, so there is nothing to guess.
2. Basic credentials that match a **previously verified** entry
   (`verifiedCreds`) are served with no bcrypt and no limiter check. This is
   what keeps an operator or the Prometheus scrape working when a shared
   source address (loopback, a reverse proxy) is locked out by someone else's
   failures, and it saves a KDF per scrape. Entries are HMAC-SHA256 digests
   under a per-process random key; at most 16 are kept, each for 1 h after
   its last use.
3. Other Basic credentials go to `limiter.reserve`, keyed on `RemoteAddr`
   (**`X-Forwarded-For` is never consulted**). Over budget is **429** with no
   credential check; otherwise one failure is counted **in advance**, in the
   same critical section, so concurrent requests can never take more than the
   remaining budget. The username comparison and bcrypt are **both**
   evaluated before deciding. Success refunds the reservation and remembers
   the credentials.
4. With no credentials nothing is guessed, so no bcrypt runs and no failure
   counts. The answer depends on the client (`noCredentials`, `server.go`):
   - a **browser navigation** (`Sec-Fetch-Mode: navigate`, GET or HEAD) gets
     **303** to `/login`, with no `WWW-Authenticate`, so the native Basic
     dialog never appears;
   - any other request with a `Sec-Fetch-Mode` header gets **401 without
     `WWW-Authenticate`**, so `fetch` cannot raise the dialog either;
   - a request with no `Sec-Fetch-Mode` (curl, Prometheus) gets **401** with
     `WWW-Authenticate: Basic realm="freesbc"`.

The limiter allows **10** failures per source in a fixed **1 minute** window
and tracks at most **4096** sources. A source is an IPv4 address or an IPv6
**/64**, so one host cannot mint fresh budgets from its own prefix. When the
table is full, expired windows go first, then the entry with the **fewest
failures**, never the whole table, so a flood of fresh sources cannot reset
an exhausted attacker's budget. A refund whose window has since rolled over
is dropped.

**Login and sessions** (`admin/session.go`). `POST /api/login` uses the same
limiter table, so a Basic guess and a form guess share one budget. Sessions
live in memory only: 30 min idle, 12 h since login, at most 8, the oldest
evicted by a login past the cap. The store is keyed by a SHA-256 of the ID,
so the stored key is not the secret. The WebUI polls, so the 12 h bound is
what ends an open dashboard. A restart logs everyone out, and since `admin`
is restart-only, so does a password change.

The cookie is `HttpOnly; SameSite=Strict; Path=/`, and `Secure` exactly when
the admin listener serves TLS. It carries no lifetime of its own; the server
enforces both timeouts. CSRF needs no token: `guardMW` rejects a non-GET
request whose `Origin` or `Sec-Fetch-Site` is not same-origin, and
`SameSite=Strict` keeps the cookie off cross-site requests. "Log out" cannot
make a browser forget cached Basic credentials; closing it does.

### 13.5 Admin audit log

Auth, drain and reload events go to an in-memory ring (`audit.go`, 256 entries,
oldest dropped, lost on restart) and to one `admin audit` log line at Info
with `type`, `source`, `result` and `at`.

| `type` | `result` | When |
|---|---|---|
| `login_ok` | `ok` | the **first** verification of a credential, or a successful `POST /api/login`. A request served from the verified cache or a session cookie is not an event, so a scrape or a polling dashboard produces none |
| `logout` | `ok` | a `POST /api/logout` that dropped a live session |
| `login_failed` | `bad_credentials` | credentials were presented and did not verify; a request with none is not an event |
| `login_limited` | `rate_limited` | the limiter answered 429, **once per source and window**, so a locked-out source cannot flush the ring or flood the log |
| `drain_on` / `drain_off` | `ok` | a `/api/drain` request that actually changed the mode |
| `reload` | `ok` | a `POST /api/reload` the config watcher took, whatever the load gave; the reload log line has the outcome |

`source` is the TCP peer's address (behind a reverse proxy, the proxy's) or
`unix:uid=<n>` on the control socket. An event never carries the username,
password, `Authorization` value or the hash. Every failure and every 429, not
only the recorded ones, counts in `freesbc_admin_auth_failures_total`.

### 13.6 Health conditions

`GET /api/health` answers "is anything wrong" without a Prometheus rule set.
`app` builds `Deps.Health` (`newHealthSource`, `internal/app/health.go`), a
closure returning the conditions active right now from live edge state;
`healthTracker` (`internal/admin/health.go`) compares each evaluation with
the last one and records `raised`, `cleared` and `changed` (severity) events
in a ring of 200, lost on restart. It evaluates on every health or `/metrics`
request and on a 5 s ticker, so `since` and the history are right with nobody
polling.

| `id` | Severity | Rule |
|---|---|---|
| `switch_cooldown:<ip:port>` | `degraded`; `critical` when every `edge.switch` node that is not drained is cooling (a retiring node is not counted either, and its own condition stays `degraded`; a drained node has no condition) | the node is in the cooldown table (30 s after it answered nothing) |
| `carrier_dns:<name>` | `degraded` serving the last good set; `critical` with no address | the carrier's last lookup failed; `detail` is the DNS error. Literal-IP carriers never fail |
| `config_reload_failed` | `degraded` | the last reload was refused, over the file or a file it names, and the previous snapshot keeps running |
| `config_restart_required` | `degraded` | `detail` lists the restart-only keys whose file value the process does not use. Cleared by a restart or by reverting the file |
| `rtp_ports` | `degraded` from 90 % of the pairs in use, cleared only below 80 %; `critical` at 100 %, back to `degraded` only below 95 % | `edge.Server.PortStats` |
| `shield_ban_cap` | `degraded` | a ban was refused at a table's cap; cleared after 60 s without another (`banCapQuiet`) |
| `ack_missed:<plane>` (`public` or `private`) | `degraded` | at least 3 missed 2xx ACKs of that plane within 10 min (§7.7); the message names the advertised URI to check for NAT/firewall reachability |
| `tls_cert_expiry` | `degraded` under 30 days to not-after; `critical` once expired | the served top-level `tls` leaf; absent when none is loaded |
| `tls_cert_renewed` | `degraded` | `tls.cert` holds a different valid chain than the served one, but the pair could not be loaded (for example a mismatched or missing key) |
| `tls_cert_disk_error` | `degraded` | the pair on disk could not be loaded; `detail` is the error |
| `admin_plain_remote` | `critical` | admin would serve plain HTTP on a non-loopback address; validation makes it impossible, so this is a sanity check |

The two `tls_cert_*` disk conditions come from the edge's 10-minute check
(§12.5) and clear once a valid pair loads. Absent on purpose: a listener that
is not bound (a serve error ends the process) and drain mode (its own gauge
and endpoint). Thresholds and notification stay in Prometheus Alertmanager.

### 13.7 WebUI

The embedded `webui` directory (`webui.go`). `docs/admin-ui.md` holds the
views, their behaviour and the rules for changing them.

- Only `login.html` (served at `/login`), `login.js`, `tokens.css`, `ui.css`
  and `theme.js` are served without credentials, because the login page needs
  them to render; `index.html` and `app.js` stay behind `requireAuth`.
- All of it carries `Content-Security-Policy` `default-src 'none'; script-src
  'self'; style-src 'self'; img-src 'self' data:; connect-src 'self';
  base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. `form-action
  'none'` holds because `login.js` takes over the submit and sends
  `POST /api/login` with `fetch`.
- The page has no config write. The Config tab validates a candidate and
  shows a client-side diff; **Download config** saves the raw file,
  unredacted, and the page says so. Drain is the one mutation.
- `adminDeps` (`app.go`) adapts the edge's state to admin's own types; admin
  imports neither `edge` nor `shield`.

### 13.8 Control socket

In every run, with or without an `admin:` section, `internal/admin` serves a
local Unix stream socket carrying HTTP (`Server.controlHandler`, `server.go`;
`controlsocket.go`). It runs behind `recoverMW` and `controlAuthMW`; the Host
and Origin checks and the password do not apply on this door.

**Routes.** Only these 17, the read-only views, drain and reload; every other
path answers **404**, including `/api/config/raw`, `/api/config/validate` and
`/debug/pprof/`:

- `/api/status`, `/api/calls`, `/api/registrations`, `/api/carrier-registrations`
- `/api/shield/bans`, `/api/shield/offenders`, `/api/switch-nodes`, `/api/carriers`
- `/api/tls`, `/api/audit`, `/api/health`, `/api/health/history`, `/api/config` (redacted), `/api/drain`
- `/api/reload`
- `/metrics`, `/healthz`

`/api/reload` (`Server.handleReload`, `api.go`) is on this door only: the TCP
listener answers it 404. It takes `POST` alone (405 otherwise), reads nothing
from the request, and answers, when the load has ended, with the `reload`
object of `/api/status` as that load left it. It lifts the server's 30 s write
deadline, so a slow load is still answered. A process whose watcher has
stopped answers at once with `watching: false`.

**Peer credential check.** `credListener` reads the peer's effective uid once
at accept (`readPeerCred`: `SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS;
the socket is disabled on other OSes). `controlAuthMW` runs before routing
and permits only uid 0 and the process's own effective uid; any other peer,
or an unreadable credential, gets **403**.

**Path rules** are in `docs/cli.md` (`ControlSocketPath` for the process,
`ControlSocketCandidates` for the client). Both sides use the absolute config
path without resolving symlinks.

**Bind and unlink** (`Server.bindControlSocket`). The path is `os.Lstat`ed
before any dial:

- An existing socket is dialed (500 ms). Connection refused means it is stale
  and it is removed; a successful connect means another process owns it.
- A non-socket file is never dialed, because on Linux dialing a regular file
  also returns connection refused. It is left untouched.
- `listenUnix0600` (`peercred_unix.go`) sets the process umask around
  `net.Listen`, so the socket is created with mode `0600`. A `chmod` after
  the bind would follow a symlink swapped into the directory.
- At shutdown the file is removed only if it is still the one that was bound
  (`os.SameFile`).

Any failure logs a WARN naming `--control-socket`, runs with no control
socket and never stops the process.

The directory holding the control socket, like the directory holding the
config file, must not be writable by other users: anyone who can place a
socket at a candidate path can also replace the config file or impersonate
the running instance to `ControlClient`. In the packaged layout
`/run/freesbc` is owned by the service under root-only `/run`.

**Client.** `ControlClient` (`controlclient.go`) serves `freesbc status`,
`reload`, `drain`, `diag`, `calls`, `registrations` and `bans`. The response types
it decodes are the ones the handlers encode; it reads at most 64 MiB of one
answer (`maxControlResponseBytes`), and the lists page the two paged routes
themselves (`readPages`, `app/runtimelist.go`).
`ControlClient.Reload` gives the answer the caller's
time, not `--timeout`, and a request that may have reached the process is not
sent again. It gives each candidate at most an equal share of what is left of
that time to be identified in, so one that never answers does not hide the
next. Every call re-evaluates the candidates and uses a
process only when its `config_path` is the same file as `-c`
(`os.SameFile`; a missing `-c` matches nothing). Across several failing
candidates the error precedence is `instance_mismatch` > `permission_denied`
> `no_response` > `not_running`.

---

## 14. Security model

### 14.1 Implemented protections

**Read filter and arrival marker** (§7.1). Size cap, ban and rate limit run
before the SIP parser, on every public read, parsable or not. Trust is keyed
on the local socket alone, never on a source address, except on the
single-IP layout's shared socket. Every `X-FreeSBC-*` header from outside is
removed before any handler sees it; only FreeSBC adds them, and only toward
the switch.

**Admission** (`admission.go`; §7.3–§7.5, §7.8a). A public out-of-dialog
request is served only from a live registration's exact transport address or,
where the method allows it, from a carrier source. The test is on the
transport source only, never on From or any identity header. Everything else
is a silent drop, except that a BYE or INFO naming no dialog gets 481. A
public NOTIFY, REFER or MESSAGE with a To-tag that names no dialog or
subscription gets 481 too, so a made-up To-tag cannot carry it past admission
to the switch.

*Admission strikes* (`Server.admissionStrike`). Each drop is a strike against
its source (strike bans, below), with these choices:

- An enumeration drop is a strike, because `shield.register_ban` counts only
  REGISTERs carrying `Authorization`: a source of bare ones would keep its
  whole rate allowance and start again when its window ends.
- A `register_aor_locked` drop is never a strike: the locked AoR may be a real
  user whose phone keeps retrying, and striking its source would widen the
  lockout from the AoR to that user's whole IP.
- A carrier source and any IP holding a registration binding on any port
  (`Location.HasIP`, `location.go`) are never struck, and a 2xx REGISTER
  carrying a matching credential clears the source's admission strikes.
- Trade-off: a NAT whose devices all hold stale accounts and none is
  registered is banned for `shield.ban` (UDP only over UDP).
- Blind spot: a source under both the short and the long threshold. A longer
  `admission_ban_long` window lowers that floor, but raises false positives (a
  UDP phone with a lost binding sending frequent OPTIONS keep-alives).

One WARN a minute (`dropSummary`) sums admission drops, struck malformed
reads and struck connection setups, with the top source. Reads dropped by the
filter, connections refused at accept and exempt sources are in no count.

**Connection strikes** (`connstrike.go`, §7.1a). A public tls, ws or wss
connection that fails before it can carry SIP never reaches admission, so it
is struck where the edge holds its source. A stream source completed a TCP
handshake, so the ban covers every transport. Exempt: a connection on which
the peer sent nothing, a carrier source, an IP holding a registration
binding, and a local source that named no client, so a same-host proxy is
never struck. A client that fails the handshake because it does not trust the
certificate strikes like any other: an expired or wrong certificate makes
every retrying TLS client strike its IP (`docs/edge.md`, Known limitations).
`slow` and `oversize` closes of an established connection do not strike.

**Malformed-read scan.** sipgo logs a read its parser rejects without the
source, so that record can never be a strike. The read filter therefore runs
its own scan (`Malformed`, `internal/sip/malformed.go`) on each public
UDP datagram and WS/WSS frame that passed the ban and the rate limit, and
strikes the source (`malformedStrike`, `admission.go`) with the exemptions
of an admission strike. A tcp or tls read is never scanned: a chunk of a byte
stream is not a message.

**Structural caps** (`OverLimit`, `internal/sip/structure.go`, which gives
the reason for each number). The read filter bounds a message's bytes, not
its shape: 24 KiB still holds thousands of tiny headers, each parsed again by
the switch. A public message may have 100 header fields, 20 Via, 20 Route and
20 Record-Route entries, and 8 KiB per header. The caps count what sipgo
parsed, which is what FreeSBC forwards: each entry of a list sipgo splits
counts once, and a header's length is measured as sipgo writes it back.

They cover a request on a public socket (`Server.requestOverCap`,
`structcap.go`) and a public party's response to a request forwarded for the
switch (`Server.responseOverCap`), before anything is relayed; the private
socket is never checked. A request over a cap is dropped with no response. A
response is not relayed and the relay loop keeps waiting, so the switch's
transaction ends on its timer. Each drop is a `malformedStrike`
(`admission.go`), which shares the `shield.admission_ban` budget and its
exemptions. One message is not checked: a CANCEL that sipgo matches to an
INVITE transaction is answered by sipgo before any handler, but it is never
forwarded, because FreeSBC builds its own CANCEL.

**Call-path credential check** (`credentialMismatch`, `credentialcheck.go`).
A source admitted as a registration is an account holder; without a check it
could guess other accounts' passwords through the switch's challenge of
INVITE, MESSAGE or SUBSCRIBE, which nothing counts. For those three out of
dialog, every `Authorization` and `Proxy-Authorization` username must
therefore be the digest username of a live binding at that exact transport
and IP:port (`Location.HasDigestUser`); an unparsable or empty username fails
too. Otherwise the edge answers 403 itself and forwards nothing. The refusal
runs before any session slot, rate token or media port is taken. A request
with no credential, a carrier-only source and any in-dialog request are not
checked.

It is a refusal and not a strike on purpose: a binding for another account
needs a 2xx to a REGISTER with that account's credential, which
`register_ban_aor` already bounds; nobody is banned, so a shared NAT pays
nothing; and a forged UDP datagram naming a victim's socket can only be
refused, never ban the victim. The refusal is logged with the offending
username, never a nonce or response.

**Carrier transports** (§6.10). A carrier's resolved address is a carrier
source only on that carrier's own transport; `edge.carrier_sources` is
IP-only on every public transport. A tls carrier's certificate is verified
against the configured host name, and there is no skip-verify key. FreeSBC
dials only addresses it resolved for a carrier of that transport, never a
client's (`requireFlow`), and the sipgo user agent's own TLS config trusts no
root, so a connection sipgo would dial itself cannot succeed.

**The switch is never an open relay** (§6.1). A request from the switch goes
only to a registered client or an `edge.carriers` destination. A carrier
request to the switch always goes to `<node IP>:switch_carrier_port`, never
to the client port, so unauthenticated carrier traffic cannot reach the
switch's authenticated profile.

**Shield.** The read filter charges every read on a public socket (steps 1
and 2), and `guard` runs `Shield.CheckScanner` (`shield.go`) on every parsed
request (the ban re-check and step 3). The private socket bypasses the
shield. In order:

1. A banned source is dropped.
2. **Rate limit**: `shield.rate_limit`, or `shield.carrier_rate_limit` for a
   carrier source, charged per datagram or frame. Each source (IPv4 address
   or IPv6 /64) has one token bucket per transport class (`rateKey`,
   `ratelimit.go`): udp, and the stream transports together. A datagram
   source is forgeable and a stream source has completed a handshake, so a
   forged datagram flood naming a victim's IP cannot drain the bucket its
   connection is charged to.

   When the IP bucket is empty, a **vouched socket** is charged to a second
   bucket of its own, with the same rate: a live registration binding at
   exactly that transport and IP:port (`Location.HasSource`), or exactly a
   resolved `edge.carriers` address on that transport
   (`carrierSnapshot.isAddress`, `carrierdns.go`). A proven socket thus keeps
   its rate during a flood that names its IP, each phone behind one NAT has
   its own floor, and a registered abuser is bounded by twice the rate. A
   limit without `per_ip` is one global bucket with neither split nor floor.
   At 65536 buckets (`bucketCap`) the least recently used is evicted and
   restarts full: a lenient reset, never a lockout.

   Not protected: a forger that names the exact socket of a vouched source
   shares that socket's floor; and a source with no live binding (a first
   REGISTER, an expired binding, a NAT rebinding to a new port) or an IP-only
   `edge.carrier_sources` entry over UDP can still be starved by a forged
   flood of its IP.
3. A **scanner User-Agent** (`scannerSignatures`, `scanner.go`) is dropped,
   but only after the rate limiter, because the User-Agent is a
   client-controlled "ban me" signal that must not skip it. A carrier source
   is exempt, so a forged User-Agent cannot get a carrier banned. For any
   other source, what else happens depends on the transport:
   - **tcp, tls, ws, wss**: the source is banned for `shield.ban`. A
     handshake proved its address.
   - **udp**: only the exact source socket (IP:port) is banned, in a separate
     table, for at most **1 minute** (`socketBanMax`, `shield.go`). One forged
     datagram therefore cannot lock out a victim's IP, and a forged flood that
     fills the socket table cannot stop real scanners' IPs from being banned.
   - **unknown transport, or no port**: drop only.

**Bans** live in three in-memory tables, each capped at 65536 entries
(`banCap`, `banlist.go`): `bans` (a source on every transport), `udpBans` (a
source on UDP only) and `socketBans` (one UDP IP:port). A re-ban extends an
existing ban to the later of the two expiries and never shortens it. A
carrier source is never blocked by a ban hit (`BannedFrom`), so a carrier
address inside a banned /64 stays reachable. A ban also closes the banned
source's stream connection: `guard` closes the one the banning request came
on, and the read filter closes any other on its next read, so an idle one
stays open until it next sends.

**Strike bans** (`Shield.Strike` and `Shield.StrikeOn`, `offenders.go`). A
source whose failures pass a reason's threshold is banned for `shield.ban`:

| Class | Keys | Strikes |
|---|---|---|
| `register` | `shield.register_ban`, `shield.register_ban_long` | failed REGISTER credential attempts (§7.4); also counted per AoR (`Shield.StrikeAOR`), which locks the AoR instead of banning |
| `admission`, `malformed`, `connection` | `shield.admission_ban`, `shield.admission_ban_long` (one shared budget) | admission drops; malformed reads and structural-cap drops; failed connection setups |

- Each source has two fixed windows, a short and a long one, from their own
  first strike; passing either threshold bans. The long one catches a source
  that stays under the threshold of every short window. At most 16384 sources
  are tracked (`offenderCap`), so a flood of sources only forgets the oldest.
- An `admission` or `malformed` strike from UDP counts apart (`_udp`) and bans
  in `udpBans`, so the source's stream connections keep working; one from a
  stream transport bans everywhere. The counts never add, and a narrower ban
  never replaces a wider one. The separate table also keeps a forged UDP flood
  from filling the all-transport table.
- **Strikes on a forgeable transport are the caller's to make safe.** The
  REGISTER guard counts only an attempt whose nonce FreeSBC relayed to that
  source, so a forged datagram can neither ban a victim nor push forged
  addresses into the ban table. The admission strike has no such proof (a
  dropped request is by definition unanswered), which is why it only ever
  bans on UDP. A sustained forged flood naming an unregistered, non-carrier
  address can still silence it, and for IPv6 its whole /64, on UDP for
  `shield.ban`, never on a stream transport.

**An IPv6 ban covers the /64** (`bucketKey`), as strike counts, rate buckets
and connection caps do. Keyed by /128, a /64 rotating addresses would get a
request through per new address and could fill `banCap` alone, after which new
bans fail open. Trade-off: any other host in the same /64, a registered
client included, is blocked too.

**Every shield denial is a silent drop**, so a scanner never gets
confirmation that the SBC exists. Only `shield.max_sessions` and
`shield.invite_rate_limit` answer, with 503 to an already admitted peer.

**Size limits.** Reads are capped at 24 KiB; SDP at 16 KiB, 16 media sections,
256 attributes per level and 128 payload types; REGISTER AoR user parts at 128
characters and hosts at 255, with a character allowlist that excludes CR/LF;
`fsbc` tokens at 64 characters. ICE tokens are sanitised to the ice-char set.
The call caps are in §7.1, the binding caps in §7.4.

**Admin.** One bcrypt-checked login (cost ≥ 10, enforced at config load)
covers the WebUI, `/metrics` and every `/api/*` route (§13.4). A session
cookie serves browsers; Basic Auth stays because Prometheus and curl cannot
use a form. A form that sent `Authorization` from script is not an option:
script would have to hold the password. A non-loopback `admin.listen` is a
**hard validation error** unless `admin.allow_remote: true`, which in turn
requires the top-level `tls` and serves HTTPS.

*Host check* (`guardMW`, `hostPolicy`, `guard.go`), before any auth work: a
`Host` that is not accepted gets **421 Misdirected Request**. That closes DNS
rebinding independent of the auth scheme: a rebound page still carries its
own host name. Accepted, with the listen port: the `admin.listen` IP; on a
loopback listen also `localhost`, `127.0.0.1` and `[::1]`; and each
`admin.allowed_hosts` entry. The port may be missing only when it is the
scheme's default. On a wildcard `admin.listen` any **IP-literal** `Host` is
accepted, since rebinding needs a name, and names still need `allowed_hosts`.

*Origin check* (`guardMW`), on every method except GET, HEAD and OPTIONS,
before auth: `Origin` must equal `<scheme>://<request Host>`; with no
`Origin`, `Sec-Fetch-Site: same-origin` is accepted; anything else gets
**403**. It is the CSRF defence, with `SameSite=Strict`. Browsers always send
`Origin` on a same-origin `POST`; a script calling `POST /api/config/validate`
or changing `/api/drain` must send a matching one.

*Control socket* (§13.8): mode 0600, no password or token. The kernel's peer
credential authorizes uid 0 and the process's own uid only.

**Transport security.** TLS 1.2 or later on every TLS surface; no listener
asks for a client certificate.

**Media** (§8.4, §8.6, §8.7).

- SRTP/SRTCP replay protection is explicitly enabled (windows 64/128): a
  replayed or tampered packet is dropped and the call stays up.
- Latching is fail-closed in strict mode. On a loose leg an intruder that
  latched first is displaced by the endpoint's first packet from an address
  signalling vouches for.
- Media ports start at a random pair and released pairs are quarantined, so a
  call's ports do not predict the next call's (§8.2).
- The silence watchdog counts a packet as life **only after** it is proven
  genuine.
- The browser's certificate is checked against the signalled `a=fingerprint`
  **inside the DTLS handshake**, so a mismatched peer gets no SRTP keys and no
  media; the relay additionally refuses any leg not marked verified. The check
  does not pin the ICE-selected address: §8.7 covers how a party that holds the
  ICE pwd or observes the browser's checks can deny the browser its media,
  without reading or injecting any.
- The RFC 7983 demultiplexer drops everything that is not DTLS or SRTP, so a
  hostile datagram cannot tear down a live media path.
- Keys are never copied across legs. SDES keys come from `crypto/rand` and are
  never logged: the edge log handler (`internal/edge/redact.go`) and the sipgo
  logger rewrite `inline:<key>`, and `media.SDESKey` prints only its suite.

**Topology hiding** (§6.6, §8.8) covers every public leg. SDP bodies are
constructed, never derived, so neither side is given the other's address. A
digest realm and the Call-ID are the switch's own text and pass through
unchanged (`docs/edge.md`).

**Credential handling.** The edge relays REGISTER and its digest verbatim, for
clients and carrier registrations alike, holds no credential, and never logs
an Authorization header, a nonce or a password. `${ENV}` references are
expanded only in memory. Parse errors cannot echo a secret because expansion
runs after the unmarshal, and validation errors are redacted back to the
`${ENV}` text.

### 14.2 Deployment assumptions (not all enforced by the code)

- **A same-host proxy names its clients.** A ws/wss connection from a local
  address has its `X-Forwarded-For` trusted (§7.1a), so any process on the
  host that can reach the `ws` port can name an arbitrary client address and
  charge strikes to it. The `ws` port must not be reachable from outside the
  host, and a proxy on another host shares one source for every per-source
  limit (docs/edge.md).
- **In the single-IP layout the switch is identified by its source IP.** A
  forged switch source reaching the shared udp socket takes the trusted path
  and skips the shield, and FreeSBC does not defend against this; ingress
  filtering is out of scope. The private-plane media ports are on the
  forwarded range too, latched strictly on the switch's signalled IP.
- **The private socket is trusted**: no shield, no rate limit. It must not be
  reachable from anywhere but the switch, because a host that can put a
  datagram on it from a switch IP is the switch as far as the proxy can tell.
  On Linux a BPF ingress filter drops datagrams that came in on another
  interface (`privateSocketFilter`, §7.1). Off Linux the filter is a no-op,
  and strict `rp_filter`-style host settings, or a firewall rule dropping
  traffic to `private.ip` that did not enter on the private interface, remain
  the mitigation.
- **Carrier identity is the source address, with no SIP challenge.** Over UDP
  the source is forgeable, so a forged datagram from a carrier's address can
  place an INVITE the switch's carrier profile accepts. Mitigate upstream (an
  ACL plus strict uRPF, RFC 3704, in front of public UDP) and on the switch
  (route carrier calls only to inbound dialplans; never trust FreeSBC's
  private IP on the client port, docs/edge.md). The code enforces none of
  this.
- **The HEP mirror carries what topology hiding removes**: the switch
  addresses, its Via and Contact, and the `fsbc=` tokens. HOMER 11 does not
  authenticate HEP senders, so put the collector on the private network or use
  `hep.transport: tls` with mutual TLS. Without `hep.redact_auth`, REGISTER
  digests and nonces are shipped (`docs/homer.md`).
- **Carrier sources follow DNS.** There is no DNSSEC and no pinning, so whoever
  controls a carrier name's answer can add a carrier source and redirect the
  carrier's calls to any public address the clamp allows (§6.4).
- **The carrier registration token is deterministic and not secret**
  (`carrierToken`, `carrierreg.go`): a party who can guess the switch node name
  and the switch's Contact can compute it. It reveals the switch's original
  Contact, via the restored Request-URI of a call placed with it, and only
  carrier sources can place one.
- **The switch is trusted** for all call logic, the registration database,
  carrier accounts and failover, and for preserving the `fsbc=` Contact
  parameter into inbound Request-URIs. The opt-in interop test exists to assert
  that sofia does preserve it.
- **`GET /api/config/raw` returns the config file verbatim** to an
  authenticated caller, deliberately. The mitigation is `${ENV}` references,
  authentication, and a private bind (or admin TLS).
- **A local user who can write the config file controls the SBC.** Its
  permissions are not checked.
- The media plane has **no application-layer rate limiting**; its security is
  latch semantics plus SRTP authentication. A call still reflects the switch's
  stream, one packet per packet, at the address the peer is allowed to name
  (§8.4), until the silence watchdog fires.
- A stream connection with a live registration binding, a routed dialog or a
  carrier source is never closed for being idle (§7.1a), so a registered client
  that goes silent keeps a descriptor and a goroutine until its binding expires
  or the connection fails. The per-source cap (256) is shared by everything
  behind one NAT address.
- There is **no operator unban**: a ban lapses only on expiry or with a
  restart.
- Strict-mode latch arming compares the **source IP only**; there is no SSRC
  or payload-type validation.

---

## 15. Failure handling, cleanup and state convergence

### 15.1 Cleanup triggers per entity

| Entity | Cleanup trigger(s) | Bound |
|---|---|---|
| Edge dialog + media session + ports | a tag-matched BYE the far end accepted; the media watchdog or an established browser leg's ICE Failed (then BYE to both ends, `Server.byeBothEnds`, `indialog.go`); a missing ACK; `dialog.endUnlessUp` on a failed INVITE; at shutdown `Server.byeOnShutdown`, then `dialogTable.closeAll` | early dialogs `inviteTimeout`; confirmed ones `rtpSilenceTimeout`, or ICE Disconnected + Failed (35 s) for a browser leg |
| Edge in-flight attempt | `untrack` on handler return, or `cancelSeries` on CANCEL / backstop | the series context |
| Client binding | un-REGISTER, a granted lifetime of zero, stream connection close, expiry | the registrar's granted lifetime |
| Subscription record | a terminated NOTIFY, a 481, a non-2xx final to the first SUBSCRIBE, removal of its registration binding, expiry, shutdown | 32 per binding, 20000 in all (503 beyond); granted `Expires` + 32 s |
| Carrier registration | a 2xx to the switch's `Expires: 0` REGISTER, expiry | the expiry the carrier granted |
| Switch node cooldown | any final response, or lazy expiry | `switchCooldown` (30 s) |
| Switch node REGISTER breaker | any response; open for 30 s, 1 m, then 5 m after 3 consecutive unanswered attempts, one half-open probe at a time | `registerBreakerThreshold`, `registerBreakerBackoff` (`cooldown.go`) |
| Carrier DNS entry | refreshed when its cache window passes; a failed refresh keeps the last good set | 300 s, or 10 s after a failure |
| WebRTC leg | `WebRTCSession.Close`, establishment failure, fingerprint mismatch, an established leg's ICE Failed | the establishment deadline (30 s), or 35 s on an established leg |
| Shield ban | lazy expiry on lookup, the prune tick, process exit | `shield.ban`; a UDP socket ban at most 1 min |
| Rate-limit bucket | prune once idle for its own refill interval; LRU eviction at 65536 | the bucket's interval (1 s for `N/s`, 1 min for `N/m`, 1 h for `N/h`) |
| Enumeration-limiter entry | LRU eviction at 4096 sources; its window restarts on the next rejection | `enumWindow` (10 min) |

### 15.2 Timeouts, in one place

Rows marked (config) are config keys; every other timer is a code constant.

| Timeout | Value | Scope |
|---|---|---|
| `rtpSilenceTimeout` (`edge.go`) | 5 min | media silence on a confirmed call (§8.5) |
| `mediaWatchWait` (`mediawatch.go`) | 10 s | a public leg that should be sending and has sent nothing is reported (§7.7) |
| `switchCooldown` (`edge.go`) | 30 s | a switch node that answered nothing is tried last (§7.6) |
| `switchRetireGrace` (`switchreload.go`) | 5 min | the least time a switch node a reload removed stays retiring (§7.6) |
| `ack2xxDrainWait` (`edge.go`) | 8 s | how long `drainAcks` reads an INVITE server transaction's ACKs after a 2xx final (§7.8); a non-2xx keeps it to the transaction's end |
| `udpSIPReadBuffer` / `udpSIPWriteBuffer` (`sockbuf.go`) | 8 MiB / 1 MiB | requested kernel buffers of each UDP SIP socket (§4.3); capped by the host's sysctl |
| `udpServingTimeout` (`edge.go`) | 5 s | startup: every UDP listener pooled by sipgo before `ready` closes (§4.3) |
| `streamHandshakeTimeout` (`stream.go`) | 10 s | a new connection's TLS handshake and HTTP upgrade request, and the dial plus handshake of a connection FreeSBC opens to a tcp/tls carrier |
| `streamIdleTimeout` | 60 s | a stream connection silent this long and in no use (no binding, dialog or carrier source) is closed |
| `streamMessageTimeout` | 15 s from the message's first byte | one SIP message or WebSocket frame must arrive complete (slow-loris guard) |
| `streamWriteTimeout` | 10 s | one write to a stream client |
| `wsPingInterval` / `wsPongTimeout` (`stream.go`) | 30 s / 10 s | a ws/wss connection is pinged and closed when no pong follows, whatever it carries |
| `streamMaxConnsPerIP` / `streamMaxConns` / `streamMaxCarrierConns` | 256 / 10000 / 1024 | open stream connections per source (an IPv6 /64), in all for public sources, and in all to and from carriers, which do not count against the 10000 |
| `registerTimeout` (`edge/register.go`) | 32 s | one whole REGISTER series, client or carrier |
| `ackTimeout` (`edge.go`) | 32 s (Timer H) | the wait for the ACK of a 2xx, and for an answer owed in it; then the call is ended with a BYE to both sides (§7.7, §7.9a) |
| `sessionCapRetryAfter` (`invite.go`) | 5 s | `Retry-After` of a 503 for a full session cap |
| `drainRetryAfter` (`invite.go`) | 30 s | `Retry-After` of a 503 refused because the edge is draining or shutting down |
| `shutdownByeWait` (`edge.go`) | 2 s | shutdown: the wait for the BYEs before the listeners close (§4.5) |
| `capWarnEvery` | 10 s per reason (`invite.go`) | spacing of the session-cap / invite-rate WARN lines |
| `inviteTimeout` (`invite.go`) | 5 min | one whole call setup (client, carrier and switch-originated paths, and re-INVITE) |
| `cancelDrain` (`invite_leg.go`) | 300 ms | inline wait for the far end's final response after a CANCEL |
| `cancelLinger` (`invite_leg.go`) | 32 s | how long a cancelled INVITE's client transaction is kept in the background to match a late final (at most `maxCancelLingers`, 4096) |
| CANCEL / `ackThenBye` BYE / BYE after media end | 5 s each | one transaction |
| INVITE client transaction after a 2xx | Timer M, 64·T1 (32 s; sipgo) | relaying 2xx retransmissions (`Server.watch2xx`, `invite_leg.go`) |
| in-dialog requests, SUBSCRIBE, out-of-dialog MESSAGE and carrier OPTIONS | 32 s | one forward |
| `subExpiryMargin` (`subscribe.go`) | 32 s | how long a subscription record outlives its granted expiry; a pending record lives twice that |
| `subDefaultExpires` (`subscribe.go`) | 1 h | the lifetime assumed when neither the 2xx nor the SUBSCRIBE carries `Expires` |
| `subCapRetryAfter` (`subscribe.go`) | 30 s | `Retry-After` of a 503 for a full subscription table |
| `subCapWarnEvery` (`subscribe.go`) | 30 s per cap | spacing of the subscription-cap WARN lines |
| carrier DNS cache | 300 s (`carrierDNSTTL`, `carrierdns.go`) | a good SRV/A/AAAA answer |
| carrier DNS negative cache | 10 s (`carrierDNSNegTTL`, `carrierdns.go`) | a failed or empty lookup; the directory checks for expired entries every 5 s |
| carrier DNS lookup | 3 s (`carrierLookupTimeout`, `carrierdns.go`) | one DNS query |
| `tlsCheckInterval` (`tlsholder.go`) | 10 min | periodic reload check of the top-level `tls.cert` and `tls.key` files (§12.5) |
| `healthInterval` (`admin/health.go`) | 5 s | the admin health tracker's own evaluation tick (§13.6) |
| `ackMissWindow` (`app/health.go`) | 10 min | 3 misses in it raise `ack_missed:<plane>` |
| `ackMissWarnEvery` (`ack.go`) | 1 min per plane | spacing of the missed-ACK WARN lines |
| `banCapQuiet` (`app/health.go`) | 60 s | how long `BanAddsRejected` must stand still before `shield_ban_cap` clears |
| `shield.ban` | 1 h (config); a UDP socket ban at most 1 min (`socketBanMax`) | a scanner ban, a `register_ban` ban and an `admission_ban` ban |
| shield prune tick `Shield.pruneLoop` (`shield.go`) | 1 min | expired bans, idle rate-limit buckets, offender and AoR entries whose windows and lock have ended |
| edge prune tick | 30 s (`Server.Run`, `edge.go`) | expired bindings, carrier registrations and subscription records (memory only; lookups already hide them), and retiring switch nodes |
| `enumWindow` | 10 min, from a source's first counted rejection | the REGISTER enumeration limit (§7.4) |
| `shield.register_ban` / `shield.register_ban_aor` window | 10 min (config), from the first strike | failed REGISTER credentials per source and per AoR (§7.4); an AoR lock lasts `shield.ban` |
| `shield.admission_ban` window | 5 min (config), from the first strike | the admission strike budget (§14.1) |
| `shield.register_ban_long` / `shield.register_ban_aor_long` / `shield.admission_ban_long` window | 1 h (config), from the first strike | the long stage of each |
| `regNonceTTL` | 15 min (`regguard.go`) | how long a challenge nonce relayed to a source keeps its attempts countable |
| `regReplayWindow` | 40 s (`regguard.go`) | how long a UDP credential retry on the challenged branch counts as a replay sipgo absorbs |
| `media.LearnDelay` (`media/session.go`) | 3 s | a loose latch keeps sending to a plausible SDP address before switching to another learned port (§8.4) |
| `media.LatchFallback` (`media/session.go`) | 1 s | a latched source silent this long yields to a vouched source of equal or lower rank (§8.4) |
| `media.LatchProbationIdle` (`media/session.go`) | 2 s | an unvouched source's probation run (`LatchProbation`, 3 packets) restarts after this much silence (§8.4) |
| `media.PortQuarantine` (`media/portpool.go`) | 2 s | a pair released at a session's end is passed over by allocations while another pair is free (§8.2) |
| WebRTC establishment | 30 s (`WebRTCLeg.Start`, `webrtcleg.go`) | ICE **and** DTLS together |
| `iceDisconnectedTimeout` / `iceFailedTimeout` (`webrtcleg.go`) | 10 s / 25 s | 35 s from the last answered check to Failed; `Disconnected` ends nothing, `Failed` on an established leg ends the call (`reason=ice_failed`) |
| config reload debounce `reloadDebounce` (`reload.go`) | 200 ms | fsnotify coalescing |
| admin read-header / read / write / idle | 5 / 30 / 30 / 30 s | HTTP, on both doors |
| `adminShutdownTimeout` (`controlsocket.go`) | 5 s | in-flight HTTP requests at shutdown, on both doors |
| `controlProbeTimeout` (`controlsocket.go`) | 500 ms | liveness dial when checking whether an existing control socket file is stale |
| `controlClientTimeout` (`controlclient.go`) | 5 s | default per-request timeout in `ControlClient` (`DialControl`) |
| `runtimePoll` (`app/runtimectl.go`) | 200 ms | how often `--wait` of `status` and `drain on`, and `--apply`, ask again, and `reload` tries to reach a process again |
| admin auth-failure window | 1 min | 10 failures per source |
| admin verified-credential memory | 1 h after last use | at most 16 entries |
| `sessionIdleTimeout` (`admin/session.go`) | 30 min after the last request | an admin session cookie (§13.4) |
| `sessionMaxAge` (`admin/session.go`) | 12 h after login | an admin session, whatever its activity |
| `sessionMax` (`admin/session.go`) | 8 live sessions | a login past the cap evicts the oldest |

### 15.3 Component fatal errors

A fatal error from the edge server or the admin server ends the process with
exit code 1 (§4.2). The config watcher is **never** fatal: a dead one is
logged and shows only as `"watching": false` in `reload` of `/api/status`, and
reload stays off for the rest of the process: `freesbc reload` answers
`not_in_sync`. Panics are contained by the
umbrellas in §11.5.

### 15.4 Specific convergence cases

**Full binding table.** The registration still succeeded upstream, so the
client believes it is registered and refreshes normally while inbound calls
404.

**An answered call that cannot be anchored.** The edge completes the SIP
dialog and immediately tears it down with `Server.ackThenBye`
(`invite_leg.go`), then answers the near side 488.

---

## 16. Non-goals and unsupported behaviour

**Media**

- **No transcoding.** No codec conversion, no repacketization, no `a=ptime`
  emission, no payload-type rewriting. An answer that renumbers a codec is
  rejected rather than bridged.
- **SDES is opt-in and TLS-only by default** (§8.6). There is no automatic
  retry after a 488 to our `RTP/SAVP` offer, and no rtcp-mux on an SDES leg.
- **No video.** Every non-audio section is declined at port 0.
- **No TURN, no full ICE.** ICE-lite with exactly one host candidate.
- **No DTLS re-keying and no ICE restart.** Keys are derived once per leg; a
  renegotiating browser has its DTLS records absorbed, not applied.
- **No rtcp-mux on the plain relay path.** Only the WebRTC leg muxes.
- **A call to a browser needs `edge.listen.ws` or `wss`** (§8.9); without
  WebRTC it is refused 488.
- **No RTCP accounting.** RTCP is relayed but never inspected or rewritten, and
  no metric counts it.
- **One media session per call.** A 2xx from a second fork after the call is up
  is ACKed and BYEd rather than relayed.

**Signalling**

- **Not a B2BUA.** Call-ID, tags and CSeq pass through on every path, carrier
  legs included. Topology hiding masks addresses, not dialog identifiers.
- **Masked identity is restored from the dialog record** (§6.6), so an
  in-dialog request that matches no record reaches the switch with
  `public.ip` in From and To.
- **No failover across SRV targets.** A carrier request goes to the first
  resolved address; failover between carriers and gateways belongs to the
  switch.
- **No carrier accounts, routing, line selection or number transformation.**
- **PRACK with SDP is only an answer**, to an offer in a reliable 18x of an
  offerless INVITE; any other is **488** (§7.9a).
- **No session-timer handling.** The edge never reads or inserts
  `Session-Expires`; refreshes pass through as re-INVITE or UPDATE.
- **No registrar of its own.**
- **No PUBLISH** (405 to an admitted source), and no REFER on a carrier dialog
  (603). SUBSCRIBE/NOTIFY, REFER and MESSAGE are otherwise proxied (§7.8a), so
  MWI and BLF work end to end when the switch accepts the subscription. The
  edge does not interpret `Refer-To`.
- **No active qualification.** There is no outbound OPTIONS keepalive;
  switch-node health is entirely passive.
- **No TCP or TLS toward the switch.** The private socket is UDP only.
- **No DNS toward the switch.** `edge.switch` entries are literal `IP:port`.
- **No Via-based loop detection** (RFC 3261 §16.3); the only loop protection
  is Max-Forwards plus `stripOwnRoutes`.
- **No `Path` support.** The header is never read, and the client allowlist
  drops it (§6.6).

**Process and operations**

- **No SIGHUP.** A reload is a file event or `freesbc reload` (§4.4).
- **No listener rebinding on reload.** No certificate file is watched: a
  renewed carrier file loads on `freesbc reload` or a carrier edit, a HEP one
  only at startup (§12.5).
- **No hot reload of the admin section**, including its password hash.
- **No persistence and no clustering.** A restart drops every call, dialog,
  binding and ban; the shared state the switch pool depends on lives outside
  FreeSBC.
- **No CDR, and no call kill**: no admin route ends a call.
- **No end-to-end IPv6 coverage.** Address handling is family-agnostic and
  unit-tested, but there is no end-to-end IPv6 SIP or media test.

---

## 17. Package ownership map

Everything is under `internal/`: the only consumer is `cmd/freesbc`, so no
package carries an API promise. Dependencies run one way (§2).

| Package | Owns | Must not own |
|---|---|---|
| `cmd/freesbc` | argv, subcommands, signal wiring, exit codes, the process logger | anything about SIP, media or config semantics |
| `internal/app` | construction order and lifecycle, the errgroup, the `admin.Deps` wiring, the CLI use cases, the config edit transaction (`editConfig`, `internal/app/configedit.go`) | protocol logic; it never touches a SIP message or an SDP body |
| `internal/config` | the schema, `${ENV}` expansion, defaults, every validation rule, the atomic snapshot store, the fsnotify watcher, the restart-only diff (`RestartOnlyChanges`), the list of keys (`Schema`), the risks of an edit (`EditRisks`) | any knowledge of how the edge uses a value |
| `internal/sip` | reusable SIP primitives: header accessors, transport-source parsing, token generation, expiry parsing, `BuildCancel`/`TeardownRequest`, the read-filter wrapper, the raw scans, the structural caps | policy, workflow, or state |
| `internal/sip/sdp` | the bounded typed parse, codec intersection, and body construction from scratch | copying anything from another leg's body; deciding SDES policy (it parses and builds `a=crypto`, the edge decides); DNS |
| `internal/media` | port pools, latching, the payload-agnostic relay, the silence watchdog, the ICE-lite/DTLS-SRTP browser leg, the per-process DTLS identity, packet/byte counters | SIP, SDP, or any protocol above UDP |
| `internal/hep` | HEPv3 encoding, the bounded queue and single writer goroutine, UDP/TCP/TLS transports with reconnect and backoff | SIP or RTCP knowledge, config, deciding what to mirror (`edge` decides, §7.1b) |
| `internal/shield` | the ban tables, strike counters, rate-limit buckets, scanner signatures | kernel firewall state; deciding what is a strike (the edge does) |
| `internal/edge` | proxy dialogs, the client binding table, the carrier directory and carrier registration table, switch routing and the switch pool, switch-request classification, topology hiding, admission, RFC 3261 §16 forwarding, media anchoring and SDP decisions, the HEP mirror's capture points (`hepmirror.go`) | carrier accounts, routing or credentials; any B2BUA call state |
| `internal/admin` | the HTTP API, authentication and sessions, the control socket and its client, the Prometheus registry and collector, the redacted config view, the embedded WebUI | reading edge state directly: everything arrives through `admin.Deps` closures built in `internal/app` |
| `internal/yamledit` | byte-preserving YAML editing: `Locate`, `Get`, `Apply`, safe scalar quoting, a check of the decoded tree after each edit, typed refusals (`RefusalError`) | FreeSBC config keys, validation, file I/O, locking or CLI flags |
| `internal/doccheck` | test code only: checks the docs' code citations and `examples/prometheus/alerts.yml` | anything the binary links |
