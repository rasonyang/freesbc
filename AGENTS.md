# AGENTS.md

Guidance for coding agents in this repository. It holds boundaries, not procedures: what a change must keep true, what "done" means, and the few facts the code will not tell you. How you get there is your call; the detail lives in docs/ (last section).

FreeSBC is one process and one YAML file: a stateful SIP proxy (not a B2BUA) that makes one SIP switch (FreeSWITCH or Asterisk) on a private LAN safely reachable from the public internet, for registered clients and carriers.

## Boundaries

- **Scope.** A feature is in scope only if (1) only the edge can see or do it (the public wire before rewrite, TLS/WSS/WebRTC termination, NAT and latching, topology hiding, media anchoring, public-side admission, FreeSBC's own state), or (2) the switch cannot do it well from behind the edge. Everything else stays on the switch, and FreeSBC's contribution is a documented switch-side example. Check a proposed feature against this before building it.
- **Topology hiding.** In anything FreeSBC builds or rewrites, a public party, client or carrier, never sees `private.ip`, a switch address or a switch Record-Route (documented limits: docs/edge.md "Known limitations"). The edge builds every SDP body from scratch and never copies the other leg's.
- **Media.** Every stream is anchored on SBC ports: no pass-through, no transcoding. `internal/media` knows nothing about SIP.
- **No open doors.** FreeSBC never dials a client; the only SIP connections it opens are to tcp/tls carriers. It is never an open relay for the switch. A public out-of-dialog request from a source that is neither a live registration nor a carrier source gets no response (except 481 to a CANCEL or an in-dialog method such as BYE or REFER naming no dialog). The switch is the registrar: REGISTER and its digest pass through verbatim, and FreeSBC holds no SIP credentials.
- **Trust.** Whether a message comes from the switch is decided by the local socket it arrived on, never by its source address; the one exception is the single-IP layout (docs/edge.md "Single-IP host behind a 1:1 NAT"). Carrier and registration identity is by source address and never grants switch trust. No `X-FreeSBC-*` header from outside is believed or forwarded. Shield denials are silent drops, except `shield.max_sessions` and `shield.invite_rate_limit`, which answer 503; carrier sources are never banned. The local control socket serves only redacted read-only views, `/api/drain` and `/api/reload` (which takes nothing from the request), and only to uid 0 and the process's own uid.
- **WebUI.** Strings from the API are set through `textContent`, never parsed as HTML (docs/admin-ui.md).
- **sipgo.** Pinned at v1.6.0; docs/design.md §2.1 "sipgo workarounds" lists what an upgrade must re-check and the contract tests that guard some of it. A transport read filter never returns an error, because sipgo treats that as fatal to the read loop; it rejects with `nil, nil`.
- **Config.** The running process never writes the config file. CLI commands that edit an existing file go through `editConfig`; `init` only creates a new one. Snapshots are immutable: a unit of work reads `store.Current()` once and passes it down, and the carrier snapshot likewise. `config.Watch` is the only caller of `Store.Replace`. The split between hot and restart-only keys stays identical in `RestartOnlyChanges`, docs/design.md §4.4 and docs/config.md "Reload classes".
- **Imports run one way.** `cmd/freesbc -> {app, config, docs}` (`docs` only embeds the pages, and nothing else imports it), `app -> {edge, admin, config, hep, yamledit}`. `edge` imports only `config`, `hep`, `media`, `shield`, `sip` and `sip/sdp`; `config`, `media`, `sip`, `sip/sdp`, `hep` and `yamledit` import nothing from this module; `admin` reads the plane only through `admin.Deps`.

## Done means

- CI passes (`.github/workflows/ci.yml`: gofmt, `go mod tidy -diff`, vet, build, `check` on `freesbc.example.yaml`, `go test -race ./...`, govulncheck, promtool, install). Every `golang:<version>` tag in tracked files, except docs/performance.md, equals go.mod's `go` line.
- A new `Fuzz*` target is added to the matrix in `.github/workflows/soak.yml`.
- docs/design.md and docs/config.md describe the code as implemented, and docs cite code by symbol and file, never by line number. `go test ./internal/doccheck` checks that every cited file and symbol exists (README.md, AGENTS.md, cmd/freesbc/skill/SKILL.md and docs/) and keeps `examples/prometheus/alerts.yml` in step with the metrics.

## Environment facts

- The edge suite is mostly integration tests over real loopback sockets (real sipgo transports and RTP), not mocks, so it is timing-sensitive.
- Tests that bind 127.0.0.2 or 127.0.0.3 skip, not fail, when the address is missing; on macOS add them as `lo0` aliases.
- **Test ports.** Each package owns a band below 32768 (where Linux's ephemeral range starts), so packages run in parallel within one `go test ./...`: app 10000-10099, admin 10100-10199, media 20000-24999, edge SIP 25000-27999, edge media 28000-32399. Keep new test ports in the package's band. Two concurrent runs of one package (two worktrees) still collide.
- `run -c freesbc.example.yaml` exits 1 because the example's addresses are not local; `check` does not test that.
- The FreeSWITCH interop test is opt-in and runs on the FreeSWITCH host (docs/edge.md "Verification against a real FreeSWITCH").

## Where truth lives

- docs/design.md: the code as implemented. §4 lifecycle and reload, §6 carrier path, §7 edge, §8 media, §11 concurrency, §13 observability, §14 security, §15.2 timeouts, §17 package ownership.
- docs/config.md: every key. docs/edge.md: switch-side requirements, non-goals, known limitations. docs/cli.md: the CLI contract. docs/admin-ui.md: WebUI rules. docs/install.md: install and restart.
