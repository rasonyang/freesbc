# FreeSBC

An open-source SIP/WebRTC edge proxy with the Caddy experience: **one binary, one YAML file, `./freesbc run`.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Go](https://img.shields.io/badge/go-1.27.4-00ADD8.svg)](go.mod)

- **One static Go binary, nothing else to run**: no database, no Redis, no kernel modules, and **no external media process**.
- **Keeps your switch off the public internet**: FreeSBC is the only element with a public address; FreeSWITCH or Asterisk stays on a private LAN and only ever talks to FreeSBC.
- **Phones, browsers and carriers through one public address**: SIP over UDP, TCP and TLS, WebRTC over WS/WSS, and carriers.
- **Built for the open internet**: per-IP rate limits, scanner fingerprinting, REGISTER brute-force and enumeration bans, and silent drops for calls from unregistered sources.
- **Embedded WebUI, REST API and Prometheus metrics** behind a bcrypt-checked admin login.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/webui-dark.png">
  <img alt="FreeSBC WebUI dashboard during a test call load" src="docs/images/webui-light.png" width="720">
</picture>

## Install

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh
```

Linux or macOS, amd64 or arm64. The script installs the latest release in `/usr/local/bin` after checking it against the release's `SHA256SUMS` and, when [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) is installed, that file's Sigstore signature. Run as root on a systemd host, it also prepares the `freesbc` service without starting it.

To read the script before it runs: `curl -fsSLo install.sh https://github.com/rasonyang/freesbc/releases/latest/download/install.sh; less install.sh; sh install.sh`.

Then write a config and run it:

```sh
freesbc init  -c freesbc.yaml    # asks for the switch, detects the addresses
freesbc check -c freesbc.yaml    # validate; errors name the line and key
freesbc check --deploy --local-addresses -c freesbc.yaml   # on the target host: TLS files and addresses
freesbc run   -c freesbc.yaml    # SIGINT/SIGTERM to stop
```

See [`docs/install.md`](docs/install.md) for [signature verification](docs/install.md#integrity), manual download, building from source, the [systemd service](docs/install.md#run-as-a-systemd-service) layout and the full `freesbc init` reference.

> **Read before exposing to the public internet:** [`docs/design.md`](docs/design.md) (topology, security model) and [`docs/edge.md`](docs/edge.md) (switch-side requirements).

## Setup prompt

Paste this into Claude Code, OpenCode or pi on the host that will run FreeSBC:

```text
Install the latest release of FreeSBC on this machine with its install script, following https://github.com/rasonyang/freesbc/releases/latest/download/agent-install.md. Unless a FreeSBC config already exists, ask me where the switch is, which address faces the switch, which faces the internet and whether this host is behind a 1:1 NAT, and show me the public address you find before you use it. Do not start the service, open a firewall port or change the switch until I confirm. When `freesbc check --deploy --local-addresses` passes, register the skill printed by `freesbc skill`, then tell me which ports must be open and what is left to do on the switch.
```

## Performance

Measured on one 4 vCPU / 8 GiB cloud VM running FreeSBC v0.5.0, with the load generator and the switch on separate hosts:

- **5000 concurrent calls with media** at 80% CPU (373 MB RSS); one vCPU passes a commercial SBC's published 1000-call test.
- **3500 CPS** carrier to switch (3250 switch to carrier).
- **8 hour soak** at 3500 concurrent calls: 432,000 calls, 0 failed, no growth.
- **19,000 registrations** held.
- **Under 1 ms** of added latency.

[`docs/performance.md`](docs/performance.md) has the method, all results, sizing and which figures are lower bounds. The harness to repeat the run is in [`test/perf/`](test/perf/README.md).

## How it fits together

```text
  Internet ──> FreeSBC  203.0.113.7   public: SIP/UDP/TCP/TLS, WS/WSS, RTP, WebRTC
                  │
                  │ private LAN/VPN: plain SIP/UDP + RTP
                  │ one fixed socket, 10.77.0.2:5060
                  v
              switch (FreeSWITCH / Asterisk)  10.77.0.10   no public IP, no port forward
                  │
                  └── carriers: the switch sends carrier traffic to FreeSBC as its outbound proxy
```

- **Clients.** The switch is the registrar: REGISTER is forwarded verbatim and FreeSBC holds no credentials. Calls to and from clients are proxied with FreeSBC on the path. Several switches form a pool, hashed per user.
- **Carriers.** The switch owns carrier accounts and failover, and uses FreeSBC as its outbound proxy to carriers listed by IP or DNS name (SRV/A/AAAA). Inbound carrier calls reach the switch's carrier port tagged `X-FreeSBC-Carrier`.
- **Media.** Every stream is anchored on FreeSBC ports, with hardened first-packet latching, a silence watchdog and no transcoding. Browser legs (ICE-Lite, DTLS-SRTP) are relayed to plain RTP.
- **Topology hiding.** FreeSBC builds every SDP itself and hides the switch from every public leg. The Call-ID and the NOTIFY and MESSAGE bodies are still the switch's own text: see the [switch-side requirements](docs/edge.md#switch-side-requirements).
- **Trust.** Only the private socket is trusted and exempt from the shield, so keep it unreachable from anywhere else. Bans live in memory, and FreeSBC touches no kernel firewall state. A single-address host behind a 1:1 NAT can share one UDP socket for both sides, but the switch is then identified by source IP alone and a forged switch source skips the shield: see [Single-IP host behind a 1:1 NAT](docs/edge.md#single-ip-host-behind-a-11-nat).

See [`docs/edge.md`](docs/edge.md) for behaviour, switch-side requirements and limitations, and [`docs/design.md`](docs/design.md) for the design as implemented.

## Admin & WebUI

Add an `admin` block, with a bcrypt hash from `freesbc hash-password`:

```yaml
admin:
  listen: 127.0.0.1:8080
  password_hash: "$2a$10$..."   # freesbc hash-password
```

Then open `http://127.0.0.1:8080/` and sign in as `admin`. The WebUI shows live calls, registrations, bans and health, and has a config validator. Prometheus scrapes `/metrics` on the same address with Basic Auth.

Keep the listener private. A non-loopback `listen` needs `admin.allow_remote: true`, which in turn needs the top-level `tls` and then serves HTTPS.

See [`docs/config.md`](docs/config.md#admin) for endpoints, drain mode, health conditions, the audit log and pprof.

## Documentation

- [`docs/install.md`](docs/install.md): install script, manual download, source build, systemd service, `freesbc init`
- [`docs/agent-install.md`](docs/agent-install.md): the install steps for a coding agent (questions to ask, non-interactive run, verification, what needs a person)
- [`docs/config.md`](docs/config.md): every key, default, validation rule and reload class
- [`docs/edge.md`](docs/edge.md): topology, behaviour, switch-side requirements, scope rule, non-goals, known limitations
- [`docs/single-ip-carrier.md`](docs/single-ip-carrier.md): ordered go-live checklist for one host behind a 1:1 NAT with a carrier (security group, ALG check, first calls, caps)
- [`docs/two-node.md`](docs/two-node.md): two independent FreeSBC nodes for failover and rolling restarts (carriers, switch, clients; FreeSWITCH and Asterisk examples)
- [`docs/homer.md`](docs/homer.md): mirror SIP signaling to a HOMER collector over HEP (setup, what is mirrored, security notes)
- [`docs/performance.md`](docs/performance.md): method, all results, sizing (memory, CPS and `GOMEMLIMIT`), lower bounds
- [`docs/troubleshooting.md`](docs/troubleshooting.md): calls that connect and then drop (`call ended` reasons, lost ACK, RTP silence, session timers)
- [`docs/design.md`](docs/design.md): the design document, what the code does as implemented
- [`examples/switch/`](examples/switch/README.md): verified FreeSWITCH and Asterisk configurations for the reference topology
- [`examples/prometheus/alerts.yml`](examples/prometheus/alerts.yml): Prometheus alert rules for the `/metrics` scrape (see [`docs/config.md`](docs/config.md#alerting))
- [`freesbc.example.yaml`](freesbc.example.yaml): annotated example

## Not in scope

FreeSBC does only what is necessary to make one switch on a private LAN safely reachable from the public internet; anything the switch does well, it does not do ([scope rule](docs/edge.md#scope-rule)).

No transcoding, not a B2BUA, not a registrar, no clustering (for failover, run two independent nodes: [`docs/two-node.md`](docs/two-node.md)), and all state is in memory.

Details: [non-goals](docs/edge.md#non-goals) and [known limitations](docs/edge.md#known-limitations).

## Development

```sh
go vet ./...
go test ./... -race
```

The edge suite runs entirely on `127.0.0.1` and passes on macOS and Linux. See [`CLAUDE.md`](CLAUDE.md) for per-package test ports and the opt-in FreeSWITCH interop test, and [`docs/design.md` §17](docs/design.md#17-package-ownership-map) for the package layout and what each package owns.

## License

Apache License 2.0. See [LICENSE](LICENSE).
