---
name: freesbc
description: Operate an installed FreeSBC edge SIP/WebRTC session border controller. Load it when asked to change, reconfigure, restart, upgrade, monitor or troubleshoot a FreeSBC install, add or change a carrier, or work out why a call failed or dropped. It does not cover installing FreeSBC.
---

# Operating FreeSBC

FreeSBC is a stateful SIP proxy that sits between the public internet and one SIP switch (FreeSWITCH or Asterisk) on a private LAN. This skill is for running an install that already exists. The text is embedded in the binary: `freesbc skill` prints the version that matches the installed build. Docs: https://github.com/rasonyang/freesbc/blob/main/docs/ (the repo's `docs/` directory; the doc names below are files in it).

## The config is the product surface

- One YAML file, packaged path `/etc/freesbc/freesbc.yaml` (root:freesbc, mode 0640). Every key is in https://github.com/rasonyang/freesbc/blob/main/docs/config.md. Unknown keys are errors. Do not invent keys; read config.md.
- Always pass `-c`. A positional path is a usage error.
- Check every change before it is applied, in two steps:
  1. `freesbc check -c <file>` parses and validates only.
  2. On the target host, as the service user: `sudo -u freesbc freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml`. It opens the TLS, CA and HEP files the way `run` does, prints certificate expiry, and checks `public.bind` and `private.ip` are local. It binds no configured port, so it is safe next to the running process.
- `${VAR}` values (such as `admin.password_hash`) come from `/etc/freesbc/freesbc.env`: pass `--env-file /etc/freesbc/freesbc.env` to `check` for such a config. It prints no value.
- There is no write API and no SIGHUP, and the watcher (it watches the parent directory) publishes the live file as soon as it is written or replaced, so writing it is itself the action. Stage the change first:
  1. Copy the live file to a candidate that the `freesbc` user can read, edit the candidate, and run both checks on it (`-c <candidate>`).
  2. Show the person the diff and say what applying it does: a `shield.*`, `edge.switch`, `edge.switch_drain`, `edge.switch_carrier_port`, `edge.carriers` or `edge.carrier_sources` change applies as soon as the file is saved; any other key waits for a restart, which ends calls in progress.
  3. Only after they agree, write it to `/etc/freesbc/freesbc.yaml` (owner root:freesbc, mode 0640). For a restart-only change, write it together with the restart they agreed to.
  4. Remove the candidate and any scratch copies. Leave no backup next to the config unless the person asks.

## What a change needs

- `shield.*`, `edge.switch`, `edge.switch_drain`, `edge.switch_carrier_port`, `edge.carriers` and `edge.carrier_sources` are hot: the file watcher validates and applies them when the file is saved. A bad edit leaves the previous config running and logs the error. A changed `edge.switch` moves new requests to the new node list at once (the nodes must share a registration store), calls in progress keep their node, and a removed node is listed as `retiring` in `/api/switch-nodes` until nothing uses it. For switch maintenance, `switch drain IP:PORT --apply` marks a node as draining while it can still place calls; `switch undrain IP:PORT --apply` restores it to the preferred pool. A drained node is still a fallback and keeps its carrier registrations. Reference: the `edge.switch` section of config.md.
- Every other key (`public`, `private`, `rtp`, `tls`, the rest of `edge`, `admin`, `hep`) is read at startup. A save that edits one is still logged as a warning listing the keys, and the running process keeps its old values until restart. The classes are in the "Reload classes" section of config.md.
- A restart ends every call (both ends get a BYE; a call still ringing is dropped) and loses client bindings, carrier registrations, bans and the drain state. Restart sequence for one node: "Restart and upgrade on one node" in https://github.com/rasonyang/freesbc/blob/main/docs/install.md. In short: record the running version, check the config with `--deploy --local-addresses`, drain and wait for the calls to end (`freesbc drain on -c <file> --wait <deadline>`), `systemctl restart freesbc`, verify the version and drain state, make a test call per path. `status`, `reload` and `drain` use the local control socket (root or the service user) and need no `admin:` section. With a floating-IP standby see https://github.com/rasonyang/freesbc/blob/main/docs/two-node.md.
- A drain refuses new carrier calls with 503 (and answers carrier OPTIONS 503) while client calls stay admitted. It is a short outage by design.

## Carriers

- `edge.carriers` maps a name to `host[:port]` (or a mapping with `transport`, `ca_file`, `client_cert`, `client_key`) and is an allowlist: the switch's Request-URI must equal the entry. `edge.carrier_sources` adds inbound IPs or CIDRs. Both are hot: new calls follow a saved change at once, calls in progress keep their carrier, and a removed carrier's address is an ordinary public source from then on. A save fails as a whole, leaving the previous config running, when a carrier does not fit the process as it started (a `udp` carrier needs a udp listener the process started with) or a TLS file does not load. Editing a PEM file alone loads nothing. Reference: the `edge.carriers` section of config.md.
- The switch must use FreeSBC as outbound proxy for each carrier (FreeSWITCH gateway `proxy`, `outbound-proxy`, `register-proxy`; Asterisk `outbound_proxy` with `;lr`) and must not trust FreeSBC's IP on the client port. The normative list is "Switch-side requirements" in https://github.com/rasonyang/freesbc/blob/main/docs/edge.md. Single-IP layout behind a 1:1 NAT: https://github.com/rasonyang/freesbc/blob/main/docs/single-ip-carrier.md. Switch examples are in the repo's `examples/switch/`.
- Carrier accounts, line selection and failover live on the switch, not in FreeSBC.

## Reading a call

- Logs: `journalctl -u freesbc` (`-f` to follow). A confirmed call ends with one `call ended` line carrying `reason` and `terminated_by`; a call that never connected has an `invite failed` line. Start from those, then use the symptom table in https://github.com/rasonyang/freesbc/blob/main/docs/troubleshooting.md.
- Admin interface (the `admin:` section; loopback only unless `admin.allow_remote: true`, which needs the top-level `tls`): a web UI plus `GET /api/status`, `/api/calls`, `/api/health`, `/api/drain` and `/metrics`. Auth is the admin user with the password behind `admin.password_hash`. See https://github.com/rasonyang/freesbc/blob/main/docs/admin-ui.md.
- SIP capture: the optional `hep:` section mirrors signalling to HOMER; see https://github.com/rasonyang/freesbc/blob/main/docs/homer.md. With the person's agreement, `tcpdump -ni any udp port 5060` on the host shows the wire.
- `freesbc version` prints the binary on disk; `freesbc status` prints the running process's version.

## Stop and ask a person

Do not do these on your own. Say what you intend, why, and wait.

- Anything that restarts or stops a service carrying calls, including the drain-and-restart sequence and `systemctl restart freesbc`.
- A firewall, security-group or NAT forwarding change.
- Any change on the switch (FreeSWITCH or Asterisk config, gateways, ACLs, dialplan).
- Any secret: `admin.password_hash`, TLS private keys, carrier credentials. Never ask for one, print one or put one in the conversation, a command line or a log. The person puts them in `/etc/freesbc/freesbc.env` or on disk, and runs `freesbc hash-password` themselves.
- Real calls: placing a test call, or anything that touches live traffic.
- Probing and looking elsewhere: sending any traffic (a SIP probe with a script, `sipsak`, `sipp` or `nc`, a test registration), capturing packets (`tcpdump`, `sngrep`), or reading anything outside FreeSBC's own files and logs (shell history, home directories, other services' configs or data). Diagnose from the log, `check`, the config and the symptom table first. Say what you would run and why; naming the next thing to capture as a recommendation is fine.

Reading config, logs and read-only API output, and running `check`, need no approval.

## Scope

FreeSBC does only what makes one switch on a private LAN safely reachable from the public internet: things only the edge can see or do (the public wire, TLS/WSS/WebRTC termination, NAT, topology hiding, media anchoring, public-side admission, its own state), or things the switch cannot do well from behind it. Anything the switch already does well (per-carrier limits, call duration caps, toll-fraud rules, CDR, line failover) stays on the switch; see "Scope rule" in https://github.com/rasonyang/freesbc/blob/main/docs/edge.md. If a request falls outside it, say so and point at the switch.
