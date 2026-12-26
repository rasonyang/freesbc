---
name: freesbc
description: Operate an installed FreeSBC SIP/WebRTC session border controller. Load it when asked to change, restart, upgrade, monitor or troubleshoot a FreeSBC install, add or change a carrier, or work out why a call failed or dropped. It does not cover installing FreeSBC.
---

# Operating FreeSBC

FreeSBC is a SIP proxy between the internet and one switch (FreeSWITCH or Asterisk) on a private LAN. `freesbc skill` prints this for the installed build. Docs: https://github.com/rasonyang/freesbc/blob/main/docs/ (`cli.md`: commands and flags; `config.md`: every key).

Scope: what the switch does well (carrier accounts, per-carrier limits, duration caps, toll-fraud rules, CDR, line failover) stays on the switch ("Scope rule" in `edge.md`): say so.

## Rules

- Change the config only with `freesbc config`, `carrier` and `switch`. Never write, copy, move or restore the YAML file. The running process loads what they write. `freesbc run` is the service: never run it by hand. If the service is stopped, ask the person, then `systemctl start freesbc`.
- Always pass `-c` (packaged: `/etc/freesbc/freesbc.yaml`) and `--json`. Run as root; `diag`, `status`, `reload`, `drain`, `calls`, `registrations` and `bans` also work as the `freesbc` user. After `sudo`, give the full path (`/usr/local/bin/freesbc`).
- If the config uses `${VAR}` (error `env_undefined`), add `--env-file /etc/freesbc/freesbc.env` to `diag`, `check`, `config`, `carrier` and `switch`. Never open that file.
- The switch's firewall must admit FreeSBC's IP (`private.ip`) and no other source on every SIP port, phones' included ("Switch-side requirements" in `edge.md`). Admitted is not trusted: no ACL may trust that IP on a port phones or browsers use, or their calls, also from it, bypass digest authentication. A carrier-only port (`edge.switch_carrier_port`, or `edge.switch` if only carriers can connect) may skip authentication. Asterisk's `identify` ignores ports: if phones or browsers connect, never match that IP, not even for a carrier port; have no `[anonymous]` or `[anonymous@DOMAIN]` endpoint; point no `identify` with `match_request_uri` at an endpoint without `auth=` (a carrier's). Give each such endpoint `identify_by=header`: `username` (in the default) and `auth_username` let a caller in by sending the endpoint's name. Match `X-FreeSBC-Carrier`, with `header` first in `endpoint_identifier_order` and no `ip` or `anonymous` in it (`header,username,auth_username`). The order alone is not safe: methods left out still run.
- Read the config with `config get KEY`, `carrier list`, `carrier get NAME`, `carrier source list` and `switch list`. Ask the running process:

```sh
freesbc status -c /etc/freesbc/freesbc.yaml --json
freesbc reload -c /etc/freesbc/freesbc.yaml --json   # loads the file and carrier certificates again. Loaded is not live: read restart_required
freesbc calls -c /etc/freesbc/freesbc.yaml --json --limit 100000 | jq -ac 'if .ok then [.result.items[] | select(.from == "carrier:NAME" or .to == "carrier:NAME")] | {total: length, longest: .[:20]} else . end'   # one carrier. registrations, bans: 20 entries without --limit, read truncated
```

**When something is wrong, run `freesbc diag -c /etc/freesbc/freesbc.yaml --json` first**: read `result.findings`, then `config` and `runtime`. For a failed or dropped call read `journalctl -u freesbc`: a confirmed call ends with `call ended` (`reason`, `terminated_by`), one that never connected has `invite failed`. Then the symptom table in `troubleshooting.md`.

## Change

1. Read the current value (`config get`, `carrier get NAME`, `switch list`), so you can undo.
2. Run the command with `--dry-run`. Show the person `result.diff`, `result.reload.class` and `warnings`. Wait for a yes.
3. Go by `class`, never guess it. `hot`: live once written; run it with `--apply` instead of `--dry-run`. `restart`: write it only during a restart the person agreed to (see Restart): any later restart applies it. `unknown`: the file was already invalid; tell the person.

Change commands: `config set KEY=VALUE` and `config unset KEY`; `carrier add`, `update` or `delete NAME`, and `carrier source add` or `delete PREFIX`; `switch add` or `delete IP:PORT`, `switch drain` or `undrain IP:PORT` (maintenance; the node's running calls go on: it is free for work after at least one registration interval, and once the person confirms that the switch has no calls left; "Multiple switches" in `edge.md`), and `switch update` (swap nodes, `--carrier-port`). A renewed or missing carrier `ca_file` or client pair needs no config change: once in place, `reload` loads it (`--apply` does not).

## Exit codes

| Exit | `errors[].code` | Next step |
|---|---|---|
| 0 | none | Done, or nothing to change. |
| 1 | `read_failed`, `yaml_syntax`, `unknown_key`, `env_undefined`, `env_malformed`, `invalid_config`, `unsupported_yaml`, `write_failed`, `file_exists`, `check_failed`, `failed` | Read `errors` and fix the input. `unsupported_yaml`: give the person the error and stop. |
| 2 | `usage` | Fix the command line. |
| 3 | `already_exists`, `not_found`, `file_changed`, `lock_timeout` | `already_exists`: read the entry; change it (`carrier update`) only if the person wants it. `not_found`: check the name. Otherwise start again at `--dry-run`. |
| 4 | `risk`, `apply_needs_restart` | Nothing was written. `risk`: tell the person; only if they agree, add `--confirm-risk` with the code in `errors[].confirm`. `apply_needs_restart`: see Restart. |
| 5 | `not_running`, `no_response`, `permission_denied`, `instance_mismatch` | No process answered for this file; nothing was written. Run as root, check `-c`, or tell the person it is not running. |
| 6 | `reload_failed`, `not_in_sync`, `wait_timeout` | The process has not confirmed it. After a change, read below. |

Exit 6 after a change with `result.written` true: the file HAS changed and nothing rolls it back. Go by `errors[0].code`. `not_in_sync`: run `freesbc reload` first. Exit 0: do not undo; read `restart_required`. `not_in_sync` again, or exit 5: tell the person; to take it back, undo without `--apply`. `reload_failed`, from the change or that `reload`: tell the person the key the other `errors[]` name. Another carrier's certificate file: do not undo (the change may be live); they fix it, you `reload`. Else `reload` if they fix a cause outside the YAML, or undo with a command and `--apply` (`carrier delete` after `carrier add`; `config set` the old value). An undo that exits 4 or 5 wrote nothing: run it without `--apply`, then `reload`.

## Worked examples

```sh
# add a carrier. --host: the host:port the switch puts in the Request-URI, byte for byte
freesbc carrier add acme --host 198.51.100.20:5060 -c /etc/freesbc/freesbc.yaml --dry-run --json
# show the diff, class and warnings; go on after a yes, if class is hot
freesbc carrier add acme --host 198.51.100.20:5060 -c /etc/freesbc/freesbc.yaml --apply --json
# tighten shield.rate_limit; without per_ip all sources share one limit
freesbc config get shield.rate_limit -c /etc/freesbc/freesbc.yaml --json
freesbc config set 'shield.rate_limit=10/s per_ip' -c /etc/freesbc/freesbc.yaml --dry-run --json   # as above: show, wait for a yes, --apply
```

Exit 0 and `result.reload.applied` true: it is live. To undo `config set`, set the old `value`, or `unset` the key if `set` was false. The switch side of a carrier is the person's: FreeSBC is its outbound proxy (`edge.md`; single-IP host: `single-ip-carrier.md`).

## Restart

A restart ends every call and drops registrations and bans. Draining refuses new carrier calls (503). Do neither until the person agrees. Upgrades: "Restart and upgrade on one node" in `install.md`; with a standby, `two-node.md`. After one, save this skill again from the new `freesbc skill`: this copy describes the old version.

```sh
sudo -u freesbc /usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml --json
freesbc drain on -c /etc/freesbc/freesbc.yaml --wait 5m --json
# a restart-class change: run its command now, without --dry-run and --apply
# the same check again
systemctl restart freesbc
freesbc status -c /etc/freesbc/freesbc.yaml --wait 60s --json
```

On `wait_timeout` from `drain on` the drain stays on: ask whether to restart anyway or `freesbc drain off`. If the first `check` fails, do not drain. If the second fails, do not restart: undo the change, then `drain off`.

## Stop and ask a person

Never on your own: say what and why, and wait.

- Anything that restarts or stops a service carrying calls, including drain-and-restart and `systemctl restart freesbc`.
- A firewall, security-group or NAT forwarding change.
- Any change on the switch (config, gateways, ACLs, dialplan).
- Any secret: `admin.password_hash`, TLS private keys, carrier credentials. Never ask for, print or put one in the conversation, a command line or a log. The person puts them in `/etc/freesbc/freesbc.env` or on disk, and runs `freesbc hash-password`.
- Real calls: a test call, or anything that touches live traffic.
- Probing and looking elsewhere: sending any traffic (a SIP probe, `sipsak`, `sipp` or `nc`, a test registration), capturing packets (`tcpdump`, `sngrep`), or reading anything outside FreeSBC's own files and logs (shell history, home directories, other services' configs or data). Diagnose from `diag`, the log, the config and the symptom table first. Say what you would run and why; recommending a capture is fine.

Reading config and logs, `diag`, `status`, `calls`, `registrations`, `bans`, `check` and `--dry-run`, need no approval. `reload` can put a changed certificate live: a yes to the change it completes is enough.
