---
name: freesbc
description: Operate an installed FreeSBC edge SIP/WebRTC session border controller. Load it when asked to change, reconfigure, restart, upgrade, monitor or troubleshoot a FreeSBC install, add or change a carrier, or work out why a call failed or dropped. It does not cover installing FreeSBC.
---

# Operating FreeSBC

FreeSBC is a stateful SIP proxy between the public internet and one SIP switch (FreeSWITCH or Asterisk) on a private LAN. This skill is for running an install that already exists; `freesbc skill` prints the version that matches the installed build. The doc names below are files in https://github.com/rasonyang/freesbc/blob/main/docs/ (`cli.md`: every command and flag; `config.md`: every key).

Scope: FreeSBC does only what the edge alone can do, or the switch cannot do well behind it. What the switch already does well (per-carrier limits, call duration caps, toll-fraud rules, CDR, line failover) stays on the switch ("Scope rule" in `edge.md`): for such a request, say so and point at the switch.

## Rules

- Change the config only with `freesbc config`, `carrier` and `switch`. Never write, copy, move or restore the YAML file yourself. The running process loads the file as soon as a command writes it. `freesbc run` is the service itself: never run it by hand. If the service is stopped, ask the person, then `systemctl start freesbc`.
- Always pass `-c` (packaged: `/etc/freesbc/freesbc.yaml`) and `--json`. Run as root; `diag`, `status`, `reload`, `drain`, `calls`, `registrations` and `bans` also work as the `freesbc` user. After `sudo`, give the full path (`/usr/local/bin/freesbc`): not every `sudo` searches that directory.
- If the config uses `${VAR}` (error `env_undefined`), add `--env-file /etc/freesbc/freesbc.env` to `diag`, `check`, `config`, `carrier` and `switch`. Never open that file.
- Read the config with `config get KEY`, `carrier list`, `carrier get NAME`, `carrier source list` and `switch list`. Ask the running process:

```sh
freesbc status -c /etc/freesbc/freesbc.yaml --json   # version, ready, draining, calls, health
freesbc reload -c /etc/freesbc/freesbc.yaml --json   # only asks, triggers no reload: has it loaded the file? Loaded is not live: read restart_required
freesbc calls -c /etc/freesbc/freesbc.yaml --json --limit 100000 | jq -c 'if .ok then [.result.items[] | select(.from == "carrier:NAME" or .to == "carrier:NAME")] | {total: length, longest: .[:20]} else . end'   # one carrier. registrations, bans: 20 entries without --limit, read truncated
```

**When something is wrong, run `freesbc diag -c /etc/freesbc/freesbc.yaml --json` first**, before any other look: read `result.findings`, then `config` and `runtime`. For a failed or dropped call then read `journalctl -u freesbc`: a confirmed call ends with one `call ended` line (`reason`, `terminated_by`), a call that never connected has `invite failed`. Then use the symptom table in `troubleshooting.md`.

## Change

1. Read the current value first (`config get`, `carrier get NAME`, `switch list`), so you can undo.
2. Run the command with `--dry-run`. Show the person `result.diff`, `result.reload.class` and `warnings`. Wait for a yes.
3. Go by `class`, never guess it. `hot`: live once written; run the command with `--apply` in place of `--dry-run`. `restart`: write it only during a restart the person agreed to (see Restart), because any later restart applies it. `unknown`: the file was already invalid; tell the person.

Commands that change: `config set KEY=VALUE` and `config unset KEY`; `carrier add`, `update` or `delete NAME`, and `carrier source add` or `delete PREFIX`; `switch add` or `delete IP:PORT`, and `switch update` (swap nodes, `--carrier-port`). A renewed carrier `ca_file` or client pair loads only under a new path (`carrier update NAME --ca-file NEW-PATH`): overwriting the old file loads nothing, although `--apply` still succeeds.

## Exit codes

| Exit | `errors[].code` | Next step |
|---|---|---|
| 0 | none | Done, or nothing to change. |
| 1 | `read_failed`, `yaml_syntax`, `unknown_key`, `env_undefined`, `env_malformed`, `invalid_config`, `unsupported_yaml`, `write_failed`, `file_exists`, `check_failed`, `failed` | Read `errors` and fix the input. `unsupported_yaml`: give the person the error and stop. |
| 2 | `usage` | Fix the command line. |
| 3 | `already_exists`, `not_found`, `file_changed`, `lock_timeout` | `already_exists`: the entry is there; read it, and change it (`carrier update`) only if the person wants that. `not_found`: check the name. Otherwise start again at `--dry-run`. |
| 4 | `risk`, `apply_needs_restart` | Nothing was written. `risk`: tell the person; only if they agree, add `--confirm-risk` with the code in `errors[].confirm`. `apply_needs_restart`: see Restart. |
| 5 | `not_running`, `no_response`, `permission_denied`, `instance_mismatch` | No process answered for this file, and nothing was written. Run as root, check `-c`, or tell the person it is not running. |
| 6 | `reload_failed`, `not_in_sync`, `wait_timeout` | The process has not confirmed it. After a change, read below. |

Exit 6 after a change with `result.written` true: the file HAS changed and nothing rolls it back. Go by `errors[0].code`. `not_in_sync`: the process may only be slow, so run `freesbc reload --wait 5s` first. Exit 0: it loaded the file, do not undo, read `restart_required`. `not_in_sync` again, or exit 5: tell the person; to take the change back, undo it without `--apply`. `reload_failed`, from the change or from that `reload`: the file was refused, and later changes fail too, `shield` ones included. Tell the person, and before anything else undo it with a command and `--apply` (`carrier delete` after `carrier add`; `config set` the old value). An undo that exits 4 (`apply_needs_restart`) or 5 (process gone) wrote nothing: run it without `--apply`, then `freesbc reload --wait 5s`.

## Worked examples

```sh
# add a carrier. --host is the host:port the switch puts in the Request-URI, byte for byte
freesbc carrier add acme --host 198.51.100.20:5060 -c /etc/freesbc/freesbc.yaml --dry-run --json
# show the person the diff, class and warnings; go on after a yes, if class is hot
freesbc carrier add acme --host 198.51.100.20:5060 -c /etc/freesbc/freesbc.yaml --apply --json
# tighten shield.rate_limit; keep per_ip, without it all sources share one limit
freesbc config get shield.rate_limit -c /etc/freesbc/freesbc.yaml --json
freesbc config set 'shield.rate_limit=10/s per_ip' -c /etc/freesbc/freesbc.yaml --dry-run --json   # show the person as above; go on after a yes
freesbc config set 'shield.rate_limit=10/s per_ip' -c /etc/freesbc/freesbc.yaml --apply --json
```

Exit 0 and `result.reload.applied` true: the change is live. To undo the rate limit, set the old `value` again, or `config unset shield.rate_limit` if `set` was false. The switch side of a carrier is the person's to change: it uses FreeSBC as outbound proxy and does not trust FreeSBC's IP on the client port ("Switch-side requirements" in `edge.md`; single-IP host: `single-ip-carrier.md`). Carrier accounts and failover live on the switch.

## Restart

A restart ends every call and drops registrations and bans. Draining refuses new carrier calls (503). Do neither until the person agrees. Upgrades: "Restart and upgrade on one node" in `install.md`; with a standby node, `two-node.md`.

```sh
sudo -u freesbc /usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml --json
freesbc drain on -c /etc/freesbc/freesbc.yaml --wait 5m --json
# a restart-class change: run its command now, without --dry-run and --apply
sudo -u freesbc /usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml --json
systemctl restart freesbc
freesbc status -c /etc/freesbc/freesbc.yaml --wait 60s --json
```

On `wait_timeout` from `drain on` the drain stays on: ask whether to restart anyway or `freesbc drain off`. If the first `check` fails, stop: do not drain. If the second fails, do not restart: undo the change, then `drain off`.

## Stop and ask a person

Do not do these on your own. Say what you intend, why, and wait.

- Anything that restarts or stops a service carrying calls, including the drain-and-restart sequence and `systemctl restart freesbc`.
- A firewall, security-group or NAT forwarding change.
- Any change on the switch (FreeSWITCH or Asterisk config, gateways, ACLs, dialplan).
- Any secret: `admin.password_hash`, TLS private keys, carrier credentials. Never ask for one, print one or put one in the conversation, a command line or a log. The person puts them in `/etc/freesbc/freesbc.env` or on disk, and runs `freesbc hash-password` themselves.
- Real calls: placing a test call, or anything that touches live traffic.
- Probing and looking elsewhere: sending any traffic (a SIP probe with a script, `sipsak`, `sipp` or `nc`, a test registration), capturing packets (`tcpdump`, `sngrep`), or reading anything outside FreeSBC's own files and logs (shell history, home directories, other services' configs or data). Diagnose from `diag`, the log, the config and the symptom table first. Say what you would run and why; naming the next thing to capture as a recommendation is fine.

Reading config and logs, and running `diag`, `status`, `reload`, `calls`, `registrations`, `bans`, `check` and `--dry-run`, need no approval.
