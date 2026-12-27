# Installing FreeSBC with a coding agent

This page is written for a coding agent (Claude Code, Pi, OpenCode) that a person has asked to install FreeSBC on the machine it runs on. Follow it in order. Everything here uses `install.sh`, `freesbc init` and `freesbc check` as they are; the human-oriented reference is [install.md](https://github.com/rasonyang/freesbc/blob/main/docs/install.md), and every config key is in [config.md](https://github.com/rasonyang/freesbc/blob/main/docs/config.md).

This page is attached to each release beside `install.sh` and documents the `install.sh` of that release; read from `main` it can describe a newer one. Its links to other pages point at `main`, which can be ahead of a release.

Rules that hold for every step:

- Ask the person; do not guess an address. Show each value you detected and wait for a yes before you use it.
- Never open a firewall or security-group port, never change the switch, and never start or restart a service that carries calls, without the person's explicit confirmation. See [When to stop and ask](#when-to-stop-and-ask).
- Never read, print, log or ask for a password, a password hash or a TLS private key. See [Secrets](#secrets).
- When a command fails, report the output and the documented fix from [Failures](#failures). Do not retry in a loop and do not work around a check.

## Preflight

Run these and report the result before you ask anything. They need `curl`, and `ip` and `ss` from `iproute2`, which a stock Ubuntu or Debian server has; if one is missing, say so and ask before you install a package.

1. OS and CPU: `uname -s` and `uname -m`. Release builds exist for `Linux` and `Darwin` on `x86_64`/`amd64` and `aarch64`/`arm64`; anything else is not installable with the script (see [Build from source](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#build-from-source)).
2. Root: `id -u`. `0` is root.
3. systemd: `test -d /run/systemd/system`. The service step of the script runs only on Linux, with systemd running, as root, and without `--no-service`. On every other path the script installs the binary alone and says what it skipped; say the same to the person.
4. An existing config: `test -e /etc/freesbc/freesbc.yaml`. If it exists it is never overwritten, by the script or by `init`. Keep it, do not ask for addresses, and go to [Verify and start](#verify-and-start) (running `check` on it) after the install step. If it fails `check --deploy --local-addresses`, report the failing key and the fix and stop. Never edit, replace, move, or back up and rewrite an existing config unless the person asks for that specific change.
5. A dry run: `curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh -s -- --dry-run`. It downloads and verifies the release into a temporary directory, then prints every change it would make (binary, user, directories, unit, `systemctl`, `init`, `chown`, `chmod`) and makes none. Show the output to the person.
6. Ports already bound on this host, so a conflict shows up before `run` does: `ss -lunp` and `ss -ltnp`. `check` does not bind a configured port, so only `run` finds a taken one.

If you are not root, the script falls back to `sudo` for the binary directory when it is not writable, and `sudo` may prompt for a password. Do not handle a password: give the person the exact command to run themselves, or install without root into a directory the person owns with `FREESBC_PREFIX=$HOME/.local` and `--no-service`.

## Questions to ask

Ask all of these before you run anything that writes a config. Each has a default; offer it, and wait for the answer.

| Question | Key | Default |
|---|---|---|
| Where is the switch (FreeSWITCH or Asterisk)? A literal `IP:port`, not a host name. | `edge.switch` | none; required |
| Which address of this host faces the switch? | `private.ip` | the local address that routes to the switch |
| Which address of this host does the public socket bind? | `public.bind` | the local address toward the default route |
| Which public address do phones and carriers use to reach this host? | `public.ip` | none; see [Public address](#public-address) |
| Which UDP port for SIP? This moves only the public UDP listener, not the switch-facing socket. | `edge.listen.udp` | `5060` |
| Which UDP ports does the provider's or host's firewall admit? | `rtp` | assume the documented defaults (`20000-29999`) can be opened |
| Who connects: carriers only, or phones or browsers too? For browsers (WSS) or TLS phones, where is the certificate? | `edge.listen.wss`, `edge.listen.tls`, top-level `tls` | none; see [WSS and TLS](#wss-and-tls) |

The defaults for `private.ip` and `public.bind` come from the kernel's route table. On a host with two addresses the default route may be the one that faces the switch, so pass `public.bind` explicitly.

## Public address

You find a candidate; the person confirms it; you pass it explicitly. Never let `init` find it for you.

1. Find a candidate: list the interface addresses (`ip -br addr`, `ifconfig` on macOS). If the host has a DNS name whose A record points at it (ask the person; do not read it from files outside FreeSBC's), resolve that name on the host, for example `getent ahostsv4 sip.example.com`: it needs no call to an outside service. If neither gives a public address, ask the cloud metadata service or an address-echo service yourself, for example `curl -fsS https://api.ipify.org`. Say which source you used.
   Cross-check a resolved name: it must give one IPv4 address, and that address must not be a private or CGNAT one such as the NIC address behind a 1:1 NAT (a name that resolves to the NIC address, or to several addresses, is not the public address). When an address-echo or metadata answer is also at hand, the two should agree; show the person both if they differ.
2. Show it to the person and wait for a yes. A wrong `public.ip` is advertised to every phone and carrier.
3. Pass it as `FREESBC_PUBLIC_IP` (script) or `--public-ip` (`freesbc init`). With `init` run directly, also pass `--no-public-lookup`.

Why: without a terminal, `init` looks the address up itself when none is given (`https://api.ipify.org`, then the EC2-compatible instance metadata service), and nobody has confirmed what a lookup returns. An explicit `--public-ip` or `FREESBC_PUBLIC_IP` skips every lookup; `install.sh` writes the config only when `FREESBC_PUBLIC_IP` is set, so its `init` never looks anything up.

## Topologies

There are two. Tell them apart with the interface list and the confirmed public address.

**Two addresses.** The host has one address that faces the switch (`private.ip`) and one that faces the internet (`public.bind`). The public address is either on that second interface (then `public.ip` equals `public.bind`) or is the NAT address in front of it (then `public.ip` differs from `public.bind`; see the [1:1 NAT checklist](https://github.com/rasonyang/freesbc/blob/main/docs/config.md#11-nat-checklist)). This is the stronger layout. `private.ip` and `public.bind` must differ.

**Single-IP host behind a 1:1 NAT.** The host has one address on its NIC (private, such as `10.77.0.2`), the confirmed public address is not on any interface, and the provider's NAT forwards ports to the host without translating them. `private.ip` and `public.bind` are both that one address, `public.ip` is the NAT address, `edge.listen.udp` is set, and the switch must be on a private address. One UDP socket serves both sides and the switch is trusted by its source IP, which is a weaker trust model: read [Single-IP host behind a 1:1 NAT](https://github.com/rasonyang/freesbc/blob/main/docs/edge.md#single-ip-host-behind-a-11-nat) and tell the person so. For a carrier on this layout the ordered go-live steps are in [single-ip-carrier.md](https://github.com/rasonyang/freesbc/blob/main/docs/single-ip-carrier.md).

The test: one non-loopback interface address and a public address that is not on it means single-IP behind NAT. `private.ip` equal to `public.bind` with `public.ip` equal to them too (no NAT) is refused: add a second address or NIC.

## Install

Pick the path by the preflight result. Use the confirmed values; the examples use `10.77.0.10:5060` for the switch, `10.77.0.2` for `private.ip`, `203.0.113.7` for `public.ip` and `172.31.5.10` for `public.bind`.

**Path A: service path (Linux, systemd running, root).** Setting all three of `FREESBC_SWITCH`, `FREESBC_PRIVATE_IP` and `FREESBC_PUBLIC_IP` makes the script write `/etc/freesbc/freesbc.yaml` with `freesbc init`, set it to `root:freesbc` mode 0640 and run `freesbc check` on it. `FREESBC_PUBLIC_BIND`, `FREESBC_UDP_PORT` and `FREESBC_RTP` (`FIRST-LAST`) are read by that `init` as well; always set `FREESBC_PUBLIC_BIND`. If the default `rtp` range does not fit the window the firewall admits, pass a range inside that window as `FREESBC_RTP` now instead of changing it later.

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh |
  FREESBC_SWITCH=10.77.0.10:5060 FREESBC_PRIVATE_IP=10.77.0.2 \
  FREESBC_PUBLIC_IP=203.0.113.7 FREESBC_PUBLIC_BIND=172.31.5.10 sh
```

The script creates the `freesbc` user, `/etc/freesbc` and `/etc/systemd/system/freesbc.service`, and never enables or starts the service.

**Path B: every other path.** On any other path (not root, no systemd, macOS, or `--no-service`) the script writes no config. When any of `FREESBC_SWITCH`, `FREESBC_PRIVATE_IP` and `FREESBC_PUBLIC_IP` is set, it prints `no config was written:` with the reason, and the `freesbc init` command that writes it (beside an `/etc/freesbc/freesbc.yaml` it can see, it prints `keeping the existing` and no `init`): the values you set are its flags, and `<SWITCH_IP>`, `<PRIVATE_IP>` or `<PUBLIC_IP>` stands for an address you did not set. Run that command with each `<...>` replaced, or install first and run `freesbc init` with flags yourself:

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh
freesbc init -c freesbc.yaml --switch 10.77.0.10:5060 --private-ip 10.77.0.2 \
  --public-ip 203.0.113.7 --public-bind 172.31.5.10 --no-public-lookup
```

This is also how to write the config on a systemd host where you ran the script with no variables (the script then prints these steps; as root, write to `/etc/freesbc/freesbc.yaml`, then `chown root:freesbc` and `chmod 0640` it). `init` never prompts without a terminal, refuses an existing file, validates what it writes with the same rules as `check`, and creates the file with mode 0600. `--udp-port N` sets `edge.listen.udp`; `--rtp FIRST-LAST` sets `rtp` (default `20000-29999`, no key written).

Add `FREESBC_VERSION=vX.Y.Z` to pin a release. With `cosign` installed the script also checks the signature of `SHA256SUMS`; do not set `FREESBC_VERIFY=off` unless the person asks ([Integrity](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#integrity)).

## WSS and TLS

`init` has no flags for WSS, TLS, `edge.listen.ws` or carriers. Add what the deployment needs to the file `init` wrote with `freesbc config set`, never by hand. Nothing runs yet, so the commands on this page take no `--apply`: the first start reads the file. On a host where FreeSBC already runs, do not use these commands as written; follow the skill (`freesbc skill`). Each command validates the whole file and writes nothing on an error; `--dry-run` shows the person the diff first. Use the `-c` path of the file you wrote. After `sudo`, give the full path of the binary (the one the script printed, `/usr/local/bin/freesbc` by default): `sudo` on the RHEL family does not search `/usr/local/bin`.

The listeners and the certificate go in one command, because one without the other does not validate:

```sh
sudo /usr/local/bin/freesbc config set edge.listen.wss=443 \
  tls.cert=/etc/freesbc/tls.crt tls.key=/etc/freesbc/tls.key \
  -c /etc/freesbc/freesbc.yaml
```

For TLS phones set `edge.listen.tls=5061` in the same way. Set `edge.listen.ws` only when a TLS-terminating reverse proxy on this host forwards to it (see [Behind a reverse proxy on the same host](https://github.com/rasonyang/freesbc/blob/main/docs/edge.md#behind-a-reverse-proxy-on-the-same-host)). The keys are in [config.md](https://github.com/rasonyang/freesbc/blob/main/docs/config.md#tls) and [edge.listen](https://github.com/rasonyang/freesbc/blob/main/docs/config.md#edgelisten).

A port below 1024 works: the unit grants `CAP_NET_BIND_SERVICE`. The person places the certificate and key files, and they must be readable by the `freesbc` group (`root:freesbc`, mode 0640). Do not change the owner or mode of the person's files yourself: tell the person the command, or ask and run it only after a yes. The key never passes through the conversation: do not ask for it, do not `cat` it, and refer to it by path only. `check --deploy` in [Verify and start](#verify-and-start) opens the files.

## Carrier trunk

For a trunk that authenticates by the sender's IP address and has no registration, add one carrier (`carrier-a` and `198.51.100.20:5060` are example values):

```sh
sudo /usr/local/bin/freesbc carrier add carrier-a --host 198.51.100.20:5060 -c /etc/freesbc/freesbc.yaml
```

Only if the switch takes carrier traffic on a port other than its `edge.switch` port:

```sh
sudo /usr/local/bin/freesbc switch update --carrier-port 5080 -c /etc/freesbc/freesbc.yaml
```

Exit 4 with code `risk` means nothing was written: tell the person the risk, and add `--confirm-risk` with the code only if they agree.

- The switch's gateway for this carrier uses FreeSBC's private side as its outbound proxy, and the Request-URI host and port it writes must equal the `--host` value byte for byte (`198.51.100.20:5060` here). That equality is what routes the request to a carrier; anything else from the switch is 404. The gateway is the switch's configuration: you print what is needed and the person applies it (see [Ports and the switch](#ports-and-the-switch)).
- Carrier traffic to the switch arrives on `edge.switch_carrier_port` of each `edge.switch` node. Unset, it is that node's own `edge.switch` port, and client traffic uses that port too. FreeSWITCH's usual split is the authenticated `internal` profile (5060) for clients and the `external` profile (5080) for carriers; then use `--carrier-port 5080`. Ask the person which port the switch's carrier profile listens on.
- A literal address makes that IP a carrier source on that carrier's transport, and FreeSBC answers the carrier's own OPTIONS itself (`200`, or `503` with `Retry-After: 30` while draining), so the carrier's health check needs nothing from the switch.
- Ask the carrier to send to `public.ip` and the SIP port, and the person to open that port and the `rtp` range to the carrier's addresses.

Details: [`edge.carriers`](https://github.com/rasonyang/freesbc/blob/main/docs/config.md#edgecarriers), [`edge.switch_carrier_port`](https://github.com/rasonyang/freesbc/blob/main/docs/config.md#edgeswitch_carrier_port), [`freesbc carrier`](https://github.com/rasonyang/freesbc/blob/main/docs/cli.md#freesbc-carrier) and [Switch-side requirements](https://github.com/rasonyang/freesbc/blob/main/docs/edge.md#switch-side-requirements). A DNS-named carrier, a registering carrier and tcp or tls carriers add rules in those pages. For the single-IP layout, follow [single-ip-carrier.md](https://github.com/rasonyang/freesbc/blob/main/docs/single-ip-carrier.md) instead. Then continue with [Verify and start](#verify-and-start).

## Secrets

- `admin.password_hash`, TLS private keys and any password never appear in the conversation, in a command you write or in a log. `freesbc check --env-file /etc/freesbc/freesbc.env` reads the file without printing any value.
- A config written by `install.sh` or by `init` without a terminal has no `admin:` section. The WebUI and `/metrics` need it; `freesbc status`, `reload` and `drain` do not.
- To add it, the person runs `freesbc hash-password` themselves (it prompts twice without echo) and puts the result in `/etc/freesbc/freesbc.env` as a `KEY=value` line (`root:freesbc`, mode 0640; see [Environment file](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#environment-file)). You write only the reference, in single quotes so that the shell does not expand it:

  ```sh
  sudo /usr/local/bin/freesbc config set admin.listen=127.0.0.1:8080 'admin.password_hash=${FREESBC_ADMIN_HASH}' \
    --env-file /etc/freesbc/freesbc.env -c /etc/freesbc/freesbc.yaml
  ```

- `admin` is restart-only. On a host with live calls that is a restart the person decides on; on a fresh install it takes effect at the first start.

## Verify and start

1. `sudo -u freesbc /usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml` (use the binary path the script printed; add `--env-file /etc/freesbc/freesbc.env` when the config uses `${VAR}`). Running as the `freesbc` user proves the service can read the config and the TLS files. The check opens the TLS pair, carrier CA files and HEP files, prints each certificate's subject, SANs, issuer and not-after (expired is an error, under 30 days a warning), confirms `public.bind` and `private.ip` are on this host, warns about a switch with no route, or one reached through another interface than the one that holds `private.ip`, and binds no configured port. It exits 1 on any failure; a warning does not change the exit status.
2. Read the NAT section of its output. `NAT mode ... REQUIRED forwards` lists the ports the provider's NAT must forward. It also prints a note, which is not an error, for each UDP socket buffer cap below the request; see [Failures](#failures).
3. Report the result to the person: the check output, the ports ([Ports and the switch](#ports-and-the-switch)), and what is left. Ask: "May I enable and start FreeSBC now?"
4. Only after a yes, start it and ask the process whether it is up:

   ```sh
   sudo systemctl enable --now freesbc
   sudo /usr/local/bin/freesbc status -c /etc/freesbc/freesbc.yaml --wait 60s
   ```

   Exit 0 means every SIP socket is bound; read the `health` and `config` lines too. On any other exit read `journalctl -u freesbc -n 50 --no-pager`. A healthy start logs `media planes ready`, `freesbc started` and then `edge proxy listening` (with `advertised` and `bind` lists). Only `edge proxy listening` proves the sockets are bound: a start that fails logs the first two as well, then `edge proxy exited` at Error with the cause, and exits 1. systemd retries every 5 s: read the error in the journal and report it, do not wait for a retry to succeed.
5. First registration. When a phone registers, the log has `registration accepted aor=... transport=... public_remote=...` at Info. A challenge is Debug only. A failure is `registration rejected` with `status=`. A wrong password can leave no line at all: see [A phone cannot register](https://github.com/rasonyang/freesbc/blob/main/docs/troubleshooting.md#a-phone-cannot-register).
6. First call. A call from a client to the switch logs `proxying INVITE upstream` (`direction=public->private`); from the switch to a client, `proxying INVITE to client`; from the switch to a carrier, `proxying INVITE to carrier`. A browser call adds `webrtc media established`. One `call ended` line with `reason` and `terminated_by` closes each confirmed call, and a call that never connected writes `invite failed` instead. The person places the calls; you read the log.

## Register the skill

When `check` passes, `freesbc skill` prints a `SKILL.md` (the Agent Skills format) embedded in the binary, so it matches the installed version. It teaches operation: config changes, reload and restart, carriers, reading a call, and what needs a person. Save it for the tool you are running in, and only that one, creating the directory first:

| Tool | Personal (user-level) location |
|---|---|
| Claude Code | `~/.claude/skills/freesbc/SKILL.md` |
| Pi | `~/.agents/skills/freesbc/SKILL.md` |
| OpenCode | `~/.config/opencode/skills/freesbc/SKILL.md` (it also reads `~/.agents/skills/` and `~/.claude/skills/`) |

```sh
# Pi; use your own tool's directory from the table.
mkdir -p ~/.agents/skills/freesbc
freesbc skill > ~/.agents/skills/freesbc/SKILL.md
```

Tool locations change between versions. If your tool's documentation says otherwise, or the skill does not appear in its list after a restart of the session, follow your tool's documentation and tell the person where you put it. Write only to the personal location of the tool you are running in; do not write other tools' directories, even ones you find on this host, and do not install the skill into a project repository.

## Ports and the switch

Print these for the person; do not act on them. Derive the list from the config you wrote, not from this page.

Ports to open from the internet, on `public.bind` (the provider's security group, the host firewall, and the NAT forward when `public.ip` differs from `public.bind`):

- every `edge.listen` entry: `udp` over UDP; `tcp`, `tls` and `wss` over TCP (the port numbers in the file). A `ws` listener is for a TLS proxy on the same host: do not open it;
- the `rtp` range actually configured over UDP, the same port numbers on both sides of a NAT;
- nothing for `admin` (it stays on loopback) and nothing for the private side.

`freesbc check` prints the NAT forwards when `public.ip` differs from `public.bind`. On the single-IP layout, the sources to admit to the ports above depend on who connects; if the person has not said, ask:

- carriers only: the carriers' addresses (SIP and media, often different hosts) and the switch's, nothing else ([single-ip-carrier.md](https://github.com/rasonyang/freesbc/blob/main/docs/single-ip-carrier.md#1-before-the-config-forwards-and-security-group));
- phones (plain UDP ones too) or browsers: the same addresses plus the clients', which usually means any source.

In both cases tell the person that FreeSBC knows the switch by its source IP and does not defend against a forged one: the provider must drop packets from the internet with a private or CGNAT source.

The private side is one UDP socket. In the two-address layout it is always `private.ip:5060`, whatever `--udp-port` or `FREESBC_UDP_PORT` sets (that moves only the public UDP listener); in the single-IP layout it is the shared socket on `edge.listen.udp`. The switch must send everything to it and accept SIP only from `private.ip`. The full list is [Switch-side requirements](https://github.com/rasonyang/freesbc/blob/main/docs/edge.md#switch-side-requirements), with verified FreeSWITCH and Asterisk configurations in [`examples/switch/`](https://github.com/rasonyang/freesbc/blob/main/examples/switch/README.md): point carrier gateways and registrations at FreeSBC as outbound proxy, make each `edge.carriers` entry equal the Request-URI host the switch uses, never trust a request by FreeSBC's address on the client port, and restrict the carrier port to `private.ip`. Give the person this list. Do not edit the switch.

## Host that already runs ai-native-callcenter

A host with an [ai-native-callcenter](https://github.com/rasonyang/ai-native-callcenter) stack has it under `/opt/aicc` (`test -d /opt/aicc`). Do not use the questions and topologies above for it. Follow that project's [`deploy/single-host-sbc.md`](https://github.com/rasonyang/ai-native-callcenter/blob/main/deploy/single-host-sbc.md), which is the source of the addresses, ports and config for this layout (the switch and FreeSBC's private side on loopback addresses, public listeners for SIP, WSS and RTP on the NIC). Read it, take every value from it, and do not copy values from this page or from memory.

Two things stay yours: the public address is confirmed by the person as in [Public address](#public-address), and the guide's step that moves the switch to loopback restarts that stack's switch and application. It belongs to that guide, and you run it only after the person confirms. FreeSBC's side is [Verify and start](#verify-and-start), as above.

On this host the switch-side steps are the ones in that project's guide and nothing more. Do not propose changes to that stack's FreeSWITCH (profiles, ACLs, vars) from `examples/switch/` or from FreeSBC's own switch-side requirements; if something in the switch config looks wrong, report it to the person as a question, not as a step.

## Upgrade

The one-node drain, restart and verify sequence is in [Restart and upgrade on one node](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#restart-and-upgrade-on-one-node). It uses `freesbc drain`, which asks the running process over its local control socket: run it as root or as the `freesbc` user; it needs no `admin` section and no password. Installing a new binary with the script does not restart anything. A drain refuses new carrier calls and a restart ends every call still up, so run either only after the person confirms.

The registered skill is a copy and still describes the old version: once the new one runs, write it again as in [Register the skill](#register-the-skill).

## Uninstall

The steps, each optional after the first, are in [Uninstall](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#uninstall). Run none of them unless the person asks, and stop the service only after they confirm.

## Failures

| Symptom | Cause | What to do |
|---|---|---|
| `freesbc-install: keeping the existing /etc/freesbc/freesbc.yaml`, or `freesbc: <path> already exists; refusing to overwrite` | A config is already there; neither the script nor `init` replaces one. | Keep it. Run `check` on it and report; change it only if the person asks, with the commands of the skill (`freesbc skill`). |
| `freesbc-install: systemd is not running; skipping the service setup`, `not root; skipping the service setup` or `no config was written: ...` | The service step did not run, so the script wrote no config, whatever `FREESBC_SWITCH` and the others say. | Tell the person what was skipped. Run the `init` command the script printed, or `freesbc init` with flags (Path B), or have the person re-run the script with `sudo`. |
| `proxy: public.bind <ip> is not assigned to any local interface` (same for `private.ip`; from `check --deploy --local-addresses` and `run`) | The address is not on this host. Behind a NAT `public.bind` is the host's own private address, not `public.ip`. | Compare with `ip -br addr`; correct the key with the person. |
| `edge.switch[<n>]: warning: ... the kernel picks source <ip> ..., not private.ip <ip>` or `... this host has no route to this switch ...` (from `check --deploy --local-addresses`) | Not a failure. The kernel has no route to that switch, or reaches it over another interface than the one that holds `private.ip`. `private.ip` or a route may be wrong, or a VPN or a policy route makes it intended. | Tell the person, with the line as printed. Change no route and no address yourself. |
| `private.ip: "<ip>" must differ from public.bind; the two sides need separate sockets`, or `init: private.ip and public.bind are both <ip>: FreeSBC needs two addresses ...` | One address on both sides with no NAT (`public.ip` equals `public.bind`). | Add a second IP or NIC (a VLAN or loopback alias works for the private side), or confirm whether the host is behind a 1:1 NAT. |
| `private.ip: "<ip>" is shared with public.bind but is not a private or CGNAT address ...`, or an `edge.switch` error naming "private or CGNAT" | The single-IP layout needs private addresses for the shared address and the switch. | Read [Single-IP host behind a 1:1 NAT](https://github.com/rasonyang/freesbc/blob/main/docs/edge.md#single-ip-host-behind-a-11-nat); use the two-address layout if it does not apply. |
| `proxy listen udp://<addr>: ... address already in use` at `run` (not at `check`) | Another process holds the port (`ss -lunp`, `ss -ltnp`). | Tell the person which process. Do not stop it. If the holder is on the public UDP port, pick another with the person (`--udp-port`, or `edge.listen`) or let them free it. If it holds `private.ip:5060`, `--udp-port` cannot help: the person has to free that port. |
| `tls.cert/tls.key <files>: ...` or `certificate expired <time>` from `check --deploy` | The file is unreadable by the `freesbc` user, malformed, or past its not-after. | For a permission error, the group `freesbc` needs read on the files (`root:freesbc`, mode 0640): tell the person the command, or run it only after a yes. For an expired or bad certificate, the person renews it; once running, FreeSBC picks up a valid renewed pair at the configured paths within 10 minutes without a restart. Report; do not loop. |
| `net.core.rmem_max <n> < 8388608 requested by every UDP SIP socket ...` (also `wmem_max`) | A note, not an error: the kernel caps the UDP socket buffers, and datagrams may drop under bursts. | Print the sysctl drop-in from [UDP socket buffers](https://github.com/rasonyang/freesbc/blob/main/docs/install.md#udp-socket-buffers) and leave applying it to the person. It takes effect when the service starts. |
| `init: public.ip: lookup failed (...); nothing written. Pass --public-ip ...`, exit 1 | `init` looked the address up itself, got no answer, and wrote no file. | Run `init` again with an explicit, confirmed `--public-ip` (and `--no-public-lookup`). |
| `edge.switch "<value>" is not a literal IP or IP:port (hostnames are not resolved)` from `init`, `edge.switch[0]: "<host>" is not a literal IP` from `check`, or `init: the switch address is required` | The switch must be a literal address. | Ask the person for the switch's IP. |

A failure that neither this table nor the command's own message explains can be reported with the [bug form](https://github.com/rasonyang/freesbc/issues/new?template=bug.yml), which is public. These go into a [private report](https://github.com/rasonyang/freesbc/security/advisories/new) instead, also when you are not sure: a crash of FreeSBC, a panic or `media_fault` in its log, or a way for someone outside, a carrier included, to stop other people's calls, get in without being admitted, take over or listen to someone else's call or registration, be treated as the switch, or get a credential ([the full list](https://github.com/rasonyang/freesbc/blob/main/SECURITY.md)). A call that drops or has one-way audio, without such an effect, is an ordinary bug and belongs in the form.

Draft the text for the person: the version, what happened and what was expected, the output of `sudo /usr/local/bin/freesbc diag --json -c /etc/freesbc/freesbc.yaml` (add `--env-file /etc/freesbc/freesbc.env` when the config uses `${VAR}`; these are the packaged paths, so use the binary and config of this install where they differ) and the log lines. Replace passwords, keys, user names, display names, phone numbers, and addresses and domain names of real systems. Give each value its own stand-in and use it everywhere. Two different names get two, even if they belong to one person: the difference can be the fault itself. So can the kind of address: replace a private one by another private one, and a public one by a documentation one (`198.51.100.1`). Remove the values of `Authorization` and `Proxy-Authorization` headers. Any field can hold private data. Show the text, say whether the report is public or private, and send nothing without a yes.

## When to stop and ask

Stop and ask the person before:

- starting, restarting, reloading or stopping `freesbc`, or any other service on the host (the switch, another stack);
- changing a firewall, a security group, a NAT or a router, or the switch's configuration. Print what is needed and leave it to them;
- anything that needs a password, a hash or a private key;
- writing a config over a file that exists, or removing anything;
- placing a call or running a test that sends traffic to a carrier;
- sending any other traffic (SIP probes, test registrations), capturing packets, or reading anything outside FreeSBC's own files and logs (shell history, home directories, other services' data). Work from the `freesbc` log, `check` and the config, and say what you would run and why.

On a failing `check`, report the output and the documented fix from [Failures](#failures) once, and wait.
