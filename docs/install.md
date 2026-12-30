# Installing FreeSBC

FreeSBC is one static binary. It installs in one of three ways: the [install script](#install-script), a [release download](#release-download) checked by hand, or a [build from source](#build-from-source). After that, [`freesbc init`](#freesbc-init) writes a first config, and on Linux the [systemd unit](#run-as-a-systemd-service) runs it as a service. Every config key is in [config.md](config.md); the CLI flags, `--json` output and exit codes are in [cli.md](cli.md); the switch-side setup is in [edge.md](edge.md#switch-side-requirements).

> **Read before exposing FreeSBC to the public internet:** the [deployment assumptions](design.md#142-deployment-assumptions-not-all-enforced-by-the-code) and the [switch-side requirements](edge.md#switch-side-requirements).

## Install script

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh
```

`install.sh` is a release asset, so it always matches the release it comes from.

### What it does

1. Detects the OS (`linux` or `darwin`) and the CPU (`x86_64`/`amd64` as `amd64`, `aarch64`/`arm64` as `arm64`). Anything else exits with an error. It needs `curl` or `wget`, `tar`, `awk`, `mktemp`, and `sha256sum` or `shasum`; [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) (v2.4.2 or later, v3 recommended) is optional and checks the signature.
2. Resolves the latest tag from the `releases/latest` redirect (no GitHub API call, so no rate limit), unless `FREESBC_VERSION` pins one.
3. Downloads `SHA256SUMS` into a temporary directory and, when `cosign` is installed, its signature `SHA256SUMS.sigstore.json`, and checks that `SHA256SUMS` was signed by this repository's release workflow (see [Integrity](#integrity)). Then it downloads `freesbc_<tag>_<os>_<arch>.tar.gz` and verifies the tarball's hash against `SHA256SUMS`. A bad signature or a mismatch exits non-zero and installs nothing.
4. Installs `freesbc` to `$FREESBC_PREFIX/bin` (default `/usr/local/bin`), using `sudo` only when that directory is not writable, and prints `freesbc version`. The new binary replaces the old one by a rename, so a running process is not disturbed; restart it to switch.
5. On Linux with systemd, run as root, unless `--no-service`: creates the `freesbc` system user and `/etc/freesbc` (mode 0750, `root:freesbc`), installs `/etc/systemd/system/freesbc.service` (with `ExecStart` pointing at `$FREESBC_PREFIX/bin`) and runs `systemctl daemon-reload`. It does **not** enable or start the service: the config needs addresses first. Not root or no systemd, it skips this step and says why. Without this step (also `--no-service` and macOS) it writes no config; when any of `FREESBC_SWITCH`, `FREESBC_PRIVATE_IP` and `FREESBC_PUBLIC_IP` is set, it says so with the reason and prints the `freesbc init` command that writes `freesbc.yaml`, with every `FREESBC_*` config value that is set as a flag and `<...>` for each of the three that is not. Beside an `/etc/freesbc/freesbc.yaml` it can see, it says it keeps that file and the next steps use it, with no `init`.
6. In that service step it never overwrites an existing `/etc/freesbc/freesbc.yaml`. When there is none and `FREESBC_SWITCH`, `FREESBC_PRIVATE_IP` and `FREESBC_PUBLIC_IP` are all set, it writes one with `freesbc init -c /etc/freesbc/freesbc.yaml`, sets it to `root:freesbc` mode 0640 and runs `freesbc check` on it. Piped from `curl`, stdin is not a terminal, so `init` cannot prompt; these variables are the only way to answer it.
7. Prints the next steps for what it found: `init`, `chown`/`chmod`, `check --deploy --local-addresses`, a sysctl drop-in line for each [socket buffer cap](#udp-socket-buffers) that is too low, and `systemctl enable --now freesbc`; without the service step, `init`, `check` and `run` on a local `freesbc.yaml`. For a single-IP host behind a 1:1 NAT with a carrier, follow [the go-live checklist](single-ip-carrier.md).

The whole body is in a `main()` function called on the last line, so a truncated download runs nothing. Running the script again is safe: it replaces the binary and the unit file and keeps the user, `/etc/freesbc` and the config. Put local unit changes in a drop-in (`systemctl edit freesbc`), which a re-run leaves alone.

### Options

| Flag | Effect |
|---|---|
| `--no-service` | Install the binary only; skip the user, `/etc/freesbc`, the unit and `init` |
| `--dry-run` | Download and verify as usual, then print every change (install, user, directory, unit, `systemctl`, `init`, `chown`, `chmod`) instead of making it |
| `-h`, `--help` | Print usage |

Through the pipe, pass flags after `sh -s --`:

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh -s -- --no-service
```

| Environment | Default | Effect |
|---|---|---|
| `FREESBC_VERSION` | latest release | Install this tag, for example `v0.9.7` |
| `FREESBC_PREFIX` | `/usr/local` | Install the binary in `$FREESBC_PREFIX/bin` |
| `FREESBC_BASE_URL` | `https://github.com/rasonyang/freesbc/releases` | Download from a mirror, or a local file server for testing (files under `<base>/download/<tag>/`, the tag from `<base>/latest`) |
| `FREESBC_VERIFY` | `auto` | The signature check of `SHA256SUMS`: `auto` checks it when `cosign` is installed and the release has a bundle, and says so when it does not; `require` fails when `cosign` or the bundle is missing; `off` skips it, for a mirror that does not carry the bundle. Any other value exits 2 |
| `FREESBC_SWITCH`, `FREESBC_PRIVATE_IP`, `FREESBC_PUBLIC_IP` | unset | All three set: write `/etc/freesbc/freesbc.yaml` with `freesbc init` in the service step (see step 6). Without that step, any one set: print the `init` command that writes the config (see step 5) |
| `FREESBC_PUBLIC_BIND`, `FREESBC_UDP_PORT`, `FREESBC_RTP` | unset | Read by that `init` as well (see [`freesbc init`](#freesbc-init)) |

A non-interactive install, as root, that leaves a checked config:

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh |
  FREESBC_SWITCH=10.77.0.10:5060 FREESBC_PRIVATE_IP=10.77.0.2 FREESBC_PUBLIC_IP=203.0.113.7 sh
```

### Integrity

`SHA256SUMS` lists the hash of every tarball, of `install.sh` and of `agent-install.md`, so one signature over it covers them all. The hash check alone catches a corrupted or truncated download, not a compromised release: whoever can replace a tarball can replace `SHA256SUMS` too. The signature closes that gap.

Every release after v0.6.1 signs `SHA256SUMS` with [Sigstore](https://www.sigstore.dev/) keyless signing: `release.yml` runs `cosign sign-blob` with the workflow's GitHub OIDC token, so no signing key exists to leak. Fulcio issues a short-lived certificate that names the workflow and the ref it ran from, the signature is logged in the public Rekor transparency log, and everything needed to verify it is in the release asset `SHA256SUMS.sigstore.json`. Releases up to v0.6.1 are unsigned.

A valid signature has:

- issuer `https://token.actions.githubusercontent.com`;
- identity `https://github.com/rasonyang/freesbc/.github/workflows/release.yml@refs/tags/<tag>` for a release made by pushing its tag, or `...release.yml@refs/heads/main` for a release built or rebuilt by hand (`release.yml` run from `main` with a `tag` input, to backfill one). Both are accepted by this regular expression, which `install.sh` and the commands below use:

  ```
  ^https://github\.com/rasonyang/freesbc/\.github/workflows/release\.yml@refs/(tags/v[^/]+|heads/main)$
  ```

  A run from any other branch is rejected, and so is any other repository or workflow file. `release.yml` verifies its own signature with the same expression before it uploads anything.

`install.sh` checks the signature before the tarball's hash. Use `FREESBC_VERIFY=require` to make a missing `cosign` or bundle an error:

```sh
curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | FREESBC_VERIFY=require sh
```

`cosign` reads the bundle from v2.4.2 on; older versions fail on it, so the check fails closed. Use v3 or later when you can: it is what `release.yml` signs with.

To check a release by hand:

```sh
v=v0.9.7 os=linux arch=amd64   # a release after v0.6.1; os: linux|darwin, arch: amd64|arm64
base=https://github.com/rasonyang/freesbc/releases/download/$v
curl -fsSLO $base/SHA256SUMS -O $base/SHA256SUMS.sigstore.json -O $base/freesbc_${v}_${os}_${arch}.tar.gz
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/rasonyang/freesbc/\.github/workflows/release\.yml@refs/(tags/v[^/]+|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS   # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
```

`cosign` prints `Verified OK`, and the hash check prints `OK` for the tarball. Only then trust the tarball. The same works for a mirror: verify the files you got from it.

### Read it before running it

```sh
curl -fsSLo install.sh https://github.com/rasonyang/freesbc/releases/latest/download/install.sh
less install.sh
sh install.sh
```

`curl | sh` cannot check the script it is running, and neither can the script downloaded above. To run only a signed `install.sh`, take it from a release, check it against that release's signed `SHA256SUMS`, then run it pinned to the same release:

```sh
v=v0.9.7   # a release after v0.6.1
base=https://github.com/rasonyang/freesbc/releases/download/$v
curl -fsSLO $base/install.sh -O $base/SHA256SUMS -O $base/SHA256SUMS.sigstore.json
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/rasonyang/freesbc/\.github/workflows/release\.yml@refs/(tags/v[^/]+|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS   # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
less install.sh
FREESBC_VERSION=$v FREESBC_VERIFY=require sh install.sh
```

## Release download

Each [release](https://github.com/rasonyang/freesbc/releases) carries `freesbc_<version>_<os>_<arch>.tar.gz` for linux and darwin on amd64 and arm64, plus `install.sh`, `agent-install.md` (the [agent install guide](agent-install.md)), `SHA256SUMS` and its signature `SHA256SUMS.sigstore.json`. Each archive holds the binary, the README, the license and `freesbc.example.yaml`; linux archives add `freesbc.service` (see [Run as a systemd service](#run-as-a-systemd-service)).

```sh
v=v0.9.7 os=linux arch=amd64   # os: linux|darwin, arch: amd64|arm64
curl -LO https://github.com/rasonyang/freesbc/releases/download/$v/freesbc_${v}_${os}_${arch}.tar.gz
curl -LO https://github.com/rasonyang/freesbc/releases/download/$v/SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS   # Linux: sha256sum -c --ignore-missing SHA256SUMS
tar -xzf freesbc_${v}_${os}_${arch}.tar.gz && cd freesbc_${v}_${os}_${arch}
./freesbc check -c freesbc.example.yaml
```

To check the signature of `SHA256SUMS` first, see [Integrity](#integrity).

## Build from source

Requires Go >= 1.27.5:

```sh
CGO_ENABLED=0 go build -o freesbc ./cmd/freesbc
```

On Linux, `CGO_ENABLED=0` gives a static binary, like the ones in a release (built by `.github/workflows/release.yml`). Without it, on a host with a C compiler the binary is linked against the host's libc, and an update of that libc can then restart FreeSBC and end every call: on Ubuntu, `unattended-upgrades` installs the new `libc6` and `needrestart` restarts each service that still uses the old one.

If a Linux host already runs a source build, check it with `ldd`, for example `ldd /usr/local/bin/freesbc`. When the output names `libc.so.6`, install a release or build again with the command above. For a static binary, `ldd` says `not a dynamic executable`. The new binary takes effect only after a restart: `ldd` checks the file, not the running process, which keeps using the old libc until then. To restart without cutting calls, see [Restart and upgrade on one node](#restart-and-upgrade-on-one-node).

## `freesbc init`

`freesbc init -c <file>` writes a minimal config (mode 0600) and refuses to overwrite an existing file. The file is validated with the same rules as `freesbc check` before it is written.

```sh
freesbc init  -c freesbc.yaml        # asks for the switch, detects the addresses
freesbc check -c freesbc.yaml        # validate; errors name the line and key
freesbc run   -c freesbc.yaml
freesbc version                      # print the build version
```

### Prompts

On a terminal it prompts for each value not given by a flag or environment variable, showing a detected default that Enter accepts, in this order:

1. `edge.switch`: the switch, `IP[:port]` (port 5060 when omitted). No default; hostnames are not resolved.
2. `private.ip`: default, the local address that routes to the switch.
3. `public.bind`: default, the local address toward the default route.
4. `public.ip`: it first asks whether to look up the public address through `https://api.ipify.org` (Enter means yes). The lookup falls back to the EC2-compatible cloud instance metadata service; with no answer the default is `public.bind` (a host with a direct public IP), which you can correct at the prompt.
5. `edge.listen.udp`: the public SIP UDP port, default 5060.
6. An optional admin password, read twice without echo and stored as a bcrypt hash (with `admin.listen: 127.0.0.1:8080`). Enter leaves out the `admin` section. A password is never taken from a flag or the environment.

`public.bind` is omitted from the file when it equals `public.ip`. When they differ (1:1 NAT), `init`, `check` and `run` print the ports your router must forward to `public.bind`: every `edge.listen` port and the `rtp` range, with the same numbers (see the [1:1 NAT checklist](config.md#11-nat-checklist)).

`init` fails if `private.ip` equals `public.bind` and `public.ip` equals them too: with no NAT it needs two addresses, so add a second IP or NIC (or a VLAN or loopback alias for the private side). Behind a 1:1 NAT (`public.ip` differs from `public.bind`) one address can serve both sides: `init` writes that layout when the detected `private.ip` and `public.bind` are the same private address, as it is on a single-NIC cloud host. That layout trusts the switch by its source IP and is the weaker one; see [Single-IP host behind a 1:1 NAT](edge.md#single-ip-host-behind-a-11-nat).

### Without a terminal

When stdin is not a terminal, `init` never prompts: give flags or environment variables. Each value comes from the flag, then the environment variable, then the detected default; `edge.switch` has no default and is required.

```sh
freesbc init -c freesbc.yaml --switch 10.77.0.10:5060 \
    --private-ip 10.77.0.2 --public-ip 203.0.113.7 --public-bind 172.31.5.10
```

| Flag | Environment | Key | Default |
|---|---|---|---|
| `--switch IP[:port]` | `FREESBC_SWITCH` | `edge.switch` | required |
| `--private-ip` | `FREESBC_PRIVATE_IP` | `private.ip` | local address that routes to the switch |
| `--public-ip` | `FREESBC_PUBLIC_IP` | `public.ip` | looked up (ipify, then cloud metadata); no answer is an error, see below |
| `--public-bind` | `FREESBC_PUBLIC_BIND` | `public.bind` | local address toward the default route |
| `--udp-port N` | `FREESBC_UDP_PORT` | `edge.listen.udp` | 5060 |
| `--rtp FIRST-LAST` | `FREESBC_RTP` | `rtp` | 20000-29999 (no key written) |
| `--no-public-lookup` | | | look up `public.ip` |

Without a terminal the public address is looked up without asking, unless `--no-public-lookup` or a public IP is given. If the lookup finds nothing, `init` writes nothing and exits 1 with a message that names `--public-ip` (or `FREESBC_PUBLIC_IP`) and `--no-public-lookup`, so a host behind a NAT never gets a private address as `public.ip` unnoticed. Pass `--no-public-lookup` to take `public.bind` as `public.ip` on purpose (a host with a direct public IP).

## Minimal config

Every key is documented in [config.md](config.md):

```yaml
public:
  ip: 203.0.113.7            # advertised to phones, browsers, carriers
private:
  ip: 10.77.0.2              # faces the switch
edge:
  switch: [10.77.0.10:5060]  # the switch, literal IP:port
  listen:
    udp: 5060                # ports on public.bind
```

`freesbc.yaml` is gitignored in this repository, since it may hold real addresses and a password hash.

## Run as a systemd service

The linux archives hold `freesbc.service` ([`packaging/freesbc.service`](../packaging/freesbc.service)), a systemd unit that runs FreeSBC as the unprivileged `freesbc` user, with `CAP_NET_BIND_SERVICE` for listen ports below 1024 (such as `wss: 443`), `RuntimeDirectory=freesbc` (`RuntimeDirectoryMode=0750`), `FREESBC_CONTROL_SOCKET=/run/freesbc/control.sock` and a read-only filesystem. FreeSBC writes no files except its local control socket in `/run/freesbc`; logs go to stderr, so to the journal. The unit names the socket path because systemd 219 (CentOS 7) does not pass `$RUNTIME_DIRECTORY` to the service. A copy of the unit for a second instance, or a drop-in that replaces `RuntimeDirectory=`, must change that path too. A unit without a writable socket path leaves FreeSBC running without a control socket, with the warning `cannot bind control socket` in the log.

The [install script](#install-script) does the first four steps below (the user, the binary, the unit and `/etc/freesbc`). By hand, as root, from the unpacked archive:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin freesbc
install -m 0755 freesbc /usr/local/bin/freesbc
install -m 0644 freesbc.service /etc/systemd/system/freesbc.service
install -d -m 0750 -o root -g freesbc /etc/freesbc
/usr/local/bin/freesbc init -c /etc/freesbc/freesbc.yaml   # prompts on a terminal; in a script pass --switch etc.
chown root:freesbc /etc/freesbc/freesbc.yaml && chmod 0640 /etc/freesbc/freesbc.yaml
/usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml   # TLS files and addresses
# raise only a cap below the request (UDP socket buffers); never lower a larger one
printf 'net.core.rmem_max = 8388608\nnet.core.wmem_max = 8388608\n' > /etc/sysctl.d/90-freesbc.conf
sysctl -p /etc/sysctl.d/90-freesbc.conf
systemctl enable --now freesbc
journalctl -u freesbc -f
```

On a node of an active/standby pair, do not `enable` the service: the failover manager starts it ([two-node.md](two-node.md)).

`check --deploy --local-addresses` ([cli.md](cli.md#freesbc-check)) opens the TLS, CA and HEP files the way `run` will, checks that the addresses are on this host and warns about a switch with no route, or one reached through another interface than the one that holds `private.ip`; a bad path would otherwise turn into a restart loop under `Restart=on-failure`. It binds no configured port and contacts no peer, so it is safe next to a running instance. Run it on the target host as the `freesbc` user (`sudo -u freesbc`) to prove the service can read the files. The config and any TLS cert and key it names must be readable by the `freesbc` group (`root:freesbc`, mode 0640), so the service can read but not change its own config; `init` writes mode 0600 owned by root, hence the `chown` and `chmod`. To start from the annotated `freesbc.example.yaml` instead of `init`, install it with `install -m 0640 -o root -g freesbc freesbc.example.yaml /etc/freesbc/freesbc.yaml` and edit the addresses.

### Environment file

For `${VAR}` values such as `admin.password_hash`, put `KEY=value` lines in `/etc/freesbc/freesbc.env` (same owner and mode, `root:freesbc` 0640); the unit reads it if present. Pass the same file to `freesbc check`:

```sh
/usr/local/bin/freesbc check -c /etc/freesbc/freesbc.yaml --env-file /etc/freesbc/freesbc.env
```

Do not `. freesbc.env` instead: the shell would expand the `$` in a bcrypt hash. See [cli.md](cli.md#environment-file---env-file) for the supported `EnvironmentFile` syntax.

### UDP socket buffers

Many stock Linux hosts cap socket buffers at 212992 bytes, far below what every UDP SIP socket requests, and the kernel then drops datagrams silently under bursts. The sysctl drop-in in the steps above (`/etc/sysctl.d/90-freesbc.conf`) raises them. Leave out a key that is already larger. It takes effect when the service is started or restarted. Details: [UDP socket buffers](edge.md#udp-socket-buffers).

### Tuning and reload

A bad config or a bind error exits 1 and systemd retries every 5 s, so run `freesbc check` before a restart. The unit's comments cover `LimitNOFILE`, an optional `MemoryMax` with `GOMEMLIMIT`, and dropping the capability when no port is below 1024.

## Reload and signals

The config file is watched; there is no SIGHUP handler. A `shield`, `edge.switch`, `edge.switch_drain`, `edge.switch_carrier_port`, `edge.carriers` or `edge.carrier_sources` edit is validated and applied when the file is saved; a bad edit never takes down the process, because the previous config stays active and the error is logged. Every other key is read once at startup: an edit is logged as a warning and needs `systemctl restart freesbc`. `freesbc reload -c /etc/freesbc/freesbc.yaml` makes the running process load the file again, carrier certificates included, and says whether it took it: run it after replacing a carrier's `ca_file` or client pair, which FreeSBC does not watch. See [Reload classes](config.md#reload-classes).

In a container, mount the directory that holds the config file, not the file: `docker run -v ./freesbc:/etc/freesbc ...`. FreeSBC watches that directory, and a CLI edit renames a new file into place (`config.Watch`, `internal/config/reload.go`; `replaceFile`, `internal/app/configedit.go`). A bind mount of the file itself (`-v ./freesbc.yaml:/etc/freesbc/freesbc.yaml`) pins the file the container started with, and no edit is loaded by itself:

- An edit made on the host in place is not loaded. `freesbc status` says `NOT in sync`, and `freesbc reload` loads it.
- An edit made on the host and saved by a rename, as many editors and `sed -i` do, never reaches the container: it keeps the old file until it restarts. `status` says `in sync` and `freesbc reload` reports success, both with the old content.
- A CLI edit in the container, such as `freesbc carrier add`, fails with `rename ...: device or resource busy` and writes nothing.

On SIGINT or SIGTERM FreeSBC refuses new calls (`503` + `Retry-After: 30`), sends a BYE to both ends of every call still up, waits at most 2 s for the answers, then closes its sockets and releases the media. A call still ringing gets no CANCEL; it is dropped. A second SIGINT or SIGTERM exits at once, also during that wait (the BYEs have gone out by then, but a lost one is not retransmitted). To let calls finish first, [drain the node](#restart-and-upgrade-on-one-node).

## Restart and upgrade on one node

Use this for an upgrade, a rollback, or a restart-only config change when there is one FreeSBC. A renewed top-level `tls` certificate at the same file paths does not need a restart: FreeSBC picks it up automatically within 10 minutes. With a standby node, switch over instead: see [Planned switchover and upgrades](two-node.md#planned-switchover-and-upgrades).

What the drain does on one node ([edge.md](edge.md#admission-and-abuse-controls), Drain mode):

- **New carrier calls are refused** until the restart ends: carrier to switch and switch to carrier both get `503` + `Retry-After: 30`. The switch's gateway goes down or its dialplan falls through, and the carrier sees `503` too. An `OPTIONS` from a carrier source, from the switch to FreeSBC and from the switch to a carrier host also gets `503`, so a carrier that disables a trunk on failed pings may do so; check its policy first. This is a short outage by design. Pick a quiet time, and pause an outbound campaign (such as AI calling) before you start.
- **Client calls are not refused.** Registered-client calls, in both directions, are admitted while draining, and `active_calls` counts every confirmed call, clients included. A client on a long call keeps `active_calls` above 0, so decide the deadline with that in mind.

What a restart loses (all of it is in memory): client bindings (a client that holds a stream connection reconnects and registers again on its own, if its software does; a UDP client's calls are not admitted until it registers, up to its registration interval), the carrier registrations (the switch sends REGISTER again on its own timer; the `fsbc=` token is deterministic, so the same Contact is accepted again, but until then a carrier INVITE naming it is logged at WARN and falls back to the hash pool with the Request-URI unchanged), bans, subscriptions and the drain state (a restart starts not draining). A carrier `OPTIONS` is answered `200` again at once.

The commands below talk to the running process over its local control socket ([cli.md](cli.md#commands-that-ask-the-running-process)). They need root or the service user, and no `admin:` section or password.

**Upgrading from v0.9.7 or older:** that process has no control socket, so `freesbc drain` cannot reach it although the binary on disk is already new. Drain and restart it by the procedure in the `docs/install.md` of the running version's tag. v0.9.8 to v0.10.0 on systemd 219 (CentOS 7) has none either, unless `FREESBC_CONTROL_SOCKET` was set for it, and the new unit helps only after the restart: with an `admin:` section, drain it over the HTTP API (`POST /api/drain`) by the [procedure of v0.9.7](https://github.com/rasonyang/freesbc/blob/v0.9.7/docs/install.md#restart-and-upgrade-on-one-node).

**Upgrading from v0.9.9 or older with Asterisk:** the person must check the switch, because the upgrade does not change it. The Asterisk example of those releases lets a client that sends the name of a carrier endpoint as its `From` user skip digest authentication. If phones or browsers connect, every endpoint without `auth=` in `pjsip.conf` needs `identify_by=header`; the other conditions are in [Switch-side requirements](edge.md#switch-side-requirements). A coding agent asks which switch it is if it does not know, tells the person this before the upgrade and again in its final report, and leaves the change on the switch to them.

1. Note the running version (`freesbc status -c /etc/freesbc/freesbc.yaml`: `freesbc version` prints the binary on disk, not the process) and keep the current binary: `cp -p /usr/local/bin/freesbc /usr/local/bin/freesbc.prev`.
2. Install the new binary: `curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh`, or `... | FREESBC_VERSION=vX.Y.Z sh` for a tag. The running process is not disturbed. As root on systemd the script also rewrites the unit file and runs `systemctl daemon-reload`; it does not restart anything.
3. Check the config with the new binary, as the service user, so a problem fails now and not during the outage: `sudo -u freesbc /usr/local/bin/freesbc check --deploy --local-addresses -c /etc/freesbc/freesbc.yaml` (with an environment file, add `--env-file /etc/freesbc/freesbc.env`; see [Environment file](#environment-file)). Stop here on a failure: nothing has been refused yet.
4. Run the script below. It drains, waits for `active_calls` to reach 0 until its deadline, restarts, and waits for the new process to be ready. At the deadline it stops without restarting and leaves the drain on, and you choose: restart anyway (every call still up is ended with a BYE, as above), or `freesbc drain off -c /etc/freesbc/freesbc.yaml` to go back to normal.
5. Make one test call, through each path you use (carrier and client). If a coding agent operates this host, have it [register the skill](agent-install.md#register-the-skill) again: its copy describes the old version.
6. To roll back, drain first, while the binary on disk still has the command: `freesbc drain on -c /etc/freesbc/freesbc.yaml --wait 5m`. Then install the previous release (`... | FREESBC_VERSION=<previous tag> sh`) or copy `freesbc.prev` back over `/usr/local/bin/freesbc`, repeat step 3, and `systemctl restart freesbc`. A release up to v0.9.7 has no `status`: read `journalctl -u freesbc`. A downgrade needs no config change unless a key was added in between: strict YAML makes the old binary's `check` reject it (an unknown key).

```sh
#!/bin/sh
# Drain, wait for the calls to end, restart, verify. Run as root.
set -eu

CONFIG=/etc/freesbc/freesbc.yaml
DEADLINE=5m      # wait for active_calls to reach 0
READY_WAIT=60s   # wait for the new process after the restart

freesbc status -c "$CONFIG"   # the running version, and the one a restart starts
if ! freesbc drain on -c "$CONFIG" --wait "$DEADLINE"; then
  echo "not restarting; if the drain is on, it stays on" >&2
  echo "restart anyway: systemctl restart freesbc  (ends the calls still up with a BYE)" >&2
  echo "back out:       freesbc drain off -c $CONFIG" >&2
  exit 1
fi

systemctl restart freesbc

freesbc status -c "$CONFIG" --wait "$READY_WAIT"   # "draining: no"
```

The unit has `Restart=on-failure`, so a restart that fails to start is retried every 5 s and `status --wait` runs out: read `journalctl -u freesbc`.

## Uninstall

Stopping the service ends every call it carries (see [Reload and signals](#reload-and-signals)); [drain the node](#restart-and-upgrade-on-one-node) first when calls matter. This removes everything the install script made. As root, on a host where the script prepared the service:

```sh
systemctl disable --now freesbc
rm /etc/systemd/system/freesbc.service
rm -r /etc/systemd/system/freesbc.service.d   # only if `systemctl edit freesbc` made a drop-in
systemctl daemon-reload
systemctl reset-failed freesbc 2>/dev/null || true
rm /usr/local/bin/freesbc                     # $FREESBC_PREFIX/bin/freesbc if the install used a prefix
rm -f /usr/local/bin/freesbc.prev             # the copy the upgrade steps keep
```

Without the service step (macOS, not root, `--no-service`) only the binary was installed: remove it from `$FREESBC_PREFIX/bin` (default `/usr/local/bin`), and delete any `freesbc.yaml` you wrote by hand.

The next steps are separate and optional. Each deletes something the installer or you put there, so do one only when you want that thing gone:

- The configuration: `rm -r /etc/freesbc` removes `freesbc.yaml`, `freesbc.env` (which may hold an `admin.password_hash`) and any certificate or key you stored there. Copy out a certificate you still need first.
- The service user: `userdel freesbc`. `useradd --system` normally creates a `freesbc` group of the same name, and `userdel` removes it with the user; if `getent group freesbc` still prints it afterwards, run `groupdel freesbc`. Remove the user after `/etc/freesbc`, since the directory's group is `freesbc`.
- The socket buffer drop-in: `rm /etc/sysctl.d/90-freesbc.conf`, if you created it from the install script's or `check --deploy`'s suggestion (see [UDP socket buffers](#udp-socket-buffers)). The values it set stay in the kernel until the next boot or `sysctl --system`, and other software on the host may rely on them.
