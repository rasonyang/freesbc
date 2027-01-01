# FreeSBC CLI Reference

This page is the CLI contract.

## Conventions

### Output modes (`--json`)

Every subcommand except `run`, `skill` and `hash-password` accepts `--json`.
Passing `--json` as a flag anywhere in `argv` (before `--`, and not as the
value of another flag such as `-c --json`) selects JSON mode for the entire
invocation, including flag errors and misplaced flags.

With `--json`, `stdout` carries **exactly one line of compact JSON** for every
outcome (`cliWriter`, `cmd/freesbc/cli_output.go`). `stderr` is not part of the
JSON contract. Without `--json`, output is human-readable text and the exit
code is the same.

In that line every character that is not printable is escaped as `\uXXXX`, a
character outside the BMP as a surrogate pair (`app.JSONLine`,
`internal/app/diag.go`), so a terminal cannot act on text a remote party chose.
Printable text, Chinese included, stays as it is, and a parser reads the same
values either way. `jq` without `-a` undoes this: it prints the C1 controls and
the bidirectional overrides raw. With `-a` it escapes all non-ASCII text.

Success envelope:

```json
{"ok":true,"command":"<command>","exit":0,"result":{...},"warnings":[{"code":"...","message":"...","key":"..."}]}
```

Error envelope:

```json
{"ok":false,"command":"<command>","exit":N,"errors":[{"code":"...","message":"...","key":"...","line":N,"column":N,"confirm":"...","hint":"..."}]}
```

Rules:

- `command` is the command and its verb as space-separated words (for example
  `check`, `init`, `version`); an unknown command reports `freesbc`.
- `result` is present when `ok` is `true`, and may accompany `errors` when a
  command computed partial or diagnostic data before failing (for example
  `check --deploy` findings when a check fails, or the diff of an edit a
  guardrail blocked).
- `errors` is present when `ok` is `false`. `exit` is the exit code of its
  first entry (`exitCodeFor`, `cmd/freesbc/cli_output.go`).
- `warnings` is present only when there is at least one warning.
- Missing optional fields are omitted, never `null`. Lists inside `result` are
  always present (empty `[]` when there are no entries).
- `key` is the dotted config key (for example `public.ip`, `edge.switch[0]`).
  `line` and `column` (1-based; `column` counts characters, not bytes) refer to
  the YAML file on disk and are omitted when not applicable. YAML parser and
  strict-decode errors (`yaml_syntax`, `unknown_key`) carry `line` and `column`
  without `key`; `edge.carriers` entry decode errors map to `invalid_config`
  with `key` and `line` without `column`, while other custom unmarshaler errors
  and a recovered decoder panic map to `invalid_config` without `line` or
  `column` (`config.Problems`, `internal/config/problems.go`); validation and
  `${VAR}` errors carry `key` and the `line` of that key, without `column`. A
  key that is not itself in the file has no `line`, even when its section is
  there (`withLines`, `internal/app/apperr.go`).
- Times are RFC 3339 UTC to the second; durations are whole seconds in
  `*_seconds` fields.
- No error message or deploy finding carries an excerpt of the config file or
  an expanded `${VAR}` value (`config.Problems`, `internal/config/problems.go`,
  and `Config.RedactEnv`, `internal/config/expand.go`). The NAT checklist in
  text mode intentionally shows resolved addresses to forward to.
  `admin.password_hash` is always shown as `***`.

### Exit codes

| Exit | Class | Meaning | Next step |
|---|---|---|---|
| 0 | `ok` | Done, or nothing to do (`changed:false`) | Continue |
| 1 | `failed` | Config invalid, check failed, or I/O failed; nothing was written, unless `result.written` is `true` | Read `errors` and fix the input |
| 2 | `usage` | Bad flag, verb, argument or key | Fix the command line |
| 3 | `conflict` | A key, node, carrier or carrier source is missing or already there, or the file changed or is locked | Use `set` or `--if-exists`, or retry |
| 4 | `blocked` | A guardrail refused; nothing was written | `risk`: ask a person, then `--confirm-risk`. `apply_needs_restart`: run without `--apply`, then restart with a person's agreement |
| 5 | `unreachable` | No process answers on the control socket, or it runs another file; nothing was written | Fix `-c`, or follow the `hint`: a healthy process can have no control socket |
| 6 | `not_applied` | The process has not loaded the file, or a wait timed out. After an edit, `result.written` says whether the file was replaced | Inspect reload state and errors |

Only `config`, `carrier` and `switch` commands exit `3` or `4`. The commands that
[ask the running process](#commands-that-ask-the-running-process) and an edit
with `--apply` exit `5`; only `status`, `reload`, `drain` and such an edit exit
`6`. `diag` reports the same codes
as [findings](#freesbc-diag) and exits `0`.

At a hidden password prompt (`hash-password` or interactive `init`), SIGINT,
SIGTERM, SIGHUP and SIGQUIT restore terminal echo before ending the command
with the signal's default action (killed by SIGINT, SIGTERM or SIGHUP; Go's
runtime quit exit on SIGQUIT), with nothing written. A signal inherited as
ignored (such as `nohup`'s SIGHUP) stays ignored. On macOS, `kill %1` does not
end a suspended prompt in the background (Go's runtime does not receive
`SIGTERM` sent while stopped); resume it with `fg` and interrupt with `Ctrl-C`,
or use `kill -9 %1`.

### Error codes

Every `errors[].code` maps to exactly one exit code (`codeExitTable`,
`cmd/freesbc/cli_output.go`). Any code not listed here maps to exit `1`
(`failed`).

| Exit | Codes |
|---|---|
| 1 | `read_failed`, `yaml_syntax`, `unknown_key`, `env_undefined`, `env_malformed`, `invalid_config`, `unsupported_yaml`, `write_failed`, `file_exists`, `check_failed`, `failed` |
| 2 | `usage` |
| 3 | `already_exists`, `not_found`, `file_changed`, `lock_timeout` |
| 4 | `risk`, `apply_needs_restart` |
| 5 | `not_running`, `no_response`, `permission_denied`, `instance_mismatch` |
| 6 | `reload_failed`, `not_in_sync`, `wait_timeout` |

### Warning codes

| Code | Meaning |
|---|---|
| `restart_pending` | The edit changes restart-only keys, or the loaded file does (`reload`, `--apply`); a running process keeps its startup values until it restarts |
| `reload_rejected` | With `restart_pending`: the edit changes switch or carrier keys together with a restart-only key they depend on, such as `private.ip`. A process that started with the previous file refuses the new one as a whole, so neither this edit nor a later one takes effect, `shield` keys included, until it restarts or the edit is undone |
| `base_invalid` | The file does not validate. An edit: it did not before the edit, so the reload class is `unknown`. `config get`: the default of a key the file does not have is unknown |
| `version_mismatch` | `status`, `diag`: the process runs another version than the binary asking |
| `switch_pool_rehash` | The edit changes the set of switch nodes, or of the drained ones, so the users of a removed or drained node and those an added or undrained node takes over move to another node ([Multiple switches](edge.md#multiple-switches-edgeswitch)). Not raised when the file did not validate before the edit |
| `carrier_source_dropped` | The edit stops something from being a carrier source, so its new requests are dropped and struck. A literal `edge.carriers` address is a source on its carrier's transport, an `edge.carrier_sources` prefix on all of them: a removed or moved carrier, a carrier moved from `udp` to `tls`, and a removed or narrowed prefix raise it, unless what remains still covers the addresses. The addresses of a DNS-named carrier are not in the config and raise nothing. Not raised when the file did not validate before the edit |
| `fields_removed` | `carrier set` removes fields it does not name, so their values change to the defaults; the message lists them. A written default such as `transport: udp` is not listed |
| a risk code | A risk let through with `--confirm-risk` |

### Common flags

| Flag | Commands | Notes |
|---|---|---|
| `-h`, `--help` | all commands | Print usage and exit `0` ([below](#help)) |
| `--json` | all commands except `run`, `skill`, `hash-password` | Emit one compact JSON line on `stdout`; unknown flag (text exit `2`) on `run`, `skill`, `hash-password` |
| `-c FILE` | `run`, `check`, `init`, `config`, `carrier`, `switch`, `status`, `reload`, `drain`, `diag`, `calls`, `registrations`, `bans` | Config file path (default `freesbc.yaml`); rejected (exit `2`) on `version`, `docs`, `skill`, `hash-password` |
| `--socket PATH` | `status`, `reload`, `drain`, `diag`, `calls`, `registrations`, `bans`; an edit with `--apply` | The control socket of the process ([below](#commands-that-ask-the-running-process)) |
| `--timeout DURATION` | `status`, `reload`, `drain`, `diag`, `calls`, `registrations`, `bans`; an edit with `--apply` | Time one request may take (default `5s`) |
| `--wait DURATION` | `status`, `reload`, `drain on` | Poll, and bound the whole command (default: ask once; `reload`: `5s`) |
| `--limit N` | `calls`, `registrations`, `bans` | Print at most `N` entries (default `20`) |
| `--control-socket PATH\|off` | `run` | Local control socket path, or `off` to disable (also `FREESBC_CONTROL_SOCKET`) |
| `--env-file FILE` | `check`, `config`, `carrier`, `switch`, `diag` | Load `KEY=VALUE` variables for `${VAR}` expansion without exporting them into the process environment |
| `--dry-run` | `init`, and every `config`, `carrier` and `switch` command that edits the file | Do everything but the write; an edit shows its diff |
| `--confirm-risk CODE[,CODE]` | every `config`, `carrier` and `switch` command that edits the file | Let the named risks through as warnings |
| `--apply` | every `config`, `carrier` and `switch` command that edits the file | Exit `0` only when the change is live ([below](#--apply-is-the-change-live)); not with `--dry-run` |
| `--apply-timeout DURATION` | an edit with `--apply` | Time the process has to load the file after the write (default `5s`) |

Flags come after the command (and its verb, when any), and may appear before or
after positional arguments.
`--` stops flag parsing.

### Help

Help reads no file and asks no process. It has three forms, which print the
same synopses:

| Command line | Prints |
|---|---|
| `freesbc --help` | The synopsis of every command |
| `freesbc carrier --help` | The synopses of one group: `config`, `carrier`, `carrier source`, `switch` or `drain` |
| `freesbc carrier add --help` | The synopsis of one command, with its arguments, then its flags. Verbs with the same arguments share a synopsis (`add\|set`) |

`drain` without a verb is `drain status`, so `freesbc drain --help` prints the
synopsis of the group and then the flags of `drain status`.

In text mode, help that lists flags goes to `stderr`, and the rest to `stdout`.
With `--json`, the text is `result.usage`.

A missing or unknown verb (`freesbc carrier`, `freesbc carrier foo`) is a usage
error (exit `2`). Text mode prints the synopses of the group after the message,
and `--json` the message alone. The argument is not repeated, because it can be a
`KEY=VALUE` with a secret.

### Unknown commands

An unknown command is a usage error (exit `2`). Text mode says so before the
usage page, and likewise when a flag comes before the command. The argument is
not repeated, because it can be a secret typed without its command.

`start`, `stop` and `restart` are not commands either: FreeSBC does not control
its own service. The answer is the same on every host, whatever follows the
name, and has no usage page: `message` says that there is no such command, and
`hint` names `systemctl start freesbc`, `systemctl stop freesbc` or
`systemctl restart freesbc`. The last two end the calls in progress. For a host
without a freesbc service, the hint says what to do with `freesbc run` instead.

### Environment file (`--env-file`)

`--env-file FILE` reads the simple subset of systemd's `EnvironmentFile`
(`config.LoadEnvFile`, `internal/config/envfile.go`):

- One `KEY=VALUE` per line (`KEY` matches `[A-Za-z_][A-Za-z0-9_]*`).
- Blank lines and lines starting with `#` or `;` (after leading spaces or tabs)
  are skipped.
- Whitespace around `=` and trailing whitespace on the line (including after a
  closing quote) is trimmed, as in systemd `EnvironmentFile`.
- One pair of surrounding single (`'...'`) or double (`"..."`) quotes is
  stripped from `VALUE` (spaces inside the quotes are kept); `$` inside values
  (such as bcrypt hashes) is never expanded.
- Not supported (unlike full systemd `EnvironmentFile`): backslash line
  continuations, backslash escapes inside quotes, and multi-line quoted values.
- Any unreadable line returns an `env_malformed` error without echoing any
  value; an unreadable file returns `read_failed`.
- A value in the file wins over the same variable in the process environment.

### Editing the config file

Every command that changes the config file runs one transaction (`editConfig`,
`internal/app/configedit.go`). It edits the file the way an editor does: the
running process takes no part, and its watcher reloads the new file. With
`--apply` the command also asks the process, but never triggers a reload.

1. Follow symlinks to the regular file `-c` names and take an exclusive
   `flock` on it, waiting at most 5 s (`lock_timeout`). Edits by FreeSBC
   commands therefore never overwrite each other. The lock is taken on a
   descriptor opened for reading, which Linux NFS is expected to refuse (not
   tested): the command then fails with `write_failed`, also with `--dry-run`.
   Keep the file on a local filesystem.
2. Read it and change only the lines of the edited keys (`internal/yamledit`).
   A YAML shape that cannot be edited safely, such as an anchor on the way to
   the key, is refused (`unsupported_yaml`). When nothing changes, the command
   ends with `changed:false` and does not touch the file.
3. Validate the whole result with the same rules as `check`. `${VAR}`
   references need their variables, from the environment or `--env-file`.
4. Evaluate the risks (`config.EditRisks`, `internal/config/editrisks.go`). An
   edit raises the risks the new config has and the old one had not. Each one
   is an error with code `risk` and its own code in `confirm`, and the command
   exits `4`. `--confirm-risk CODE` turns it into a warning; it never skips
   validation. An unknown code is a usage error, and a code that is not raised
   is ignored. The risks (`config.RiskRules`):

   | Code | Raised for |
   |---|---|
   | `switch_public_address` | a switch node whose address is not private (RFC 1918, IPv6 ULA), CGNAT or loopback |
   | `carrier_non_public_address` | a carrier's literal IP that a DNS answer could not contribute (`carrierAddrPolicy`, `internal/edge/carrierclamp.go`): unspecified or `0.0.0.0/8`, multicast or broadcast, link-local; loopback, unless `public.ip` or `public.bind` is loopback; private, ULA or CGNAT, unless `public.ip` is private or CGNAT |
   | `carrier_own_address` | a carrier's literal IP is `public.ip`, `public.bind`, `private.ip` or a switch node's IP, on a port validation lets through. Not raised for a loopback address while the public plane is on loopback. A carrier raises one of the two address risks, never both |
   | `carrier_source_wide` | an `edge.carrier_sources` entry wider than /24 (IPv4) or /48 (IPv6) |
   | `carrier_source_own_address` | an `edge.carrier_sources` entry covers `public.ip`, `public.bind`, `private.ip` or a switch node's IP, or loopback unless the public plane is on loopback |

   They are properties of the config, not of a command: `config set
   public.ip=...` from a private to a public address raises
   `carrier_non_public_address` for a private carrier that was fine before. A
   risk the file already has blocks no edit; a new instance of it does. For an
   address risk, a carrier and its address are one instance, so a carrier that
   already has one raises it again only with another address. For
   `carrier_source_wide`, a prefix is one. For `carrier_source_own_address`, a
   prefix and one address it covers are one, and a prefix and loopback are one
   more, so a
   `switch add` inside a prefix the file already has is raised, and an edit that
   only takes a covered address away raises nothing.

5. Write a temporary file beside it with the same mode, owner and group and
   `fsync` it. Then compare the file on disk with the one that was read
   (`file_changed`) and at once rename the new file over it. An editor does not
   take the lock, so a save in the very short time between the comparison and
   the rename is still lost. A symlink stays a symlink. No backup is left.
   SIGINT, SIGTERM or SIGHUP before the rename removes the temporary file and
   ends the command with `failed`, nothing written. The next write removes a
   `.<file name>.<digits>.tmp` that a killed edit (SIGKILL) left behind.

Only the mode, owner and group are kept. ACLs and other extended attributes are
not: a service user that reads the file through `setfacl` loses access until the
ACL is set again.

The reload class compares the file before and after the edit and nothing else.
`hot` does not prove that the change is live. A process can refuse the file for
reasons that the command does not see, for example:

- It still runs with an older startup config that an earlier edit changed.
- The file has a `${VAR}` that is not in the environment the process started
  with. `--env-file` serves this command only, and a variable added to the
  service's env file reaches the process at its next restart. Until then, or
  until the reference is removed, it refuses every later edit too, `shield` keys
  included.
- A TLS file of a carrier, such as its `ca_file`, cannot be loaded.
  `check --deploy` finds this.

`--apply` waits for the answer. Later, [`freesbc reload`](#freesbc-reload) loads
the file again and gives it.

Writing needs write access to the directory of the config file. In the
packaged layout (`/etc/freesbc`, config `root:freesbc` 0640) that is root.

JSON `result` of an edit (`EditResult`, `internal/app/configedit.go`):

| Member | Meaning |
|---|---|
| `changed` | Whether the edit changes the file |
| `written` | Whether the file was replaced. `false` with `--dry-run` or when a guardrail blocked the edit. `true` beside a `write_failed` error means the new file is in place but its directory could not be synced |
| `path` | The config file, absolute, symlinks not resolved |
| `reload` | `class`: `none`, `hot`, `restart` or `unknown`; `keys`: the restart-only keys of class `restart`, else `[]` ([Reload classes](config.md#reload-classes)). With `--apply` also `applied`, whether the change is live, and `restart_required`, the process's own list of keys that wait for a restart (`[]` when it was not asked) |
| `diff` | With `--dry-run` or when a guardrail blocked the edit: for each changed range, `@@ line N` (the first changed line in the file on disk), then its `-` and `+` lines |

#### `--apply`: is the change live

With `--apply`, exit `0` means that the running process has loaded exactly the
bytes this command wrote, and that no key it names waits for a restart. The
process is found as for [`status`](#commands-that-ask-the-running-process).
Without `--apply`, the flags `--apply-timeout`, `--socket` and `--timeout` are
usage errors.

Before the write, and with nothing written:

| Refusal | Exit |
|---|---|
| The file on disk does not validate: its problems. Repair it without `--apply` | 1 |
| The edit is of class `restart`: `apply_needs_restart` for each key, after any `risk`. It cannot be confirmed | 4 |
| No process answers, or it runs another file | 5 |
| The process does not watch its file, or a key the command names was changed earlier and still waits for a restart: `apply_needs_restart` | 4 |

The class compares with the file, not with the process: an edit that takes back
a staged restart-only change is refused too. Run it without `--apply`, then run
`freesbc reload`.

After the write the file is unlocked, so other edits can run, and the command
asks every 200 ms for at most `--apply-timeout`. It judges the process on the
bytes it wrote, not on what the file holds by then. A failure leaves the file as
written, there is no rollback, and is always exit `6`:

- `reload_failed`: the process refused the file, or did not apply all of it. Its
  problems follow. `--apply` never asks for a load: when the file was refused
  over something outside the YAML, such as a carrier's `ca_file`, fix that and
  run [`freesbc reload`](#freesbc-reload), as the hint says.
- `not_in_sync`: the process did not load the file in time, stopped answering or
  was replaced by one that runs another file; or it loaded the file, and a key
  the command names turned out to wait for a restart. When another writer
  followed within the watcher's 200 ms, the process loads only the later file:
  the hint says so, and `freesbc reload` loads the current file and answers for it.

An edit that changes nothing (`changed:false`) is judged in the same way on the
file as it is, so the same command run again answers whether it is live. It
fails with `written:false`, and needs the watcher only when the file is not
loaded yet. Changes to other keys that wait for a restart do not fail a command:
they are the warning `restart_pending`.

## Commands

### `freesbc run`

```sh
freesbc run [-c freesbc.yaml] [--control-socket PATH|off]
```

Start the SBC with the config file at `-c`. Logs go to `stderr` as `slog` text
lines.

In every run (with or without an `admin:` section), FreeSBC listens on a local
Unix control socket authorized by OS peer credentials (uid 0 or the process's
effective uid, mode 0600; Linux and macOS only). Its path is chosen by
`admin.ControlSocketPath` (`internal/admin/controlsocket.go`), in order:

1. `--control-socket PATH` (`off` disables the socket).
2. `FREESBC_CONTROL_SOCKET` (`off` disables the socket). The packaged unit sets
   it to `/run/freesbc/control.sock`.
3. `control.sock` inside `$RUNTIME_DIRECTORY` (systemd sets it for a unit with `RuntimeDirectory=`, but systemd 219 does not).
4. `.<config base name>.sock` beside the absolute `-c` path (symlinks not resolved).

A bind error or a path longer than the OS limit (103 bytes on macOS, 107 on
Linux) logs a warning (`cannot bind control socket` for a bind error) naming
`--control-socket` and the process continues
running without a control socket.

### `freesbc check`

```sh
freesbc check [-c freesbc.yaml] [--deploy [--local-addresses]] [--env-file FILE] [--json]
```

Parse and validate the config file without starting FreeSBC.

- Plain `check` parses YAML strictly, expands `${VAR}`, applies defaults and
  runs all schema and cross-reference validations. It opens no TLS file and
  binds no socket.
- `--deploy` also loads every TLS certificate/key pair (`tls`, TLS carriers'
  client pairs, `hep.tls`), carrier CA files and HEP CA files, reporting each
  certificate's subject, SANs, issuer and expiry (expired is an error; under 30
  days is a warning). On Linux it also notes `net.core.rmem_max` and
  `net.core.wmem_max` caps below the UDP SIP buffer request without failing.
- `--local-addresses` (requires `--deploy`, else exit `2`) checks that
  `public.bind` and `private.ip` are assigned to local interfaces on this host.
  It also warns, once per node, about an `edge.switch` node toward which the
  kernel picks a source address on another interface than the one that holds
  `private.ip` (in the single-IP layout, the shared address): the finding has
  severity `warning` and the key `edge.switch[N]`, and names the switch, that
  source and the interface that holds it, or says that there is no route to
  the switch. A source on `private.ip`'s own interface draws nothing, so a
  second or floating address there is quiet, and a return path that fails for
  such an address is not found. The lookup connects a UDP socket, which sends
  no packet. It does not change the exit status: a VPN or a policy route can
  make another interface intended. A switch on this host never warns, and a
  `private.ip` that is not on this host gets only its error.
- `--env-file FILE` supplies `${VAR}` values during expansion. An undefined
  `${VAR}` returns code `env_undefined` with a `hint` pointing to `--env-file`.

JSON `result`:

- Without `--deploy`: `path` (string) and `nat_forwards` (array of
  `{proto, ports, to?, label}` from `Config.NATForwards`, empty `[]` outside
  NAT mode).
- With `--deploy`: adds `findings` (array of `{severity, key, message}` where
  `severity` is `ok`, `warning` or `error`) and `certificates` (array of
  `{key?, subject, sans, issuer, not_after}`). Non-fatal deploy warnings
  (certificates expiring within 30 days, low Linux UDP socket buffer caps, a
  switch not reached over `private.ip`'s interface) are
  reported in `result.findings` with `severity: "warning"`, not in top-level
  `warnings`. Any failed finding sets `ok: false`, exit `1`, and emits one
  `check_failed` entry per failure in `errors` alongside `result`.

### `freesbc init`

```sh
freesbc init [-c freesbc.yaml] [--non-interactive] [--dry-run] [--json] \
  [--switch IP[:port]] [--private-ip IP] [--public-ip IP] [--public-bind IP] \
  [--udp-port N] [--rtp FIRST-LAST] [--no-public-lookup]
```

Write a minimal validated config file. The prompts, the environment variables
and the detected defaults are in [install.md](install.md#freesbc-init).

- Refuses to overwrite an existing file (exit `1`, code `file_exists`), except
  under `--dry-run`.
- `--non-interactive`: never prompts and never reads `stdin`, even when `stdin`
  is a terminal. `--json` implies `--non-interactive`.
- `--dry-run`: validates the generated config and prints the YAML it would
  write to `stdout` without creating or modifying any file (interactive prompts
  go to `stderr` so `stdout` stays valid YAML, and the interactive admin
  password prompt is skipped so no password hash is ever printed).

JSON `result`: `path`, `written` (bool), `nat_forwards` (array, empty `[]`
outside NAT mode), and `yaml` (present under `--dry-run`).

### `freesbc config get`

```sh
freesbc config get KEY [-c freesbc.yaml] [--env-file FILE] [--json]
```

Print one key of the config file. It takes no lock and works on a
file that does not validate.

`KEY` is a dotted path of the schema ([config.md](config.md)), such as
`edge.listen.udp`, or a section such as `shield`. One carrier is not
a key: read `edge.carriers`. Any other name is a usage error.

JSON `result`:

- `key`, and `set`: whether the file has the key. A key that is not set is not
  an error.
- `value`: the value as written, so `${VAR}` stays a reference. A mapping or a
  list is JSON. Left out for a key that is there without a value (`tls:`).
  Anchors, aliases and merge keys are resolved. `.inf` and `.nan`, for which
  JSON has no number, are strings.
- `line`: the line of the key. Left out when an anchor, an alias, a merge key or
  a tag hides it.
- `default`: for a key the file does not have, the value the loaded config has
  instead, in a form `config set` accepts. Left out with the warning
  `base_invalid`, which says why, when the file does not validate. Also left out
  when the config holds no value for the key. Then the key is off,
  or what applies is worked out elsewhere: without `edge.advertise.udp` the
  listen port is advertised, and without `edge.switch_carrier_port` each node's
  own port is used.

Text mode prints the value or the default on `stdout`, a mapping or a list as
the JSON line described under "Output modes", and says on `stderr` when the key
is not in the file.

### `freesbc config set`

```sh
freesbc config set KEY=VALUE... [-c freesbc.yaml] [--dry-run] \
  [--confirm-risk CODE[,CODE]] [--env-file FILE] [--json] \
  [--apply [--apply-timeout DURATION] [--socket PATH] [--timeout DURATION]]
```

Write one or more scalar keys in one edit, so keys that need each other, such
as `tls.cert` and `tls.key`, can be set together. See
[Editing the config file](#editing-the-config-file). `result` adds `set`, an
object of each key and its value.

- The value is written as the key's type: a string, an integer, or `true` or
  `false`. A value of another type is a usage error.
- `KEY=-` reads the value from one line of `stdin` (at most 4096 bytes), for
  one key per command. It is a usage error when `stdin` is a terminal or empty.
- `admin.password_hash` is accepted only as `admin.password_hash=-` or as one
  `${VAR}` reference, never as a hash on the command line:
  `printf '%s' "$PW" | freesbc hash-password | freesbc config set admin.password_hash=-`.
- `edge.switch` and `edge.switch_drain` are usage errors here and in `config unset`: use
  [`freesbc switch`](#freesbc-switch), and `edge.carriers` with everything under
  it and `edge.carrier_sources`: use [`freesbc carrier`](#freesbc-carrier). So
  is `edge`. `admin.allowed_hosts` is one too: edit it by hand and run
  `freesbc check`.

### `freesbc config unset`

```sh
freesbc config unset KEY... [--if-exists] [-c freesbc.yaml] [--dry-run] \
  [--confirm-risk CODE[,CODE]] [--env-file FILE] [--json] \
  [--apply [--apply-timeout DURATION] [--socket PATH] [--timeout DURATION]]
```

Remove keys or whole sections in one edit. A
key the file does not have is `not_found` (exit `3`) and nothing is written;
`--if-exists` accepts it. `result` adds `unset`, the list of keys removed.

### `freesbc switch`

```sh
freesbc switch list
freesbc switch get IP:PORT
freesbc switch add IP:PORT...
freesbc switch set IP:PORT...
freesbc switch delete IP:PORT... [--if-exists]
freesbc switch drain IP:PORT...
freesbc switch undrain IP:PORT...
freesbc switch update [--add-node IP:PORT]... [--remove-node IP:PORT]... \
  [--drain-node IP:PORT]... [--undrain-node IP:PORT]... \
  [--carrier-port N | --no-carrier-port]
```

Read and change the switch pool of the config file:
[`edge.switch`](config.md#edgeswitch),
[`edge.switch_drain`](config.md#edgeswitch_drain) and
[`edge.switch_carrier_port`](config.md#edgeswitch_carrier_port). Every verb
takes `-c`, `--env-file` and `--json`; all but `list` and `get` run
the transaction of [Editing the config file](#editing-the-config-file) and take
its flags.

- `list` prints the nodes in file order, the drained ones and the carrier port.
  `get` prints one node and whether it is drained, or is `not_found`.
- `add` appends nodes. A node that is in the pool is `already_exists`.
- `set` makes the pool exactly these nodes. Nodes that stay keep their place and
  spelling and new ones are appended, so the same nodes in another order are
  `changed:false`.
- `delete` removes nodes. A node that is not in the pool is `not_found`, unless
  `--if-exists`. The last node cannot be removed (`invalid_config`).
- `drain` takes nodes out of service for
  [maintenance](edge.md#multiple-switches-edgeswitch) and `undrain` brings them
  back. A node already in that state is no error (`changed:false` when all are);
  one that is not in the pool is `not_found`. At least one node must stay
  undrained (`invalid_config`). A node that `set`, `delete` or `update` removes
  leaves the drain in the same write; one that stays keeps it.
- `update` makes several changes in one edit, such as a node swap. It is not
  idempotent: `--add-node` fails as `add` does and `--remove-node` as `delete`
  does. `--drain-node` and `--undrain-node` work as `drain` and `undrain`, also
  on a node the same command adds. `--no-carrier-port` removes `edge.switch_carrier_port`, so each node's
  own port is used; without the key it changes nothing.

A node is its address and port, however the file spells it:
`[::ffff:10.0.0.1]:5060` is `10.0.0.1:5060`, and a `${VAR}` entry is the node
it expands to. Such an entry stays a reference in the file and in the output.
While the variable of an entry has no value, a node that is not found
elsewhere in the pool is `env_undefined`, not `not_found`.

An argument that is not a literal `IP:port`, a node named twice in one command,
`--drain-node` with `--undrain-node` or `--remove-node` for the same node,
`--carrier-port` outside 1-65535 or together with `--no-carrier-port`, and
`update` without a change are usage errors. `list` and `get` work on a file that
does not validate, and the other verbs repair one when the result validates.
`set` then also replaces an entry that is no address, or whose variable has no
value.

JSON `result` (`SwitchPool` and `SwitchNode`, `internal/app/switchpool.go`):

- `list`: `nodes`, a list of strings as written, `draining`, those of them that
  are drained, and `carrier_port`, left out when the file does not set it. An
  edit adds the pool it leaves in the same form as `switch`, with
  `started_draining` and `stopped_draining` when it changed the state of nodes.
- `get`: `node` as written, `key` (such as `edge.switch[0]`), `line` and
  `draining`.

```sh
freesbc switch update --add-node 10.77.0.12:5060 --remove-node 10.77.0.10:5060 --dry-run
```

### `freesbc carrier`

```sh
freesbc carrier list
freesbc carrier get NAME
freesbc carrier add NAME --host HOST[:PORT] [--transport udp|tcp|tls] \
  [--srtp off|optional|required] [--ca-file F] [--client-cert F --client-key F]
freesbc carrier set NAME --host HOST[:PORT] [--transport udp|tcp|tls] \
  [--srtp off|optional|required] [--ca-file F] [--client-cert F --client-key F]
freesbc carrier update NAME [--host HOST[:PORT]] [--transport udp|tcp|tls] \
  [--srtp off|optional|required] [--ca-file F] [--client-cert F --client-key F] \
  [--no-ca-file] [--no-client-cert]
freesbc carrier delete NAME [--if-exists]
freesbc carrier source list
freesbc carrier source add PREFIX...
freesbc carrier source set PREFIX...
freesbc carrier source delete PREFIX... [--if-exists]
```

Read and change the carriers of the config file:
[`edge.carriers`](config.md#edgecarriers) and
[`edge.carrier_sources`](config.md#edgecarrier_sources). Every verb takes `-c`,
`--env-file` and `--json`; `add`, `set`, `update` and `delete` run the
transaction of [Editing the config file](#editing-the-config-file) and take its
flags.

- `list` prints every carrier, sorted by name. `get` prints one, or is
  `not_found`.
- `add` creates a carrier. A name that is there is `already_exists`.
- `set` makes the entry exactly what the flags say, and creates it when it is
  not there. Fields that are not named are removed; when that changes what one
  stands for, the warning `fields_removed` lists them, so a `set` that turns a
  `tls` carrier into a `udp` one says so.
- `update` changes only the named fields of an existing entry.
  `--no-ca-file` removes `ca_file`, `--no-client-cert` removes `client_cert`
  and `client_key`.
- `delete` removes a carrier; a missing one is `not_found`, unless
  `--if-exists`. Deleting the last leaves `carriers: {}`. There is no rename:
  delete and add, and change the switch's dialplan, which sees the name in
  `X-FreeSBC-Carrier`.
- `source add` appends prefixes; one that is listed is `already_exists`.
  `source set` makes the list exactly these, `source delete` removes them
  (`not_found` unless `--if-exists`). When the last entry goes, the key is
  removed. An entry is an IP or a CIDR and is compared as the prefix it stands
  for: `10.0.1.5/16` is `10.0.0.0/16`, and `192.0.2.1` is `192.0.2.1/32`.
  Order means nothing, and entries that stay keep their place, spelling and
  comment.

The entry is written in the short form `name: host[:port]` when it has only a
host and every other field is at its default, and as a mapping otherwise.
`update` changes the form when the first other field appears or the last one
goes; a hand-written mapping with nothing but defaults stays a mapping. While an
entry stays a mapping, a change touches only the lines of the changed fields. A
change of form keeps the comment on the key's line and may drop comments inside
the entry.

Whether an entry changes is decided field by field on what it stands for: a host
is compared without case or a trailing dot, an absent `transport` is `udp` and
an absent `srtp` is `off`, so `set` over `{host: 203.0.113.5, transport: udp}`
with `--host 203.0.113.5` is `changed:false`. A written port is part of the
value, also the default one: `host` and `host:5060` differ.

A `${VAR}` is the value it expands to: it is compared by that value, stays a
reference in the file and is shown as written. `--host`, `--ca-file`,
`--client-cert`, `--client-key` and a `PREFIX` accept one and write it as a
reference. While the variable of a source has no value, a prefix that is not
found elsewhere in the list is `env_undefined`, not `not_found`.

`add` and `set` without `--host`, `update` without a change flag or with a flag
and its `--no-` form, an empty flag value, a prefix named twice in one command,
and a `PREFIX` that is neither an IP, a CIDR nor a `${VAR}` are usage errors. A
bad name, host, transport or combination of fields is the validator's
`invalid_config`. `list` and `get` work on a file that does not validate, and
the other verbs repair one when the result validates.

JSON `result` (`CarrierEntry`, `CarrierEntries` and `CarrierSources`,
`internal/app/carrieredit.go`):

- An entry: `name`, `host` as written, the effective `transport` and `srtp`,
  `ca_file`, `client_cert` and `client_key` when set, and `form` (`string` or
  `mapping`). `get` is one entry, `list` is `carriers`. An edit adds the entry
  it leaves as `carrier`; `delete` adds the one it removed.
- `source list`: `sources`, a list of strings as written. A source edit adds
  the list it leaves as `sources`.

```sh
freesbc carrier add mobile --host 198.51.100.10:16060 --apply
freesbc carrier update secure --srtp optional --dry-run
```

### Commands that ask the running process

`status`, `reload`, `drain`, `calls`, `registrations` and `bans`, and an edit
with [`--apply`](#--apply-is-the-change-live), ask the process over its
[control socket](#freesbc-run), so they need no `admin:` section and no
password, and run as root or as the user `freesbc` runs as. For the
six, `-c` names the instance, and `status` and `reload`
hash its bytes to compare them with what the process loaded.

- **Socket:** `--socket PATH`; else `FREESBC_CONTROL_SOCKET`; else
  `/run/freesbc/control.sock` and then `.<config base name>.sock` beside the
  absolute `-c` path, tried in that order on every attempt
  (`admin.ControlSocketCandidates`, `internal/admin/controlsocket.go`).
- **Instance:** a process is used only when the `config_path` it reports and
  `-c` are the same file. A `-c` file that does not exist matches nothing.
- [`diag`](#freesbc-diag) asks over the same socket, by the same two rules,
  and reports what follows as findings instead.
- **Exit 5** for all of them: `not_running` (no control socket answered; the
  process may still run, and the `hint` names the two cases of a healthy
  process without a socket), `no_response`, `permission_denied`
  (run as root or as the service user) and `instance_mismatch` (the message
  names the file the process runs).
- **`--wait DURATION`** asks again every 200 ms until the command's condition
  holds, through failures to reach the process, so a process that starts later
  is found. It bounds the whole command, also when the process accepts the
  connection and never answers; only `status`, once it has seen `ready`, reads
  the rest under `--timeout` alone. Without it `status` and `drain on` ask
  once; `reload` always waits ([its rule](#freesbc-reload)).
- A member a process does not send is never good news: without `ready` it is
  not ready, without `sha256` not in sync.

### `freesbc status`

```sh
freesbc status [-c freesbc.yaml] [--wait DURATION] [--socket PATH] [--timeout DURATION] [--json]
```

Report the running process. JSON `result` (`StatusResult`,
`internal/app/runtimectl.go`):

| Member | Meaning |
|---|---|
| `version` | The version of the process |
| `binary_version` | The version of this binary, only when it differs (warning `version_mismatch`) |
| `pid`, `started`, `uptime_seconds`, `config_path` | The process |
| `ready` | Every SIP socket is bound and served |
| `draining`, `active_calls` | [Drain](#freesbc-drain) state and confirmed calls |
| `ports` | `{in_use, total}` RTP port pairs |
| `registrations` | Live client bindings |
| `health` | `status` (`ok`, `degraded`, `critical`) and `conditions`, the ids of at most 10 active conditions, worst first |
| `reload` | `in_sync` (the process has loaded the file on disk), `watching` (it loads edits), `last_ok` (left out before the first reload), `restart_required` |

Exit 0 says the process answered, not that it is well: read `ready`, `health`
and `reload.in_sync`. With `--wait` the command returns once `ready` is true.
When the time runs out it is the exit 5 error if nothing answered, and
`wait_timeout` (exit 6) if the process answered but is not ready.

### `freesbc reload`

```sh
freesbc reload [-c freesbc.yaml] [--wait DURATION] [--socket PATH] [--timeout DURATION] [--json]
```

Make the running process load its config file again, wait for that load and
report it. It loads the YAML and the `ca_file`, `client_cert` and `client_key`
of every `tls` carrier, also when no byte of the YAML changed: this is how a
carrier certificate that was missing or has been renewed goes live. The next
connection FreeSBC dials uses the new files; open connections, calls and the
DNS answers of unchanged carriers are kept. A saved edit is still loaded by the
watcher without this command. To ask without loading, use
[`status`](#freesbc-status): `reload.in_sync`, which compares the YAML alone and
says nothing about a renewed certificate file.

The request carries no path, config or option, and only the control socket
serves it. Validation and the rules for switch nodes and carriers are those of
any reload, and restart-only keys stay restart-only. The top-level `tls` pair
has its own check, and the `hep` files are read at startup only.

| Outcome | Exit |
|---|---|
| Loaded. `result` is `status`'s `reload` object. Loaded is not live: when `restart_required` is not empty, the warning `restart_pending` names the keys | 0 |
| `failed`: the process still runs a version that cannot reload on request (after an upgrade, before its restart). Nothing was loaded | 1 |
| No process answered: the errors of [exit 5](#commands-that-ask-the-running-process) | 5 |
| The load was refused, or published and not fully applied: `reload_failed` first, then the process's problems with their own codes, keys and lines. A refused load leaves the running configuration as it is, also when the YAML is the one it runs, and the health condition `config_reload_failed` stays until a reload succeeds | 6 |
| `not_in_sync`: the process does not watch its file, so only a restart loads it; or it took the request and gave no answer in time, and may still load the file (run the command again with a longer `--wait`); or the file changed while it was being loaded | 6 |

`--wait` bounds the whole command, 5 s by default, or `--timeout` when that is
longer and `--wait` is not given; zero or less is a usage error. A process that
cannot be reached is tried again until then. A request that may have reached
the process is not sent again. `--timeout` bounds the status request that finds
the process, not the load. Each candidate socket has at most an equal share of
`--wait` for that request.

A refused load stays refused: a file event for the same bytes, such as one from
a save just before the command, checks the carrier files the same way, until a
reload succeeds.

### `freesbc drain`

```sh
freesbc drain [status|on|off] [-c freesbc.yaml] [--socket PATH] [--timeout DURATION] [--json]
freesbc drain on [--wait DURATION]
```

Read or change [drain mode](edge.md#admission-and-abuse-controls), in which the
edge refuses new carrier calls. `drain` alone is `drain status`. The JSON
`result` is `draining`, `since` (left out when not draining) and `active_calls`.

`drain on --wait` then polls until `active_calls` is 0. When the time runs out
it is `wait_timeout` (exit 6) and **the drain stays on**; `drain off` leaves it.
It is `failed` (exit 1) if drain is left while it waits. `active_calls` counts
confirmed calls only, and calls of registered clients are still admitted while
draining. Nothing stops or restarts the process.

### `freesbc diag`

```sh
freesbc diag [-c freesbc.yaml] [--env-file FILE] [--socket PATH] [--timeout DURATION] [--json]
```

One bounded report of what is wrong, or that FreeSBC sees nothing wrong, from
the config file, the host and, when one answers, the running process
(`app.Diag`, `internal/app/diag.go`). It sends nothing on the network, DNS
lookups included, opens no TLS file and writes nothing.

**Exit 0 whenever the report was produced**, whatever it says. A missing or
unreadable file, no process, `permission_denied`, `instance_mismatch`,
`no_response` and a process that goes away halfway are findings. A bad flag is
exit `2`.

A **finding** is something wrong now, `{severity, code, message, key?, hint?}`:
`severity` is `critical` or `degraded`, critical first, and `code` is an [error
code](#error-codes) or the id of a health condition ([design.md
§13.6](design.md#136-health-conditions)). One fact is one finding: the other members
hold its detail. A counter is evidence, never a finding, and so is a capped
UDP socket buffer.

| Finding | Severity |
|---|---|
| Each active health condition, under its id | its own |
| `not_running`, `no_response`. A path that did not answer is `no_response` whatever the other paths say, also beside a process that answers | `critical` |
| `permission_denied`, `instance_mismatch` | `degraded` |
| The file does not validate or cannot be read, under its first problem's code. When the process refused these very bytes (`reload.failed_sha256`), `config_reload_failed` stands for it instead | `critical`, or `degraded` while a process still runs the previous config |
| `env_undefined`: this command has no value for a `${VAR}`, so it did not validate the file (pass `--env-file`). The runtime part runs all the same | `degraded` |
| `--env-file` was not read (`read_failed`, `env_malformed`) | `degraded` |
| `not_in_sync`: the process has not loaded the file on disk. A `config_reload_failed` about other bytes says it was an earlier state; one without `reload.failed_sha256` says the process could not read the file (check its owner and mode). Neither replaces it | `degraded` |
| `failed`: the process is not ready | `critical` |
| `failed`: one route could not be read | `degraded` |

JSON `result` (`DiagResult`, `internal/app/diag.go`), `findings` first:

| Member | Meaning |
|---|---|
| `findings` | A list, as below |
| `version` | The version of this binary (the process's differs: warning `version_mismatch`) |
| `runtime_part` | `complete`, `incomplete` (the process stopped answering, or a route failed) or `missing` (no process) |
| `config` | `path` and `problems`, the list of what [`check`](#freesbc-check) says |
| `sockets` | The [socket paths](#commands-that-ask-the-running-process) tried, `{path, code?, message?}`; the one that answers has no `code` |
| `udp_buffers` | On Linux, the `rmem_max` and `wmem_max` caps of `check --deploy` |
| `runtime` | Left out without a process. `version`, `pid`, `started`, `uptime_seconds`, `config_path`, `ready`, `active_calls`, `ports`, `draining`, `registrations`, `health` (the status alone) and `reload` as in [`status`](#freesbc-status), where `reload` has `in_sync`, `watching`, `last_ok`, and the lists `restart_required` and `problems` |

`runtime` also has, each left out when it was not read:

| Member | Meaning |
|---|---|
| `conditions` | The active health conditions, `{id, severity, since, detail?}`; the message is the finding's |
| `events` | The last 5 of the health history, `{time, id, event, severity, message?}`. A `config_reload_failed` event has no message; the other messages are text of the process ([Secrets](#freesbc-diag)) |
| `switch_nodes` | The nodes cooling down, `{address, cooldown_remaining_seconds, last_failure?, draining, retiring}`. A [drained](#freesbc-switch) node is listed too, and is no finding |
| `carriers` | The carriers whose DNS lookup is failing, `{name, host?, transport, address_count, expires_at?, last_error?}`; `expires_at` is the next retry |
| `tls` | `{loaded}`, and with a certificate `not_after`, `expired`, `expiring_soon`, `disk_differs`, `disk_error` |
| `counters` | Of a fixed list of `/metrics` counters (`diagCounters`), those that are not zero: `name` and the list of its 5 largest label sets, `{labels?, value}`. They count since the process started, so read them beside `uptime_seconds` |

**Bounds.** The JSON line is at most 16 KiB. A list is
`{"total":N,"returned":N,"truncated":bool,"items":[...]}` with a fixed cap, cut
further when the line would be too long, and every text is cut at 200 bytes.
A process that accepts the connection and never answers costs `--timeout` once
for each socket path; after a request that gets no answer nothing more is
asked.

**Secrets.** Password hashes are masked. Text of the process (the messages of
health conditions, events and reload problems, `detail`, `last_error`,
`disk_error`, a carrier's `host`) is shown only when this command can tell
which `${VAR}` values it may hold: the process runs the file as it is on disk
(a reload it refused leaves that so, one it applied only in part does not),
`reload.restart_required` is empty, the file decodes and every `${VAR}` has a
value here (pass `--env-file`; one that was given and not read leaves none). The values are then replaced by the references,
also where the process writes a host without its port, in lower case or without
a trailing dot, or an address in its canonical form. Otherwise that text is left
out; codes, ids and addresses of switch nodes stay. One case cannot be told
from here: a variable whose value changed, in the env file or the environment,
since the process started. The process still holds the old value, and it is
shown as it is.

The message of `config_reload_failed` is never repeated.
`runtime.reload.problems` has the codes, keys and lines of what the process
found, and `config.problems` says why when this command could validate the
file.

### `freesbc calls`, `registrations` and `bans`

```sh
freesbc calls [-c freesbc.yaml] [--limit N] [--socket PATH] [--timeout DURATION] [--json]
freesbc registrations [-c freesbc.yaml] [--limit N] [--socket PATH] [--timeout DURATION] [--json]
freesbc bans [-c freesbc.yaml] [--limit N] [--socket PATH] [--timeout DURATION] [--json]
```

List the confirmed calls, the live client bindings and the shield bans of the
running process (`internal/app/runtimelist.go`). `--limit N` (default 20) prints
at most `N` entries; `N` must be positive, has no maximum, and a number above the
size of the table prints all of it. The JSON `result`:

```json
{"total":128,"returned":2,"truncated":true,"items":[{"call_id":"a84b4c76e66710","from":"carrier:mobile","to":"switch:10.77.0.10:5060","started":"2026-12-09T08:31:20Z","duration_seconds":5321,"rtp_public_target":"198.51.100.20:20004","rtp_public_port":20000,"rtp_private_target":"10.77.0.10:30000","rtp_private_port":30000},{"call_id":"f81d4fae7dec11d0","from":"edge:public","to":"edge:private","started":"2026-12-09T09:58:02Z","duration_seconds":119,"rtp_public_target":"","rtp_public_port":20002,"rtp_private_target":"10.77.0.10:30002","rtp_private_port":30002}]}
```

`total` is the size of the table, `returned` the number of `items`, and
`truncated` says that `--limit` cut the list. An empty table is exit 0 with
`items: []`.

| Command | Order | Members of an item |
|---|---|---|
| `calls` | Longest first; calls that started in the same second keep one order | `call_id`, `from`, `to` (caller first: `edge:public`, `edge:private`, `carrier:<name>` or `switch:<ip:port>`), `started`, `duration_seconds`, and per side where its RTP is sent now (`rtp_public_target`, `rtp_private_target`: `ip:port`, empty while nothing is sent) and from which local port (`rtp_public_port`, `rtp_private_port`) |
| `registrations` | By AoR, source, transport | `aor`, `user`, `transport`, `source`, `client` (only when a same-host proxy reported it), `expires_in_seconds` |
| `bans` | Newest first | `source`, `kind`, `reason`, `since`, `remaining_seconds` |

`registrations` and `bans` are read at most 1000 entries at a time, so a long
list is not a snapshot: an entry added while it is read can be missed, one
removed can still be listed, and `total` is what the process said last, so it can
differ from `returned` without `truncated`. An entry that is in the table from
the first page to the last is not missed, and none is printed twice. One
exception: nothing on the route names a binding, so when two share AoR, source
and transport and one leaves while the list is read, the other can be taken for
it. A failure on a later page fails the command, and so does a table that changes
faster than it can be read (`failed`).

`calls` is one answer of at most 64 MiB, which holds the calls of the widest
`rtp` range (about 32000) with Call-IDs of up to about 700 bytes each, counted
for Call-IDs without `<`, `>` and `&` (the answer writes each as six bytes); a
larger answer is `no_response`.

There is no filter and no count of its own: use `jq`, with a `--limit` above the
table. The number of calls of the carrier `mobile`, both directions, and the 20
longest; on a failure it prints the error envelope as it is:

```sh
freesbc calls --json --limit 100000 | jq -ac 'if .ok then [.result.items[] | select(.from == "carrier:mobile" or .to == "carrier:mobile")] | {total: length, longest: .[:20]} else . end'
```

In text output the entries are a table, without the `rtp_*` members of `calls`,
and a character a terminal could act on is escaped (`call_id`, `aor` and `user`
are chosen by the remote party).

### `freesbc version`

```sh
freesbc version [--json]
```

Print the build version, Go toolchain and target platform.

- Text: `freesbc <version> <go> <os>/<arch>` (single line; release and install
  tooling read the second field).
- JSON `result`: `version`, `go`, `os`, `arch`.

### `freesbc hash-password`

```sh
freesbc hash-password
```

Print a bcrypt hash (cost `config.MinBcryptCost`) for
`admin.password_hash`. On a
terminal it prompts twice on `stderr` without echo; otherwise it reads one line
from `stdin`. Takes no password argument (exit `2`).

### `freesbc docs`

```sh
freesbc docs [--json]
freesbc docs PAGE [--json]
freesbc docs PAGE SECTION [--json]
```

Print the docs embedded in this build (`Pages`, `docs/docs.go`), which match its
version. The command reads no config, asks no process and uses no network.
`design.md` and `performance.md` are not in the binary: they are for
contributors.

- Without an argument: the pages, one line each, with their titles.
- `PAGE` is a file name, with or without `.md`. It prints the text above the
  first section, then every section heading with its size in bytes, subsections
  included. Headings are printed without backticks, which a shell would run.
- `SECTION` is the text of a heading, in quotes when it has several words. It
  prints that section with its subsections exactly as it is in the file. Case
  and backticks do not count, nor the `#`s of a copied heading line. An exact
  match wins; else a part of the heading is enough. A single word that starts
  with a dash needs `--` before it: `freesbc docs cli -- --apply`. The title of
  a page is not a section, so no form prints a whole page.

An unknown page or section, and a `SECTION` that several headings match, is a
`usage` error (exit `2`) that lists the pages, the sections of the page or the
matches: on `stderr`, or with `--json` in `result`.

JSON `result`:

| Form | Members |
|---|---|
| no argument | `pages`: `page`, `title` |
| `PAGE` | `page`, `intro` (absent in an error), `sections`: `level` (2 to 6), `heading`, `bytes` |
| `PAGE SECTION` | `page`, `heading`, `text` |

### `freesbc skill`

```sh
freesbc skill
```

Write the embedded `SKILL.md` to `stdout` byte for byte.
