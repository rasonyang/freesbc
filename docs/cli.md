# FreeSBC CLI Reference

FreeSBC ships as one static binary (`cmd/freesbc`). This document defines the
CLI output contract, exit codes, error codes, common flags and each subcommand.

## Conventions

### Output modes (`--json`)

Every subcommand except `run`, `skill` and `hash-password` accepts `--json`.
Passing `--json` as a flag anywhere in `argv` (before `--`, and not as the
value of another flag such as `-c --json`) selects JSON mode for the entire
invocation, including flag errors and misplaced flags (`hasJSONFlag`,
`cmd/freesbc/cli_dispatch.go`).

With `--json`, `stdout` carries **exactly one line of compact JSON** for every
outcome (`cliWriter`, `cmd/freesbc/cli_output.go`). `stderr` is not part of the
JSON contract. Without `--json`, output is human-readable text and the exit
code is the same.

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
  `check --deploy` findings when a check fails).
- `errors` is present when `ok` is `false`. `exit` is the exit code of its
  first entry (`exitCodeFor`, `cmd/freesbc/cli_output.go`).
- `warnings` is present only when there is at least one warning.
- Missing optional fields are omitted, never `null`. Lists inside `result` are
  always present (empty `[]` when there are no entries).
- `key` is the dotted config key (for example `public.ip`, `edge.switch[0]`).
  `line` and `column` (1-based; `column` counts characters, not bytes) refer to
  the YAML file on disk and are omitted when not applicable. YAML parser and
  strict-decode errors (`yaml_syntax`, `unknown_key`) carry `line` and `column`
  without `key`; custom unmarshaler errors and a recovered decoder panic map to
  `invalid_config` without `line` or `column` (`config.Problems`,
  `internal/config/problems.go`); validation and `${VAR}` errors carry `key`
  without `line` or `column`.
- Times are RFC 3339 UTC to the second; durations are whole seconds in
  `*_seconds` fields.
- No error message or deploy finding carries an excerpt of the config file or
  an expanded `${VAR}` value (`config.Problems`, `internal/config/problems.go`,
  and `Config.RedactEnv`, `internal/config/expand.go`). The NAT checklist in
  text mode intentionally shows resolved addresses to forward to.
  `admin.password_hash` is never printed.

### Exit codes

| Exit | Class | Meaning | Next step |
|---|---|---|---|
| 0 | `ok` | Done, or nothing to do (`changed:false`) | Continue |
| 1 | `failed` | Config invalid, check failed, or I/O failed; nothing was written | Read `errors` and fix the input |
| 2 | `usage` | Bad flag, verb, argument or key | Fix the command line |
| 3 | `conflict` | Entry exists or is missing, or the file changed underneath | Use `set` or `--if-exists`, or retry |
| 4 | `blocked` | A guardrail refused; nothing was written | `risk`: confirm with `--confirm-risk`; `apply_needs_restart`: run without `--apply` |
| 5 | `unreachable` | No process answers on the control socket, or it runs another file | Start FreeSBC or fix `-c` |
| 6 | `not_applied` | The process has not loaded the file on disk, or a wait timed out | Inspect reload state and errors |

Codes `0`, `1` and `2` keep their existing meanings. Codes `3` through `6` are
reserved for mutations and runtime commands.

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

### Common flags

| Flag | Commands | Notes |
|---|---|---|
| `-h`, `--help` | all commands | Print usage and exit `0` |
| `--json` | all commands except `run`, `skill`, `hash-password` | Emit one compact JSON line on `stdout`; unknown flag (text exit `2`) on `run`, `skill`, `hash-password` |
| `-c FILE` | `run`, `check`, `init` | Config file path (default `freesbc.yaml`); rejected (exit `2`) on `version`, `skill`, `hash-password` |
| `--env-file FILE` | `check` | Load `KEY=VALUE` variables for `${VAR}` expansion without exporting them into the process environment |

Flags come after the command (and its verb, when any), and may appear before or
after positional arguments (`splitFlagsAndPos`, `cmd/freesbc/cli_dispatch.go`).
`--` stops flag parsing.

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
- Values are layered over the process environment through a lookup function
  passed to `config.LoadWithEnv` (`internal/config/loader.go`) and never go
  through `os.Setenv`.

---

## Commands

### `freesbc run`

```sh
freesbc run [-c freesbc.yaml]
```

Start the SBC using the config file at `-c` (`runCmd`,
`cmd/freesbc/cli_run.go`). Logs go to `stderr` as `slog` text lines. Takes no
positional arguments and no `--json` flag (passing either is a text usage
error, exit `2`).

### `freesbc check`

```sh
freesbc check [-c freesbc.yaml] [--deploy [--local-addresses]] [--env-file FILE] [--json]
```

Parse and validate the config file without starting FreeSBC (`checkCmd`,
`cmd/freesbc/cli_check.go`; `app.CheckConfig`, `internal/app/deploy.go`).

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
- `--env-file FILE` supplies `${VAR}` values during expansion. An undefined
  `${VAR}` returns code `env_undefined` with a `hint` pointing to `--env-file`.

JSON `result`:

- Without `--deploy`: `path` (string) and `nat_forwards` (array of
  `{proto, ports, to?, label}` from `Config.NATForwards`, empty `[]` outside
  NAT mode).
- With `--deploy`: adds `findings` (array of `{severity, key, message}` where
  `severity` is `ok`, `warning` or `error`) and `certificates` (array of
  `{key?, subject, sans, issuer, not_after}`). Non-fatal deploy warnings
  (certificates expiring within 30 days, low Linux UDP socket buffer caps) are
  reported in `result.findings` with `severity: "warning"`, not in top-level
  `warnings`. Any failed finding sets `ok: false`, exit `1`, and emits one
  `check_failed` entry per failure in `errors` alongside `result`.

### `freesbc init`

```sh
freesbc init [-c freesbc.yaml] [--non-interactive] [--dry-run] [--json] \
  [--switch IP[:port]] [--private-ip IP] [--public-ip IP] [--public-bind IP] \
  [--udp-port N] [--rtp FIRST-LAST] [--no-public-lookup]
```

Write a minimal validated config file (`initCmd`, `cmd/freesbc/cli_init.go`;
`app.InitConfig`, `internal/app/init.go`). Environment defaults:
`FREESBC_SWITCH`, `FREESBC_PRIVATE_IP`, `FREESBC_PUBLIC_IP`,
`FREESBC_PUBLIC_BIND`, `FREESBC_UDP_PORT`, `FREESBC_RTP`.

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

### `freesbc version`

```sh
freesbc version [--json]
```

Print the build version, Go toolchain and target platform (`versionCmd`,
`cmd/freesbc/cli_info.go`). Takes no `-c` and no positional arguments (exit
`2`).

- Text: `freesbc <version> <go> <os>/<arch>` (single line; release and install
  tooling read the second field).
- JSON `result`: `version`, `go`, `os`, `arch`.

### `freesbc hash-password`

```sh
freesbc hash-password
```

Print a bcrypt hash (cost `config.MinBcryptCost`) suitable for
`admin.password_hash` (`hashPasswordCLI`, `cmd/freesbc/hashpassword.go`). On a
terminal it prompts twice on `stderr` without echo; otherwise it reads one line
from `stdin`. Takes no `-c`, no `--json` and no password argument (exit `2`).

### `freesbc skill`

```sh
freesbc skill
```

Write the embedded `SKILL.md` to `stdout` byte for byte (`skillCmd`,
`cmd/freesbc/main.go`). Takes no `-c`, no `--json` and no positional arguments
(exit `2`).
