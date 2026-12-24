#!/bin/sh
# FreeSBC installer: downloads a release tarball for this OS and CPU,
# checks the release's signed SHA256SUMS with cosign when cosign is
# installed, verifies the tarball against it, installs the freesbc binary
# and, on a Linux host with systemd when run as root, prepares the service
# (user, /etc/freesbc, unit file) without enabling or starting it.
#
#   curl -fsSL https://github.com/rasonyang/freesbc/releases/latest/download/install.sh | sh
#
# Run with --help for the options. The whole script is one function called
# on the last line, so a truncated download does nothing.
set -eu

DEFAULT_BASE_URL=https://github.com/rasonyang/freesbc/releases
DOCS_URL=https://github.com/rasonyang/freesbc/blob/main/docs/install.md
UNIT_PATH=/etc/systemd/system/freesbc.service
CONF_DIR=/etc/freesbc
CONF_PATH=/etc/freesbc/freesbc.yaml
# SHA256SUMS is signed keyless by release.yml through GitHub OIDC (Sigstore).
# The identity accepts a tag push and a by-hand backfill run from main.
BUNDLE=SHA256SUMS.sigstore.json
CERT_IDENTITY='^https://github\.com/rasonyang/freesbc/\.github/workflows/release\.yml@refs/(tags/v[^/]+|heads/main)$'
CERT_ISSUER=https://token.actions.githubusercontent.com

usage() {
	cat <<'EOF'
Usage: install.sh [--no-service] [--dry-run] [-h|--help]

Installs the freesbc binary from a GitHub release, after checking the
signature of the release's SHA256SUMS (with cosign, when installed) and
the tarball against SHA256SUMS.

Options:
  --no-service  Install the binary only. Without it, a Linux host with
                systemd, when the script runs as root, also gets the freesbc
                system user, /etc/freesbc (0750 root:freesbc) and
                /etc/systemd/system/freesbc.service (then daemon-reload).
                The service is never enabled or started.
  --dry-run     Download and verify into a temporary directory as usual,
                then print every change (install, user, directories, unit,
                systemctl, init, chown, chmod) instead of making it.
  -h, --help    Show this help.

Environment:
  FREESBC_VERSION   Release tag to install (for example v0.5.0). Default:
                    the latest release, read from the releases/latest
                    redirect (no API call).
  FREESBC_PREFIX    Install prefix; the binary goes to $FREESBC_PREFIX/bin.
                    Default /usr/local. sudo is used only when that
                    directory is not writable.
  FREESBC_BASE_URL  Releases URL. Default
                    https://github.com/rasonyang/freesbc/releases
                    (tarballs from <base>/download/<tag>/).
  FREESBC_VERIFY    Signature check of SHA256SUMS against its Sigstore
                    bundle (SHA256SUMS.sigstore.json; cosign v2.4.2 or
                    later, v3 recommended):
                    auto     (default) check it when cosign is installed and
                             the release has a bundle (releases up to v0.6.1
                             have none); say so when it is skipped.
                    require  fail when cosign or the bundle is missing.
                    off      skip it (a mirror without the bundle).
                    A failed check always exits non-zero, installing nothing.
  FREESBC_SWITCH, FREESBC_PRIVATE_IP, FREESBC_PUBLIC_IP
                    When all three are set and the service step runs, the
                    script writes /etc/freesbc/freesbc.yaml with
                    `freesbc init` (FREESBC_PUBLIC_BIND, FREESBC_UDP_PORT and
                    FREESBC_RTP are read by init too), unless the file already exists.
                    An existing config is never overwritten. When any of
                    the three is set and the service step does not run, no
                    config is written: the script says why and prints the
                    `freesbc init` command that writes it, or says that it
                    keeps the existing config.

Re-running is safe: it replaces the binary and the unit file and keeps the
config. Put local unit changes in a drop-in (systemctl edit freesbc).
EOF
}

say() {
	printf 'freesbc-install: %s\n' "$*" >&2
}

die() {
	printf 'freesbc-install: error: %s\n' "$*" >&2
	exit 1
}

# run prints the command under --dry-run and runs it otherwise.
run() {
	if [ "$DRY_RUN" = 1 ]; then
		printf '+ %s\n' "$*"
	else
		"$@"
	fi
}

# as_root runs a command through sudo when the step needs it.
as_root() {
	if [ -n "$SUDO" ]; then
		run "$SUDO" "$@"
	else
		run "$@"
	fi
}

have() {
	command -v "$1" >/dev/null 2>&1
}

need() {
	have "$1" || die "$1 is required but not installed"
}

# Every download is bounded so --retry (curl) and --tries (GNU wget) can act:
# a connect timeout plus an abort when the transfer runs below 1 KiB/s for 30 s
# (a stalled or silent connection, never a slow but moving one, so the tarball
# on a slow link still completes). curl treats a timeout as transient and
# retries it; a connection reset it retries only with --retry-all-errors
# (curl 7.71+), which is used when this curl lists it. BusyBox wget has -T but
# no retry count, so it gets the read timeout alone.
set_downloader_opts() {
	if [ "$DOWNLOADER" = curl ]; then
		CURL_OPTS="--retry 3 --connect-timeout 15 --speed-limit 1024 --speed-time 30"
		if { curl --help all 2>/dev/null || curl --help 2>/dev/null; } | grep -q -- '--retry-all-errors'; then
			CURL_OPTS="$CURL_OPTS --retry-all-errors"
		fi
	else
		WGET_OPTS="-T 30"
		if wget --help 2>&1 | grep -q -- '--tries'; then
			WGET_OPTS="$WGET_OPTS --tries=3"
		fi
	fi
}

# curl_get and wget_get run the downloader with the bounds above.
curl_get() {
	# shellcheck disable=SC2086
	curl $CURL_OPTS "$@"
}

wget_get() {
	# shellcheck disable=SC2086
	wget $WGET_OPTS "$@"
}

# download_failed URL EXIT_CODE
download_failed() {
	if [ "$DOWNLOADER" = curl ] && [ "$2" = 28 ]; then
		die "download failed: $1 (timed out)"
	fi
	die "download failed: $1"
}

# fetch URL FILE
fetch() {
	if [ "$DOWNLOADER" = curl ]; then
		curl_get -fsSL -o "$2" "$1" || download_failed "$1" $?
	else
		wget_get -q -O "$2" "$1" || download_failed "$1" $?
	fi
}

# fetch_optional URL FILE is fetch for a file the release may lack: it
# returns 1 when the server answers 404 and fails on any other error.
fetch_optional() {
	if [ "$DOWNLOADER" = curl ]; then
		code=$(curl_get -sSL -o "$2" -w '%{http_code}' "$1") || download_failed "$1" $?
		case $code in
		2??) return 0 ;;
		404) return 1 ;;
		*) die "download failed: $1 (HTTP $code)" ;;
		esac
	fi
	if wget_get -S -O "$2" "$1" 2>"$2.log"; then
		return 0
	fi
	# GNU wget prints "HTTP/1.1 404 Not Found" (and "ERROR 404"), BusyBox
	# "server returned error: HTTP/1.1 404 Not Found".
	grep -Eq '(HTTP/[0-9.]+|ERROR) 404' "$2.log" || die "download failed: $1"
	return 1
}

# latest_tag prints the tag the releases/latest URL redirects to.
latest_tag() {
	if [ "$DOWNLOADER" = curl ]; then
		final=$(curl_get -fsSL -o /dev/null -w '%{url_effective}' "$BASE_URL/latest") ||
			die "could not resolve the latest release from $BASE_URL/latest"
	else
		final=$(wget_get -S --spider "$BASE_URL/latest" 2>&1 |
			tr -d '\r' | sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' | tail -n 1) || true
		[ -n "$final" ] || die "could not resolve the latest release from $BASE_URL/latest"
	fi
	final=${final%/}
	printf '%s\n' "${final##*/}"
}

detect_platform() {
	case $(uname -s) in
	Linux) OS=linux ;;
	Darwin) OS=darwin ;;
	*) die "unsupported OS: $(uname -s) (prebuilt binaries exist for Linux and macOS)" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported CPU: $(uname -m) (prebuilt binaries exist for amd64 and arm64)" ;;
	esac
}

# verify_signature checks SHA256SUMS against its Sigstore bundle with
# cosign, as FREESBC_VERIFY asks. It runs before the tarball is checked
# against SHA256SUMS, which only then means more than an intact download.
verify_signature() {
	if [ "$VERIFY" = off ]; then
		say "FREESBC_VERIFY=off: not checking the signature of SHA256SUMS"
		return 0
	fi
	if ! have cosign; then
		[ "$VERIFY" = auto ] || die "FREESBC_VERIFY=require and cosign is not installed (see $DOCS_URL#integrity); nothing was installed"
		say "cosign is not installed, so the signature of SHA256SUMS was not checked (install cosign, or see $DOCS_URL#integrity)"
		return 0
	fi
	if ! fetch_optional "$BASE_URL/download/$TAG/$BUNDLE" "$TMP/$BUNDLE"; then
		[ "$VERIFY" = auto ] || die "$TAG has no $BUNDLE (releases up to v0.6.1 are unsigned); nothing was installed"
		say "$TAG has no $BUNDLE (releases up to v0.6.1 are unsigned), so the signature of SHA256SUMS was not checked"
		return 0
	fi
	if ! cosign verify-blob --bundle "$TMP/$BUNDLE" \
		--certificate-identity-regexp "$CERT_IDENTITY" \
		--certificate-oidc-issuer "$CERT_ISSUER" \
		"$TMP/SHA256SUMS" >"$TMP/cosign.log" 2>&1; then
		cat "$TMP/cosign.log" >&2
		die "the signature of SHA256SUMS of $TAG did not verify (cosign before v2.4.2 cannot read the bundle at all); nothing was installed"
	fi
	say "verified the signature of SHA256SUMS: made by release.yml of rasonyang/freesbc"
}

# verify checks the tarball against its own line in SHA256SUMS.
verify() {
	awk -v f="$TARBALL" '$2 == f || $2 == "*" f { print $1 "  " f }' "$TMP/SHA256SUMS" >"$TMP/sum"
	[ -s "$TMP/sum" ] || die "SHA256SUMS of $TAG has no line for $TARBALL"
	if have sha256sum; then
		(cd "$TMP" && sha256sum -c sum >/dev/null 2>&1) ||
			die "checksum mismatch for $TARBALL; nothing was installed"
	elif have shasum; then
		(cd "$TMP" && shasum -a 256 -c sum >/dev/null 2>&1) ||
			die "checksum mismatch for $TARBALL; nothing was installed"
	else
		die "sha256sum or shasum is required to verify the download"
	fi
	say "verified $TARBALL against SHA256SUMS"
}

# writable_dir succeeds when DIR, or its nearest existing parent, is writable.
writable_dir() {
	d=$1
	while [ ! -d "$d" ]; do
		d=$(dirname "$d")
	done
	[ -w "$d" ]
}

install_binary() {
	SUDO=
	if [ "$(id -u)" != 0 ] && ! writable_dir "$BIN_DIR"; then
		have sudo || die "$BIN_DIR is not writable and sudo is not installed; re-run as root or set FREESBC_PREFIX to a writable directory"
		SUDO=sudo
		say "$BIN_DIR is not writable; using sudo"
	fi
	as_root install -d -m 0755 "$BIN_DIR"
	# Install beside the target, then rename over it, so a running binary is
	# replaced atomically instead of being written in place.
	as_root install -m 0755 "$SRC/freesbc" "$BIN_DIR/.freesbc.new"
	as_root mv -f "$BIN_DIR/.freesbc.new" "$BIN_DIR/freesbc"
	if [ "$DRY_RUN" = 1 ]; then
		say "would install $("$SRC/freesbc" version) to $BIN_DIR/freesbc"
	else
		say "installed $("$BIN_DIR/freesbc" version) to $BIN_DIR/freesbc"
	fi
	SUDO=
}

# service_wanted succeeds when the systemd step applies. Otherwise it sets
# NO_SERVICE_WHY and, without systemd or root, says so at once.
service_wanted() {
	if [ "$NO_SERVICE" != 0 ]; then
		NO_SERVICE_WHY='--no-service was given'
		return 1
	fi
	if [ "$OS" != linux ]; then
		NO_SERVICE_WHY='this is not Linux'
		return 1
	fi
	if [ ! -d /run/systemd/system ]; then
		NO_SERVICE_WHY='systemd is not running'
		say "systemd is not running; skipping the service setup"
		return 1
	fi
	if [ "$(id -u)" != 0 ]; then
		NO_SERVICE_WHY='not root'
		say "not root; skipping the service setup (re-run with sudo to prepare it)"
		return 1
	fi
	return 0
}

setup_service() {
	need systemctl
	[ -f "$SRC/freesbc.service" ] || die "the tarball has no freesbc.service"
	if id -u freesbc >/dev/null 2>&1; then
		say "user freesbc exists"
	else
		need useradd
		nologin=/usr/sbin/nologin
		[ -x "$nologin" ] || nologin=/sbin/nologin
		[ -x "$nologin" ] || nologin=/bin/false
		run useradd --system --no-create-home --shell "$nologin" freesbc
	fi
	run install -d -m 0750 -o root -g freesbc "$CONF_DIR"

	unit=$TMP/freesbc.service
	if [ "$BIN_DIR" = /usr/local/bin ]; then
		cp "$SRC/freesbc.service" "$unit"
	else
		esc=$(printf '%s\n' "$BIN_DIR" | sed 's/[\\|&]/\\&/g')
		sed "s|^ExecStart=/usr/local/bin/freesbc |ExecStart=$esc/freesbc |" "$SRC/freesbc.service" >"$unit"
	fi
	if [ -f "$UNIT_PATH" ] && cmp -s "$unit" "$UNIT_PATH"; then
		say "$UNIT_PATH is up to date"
	else
		run install -m 0644 "$unit" "$UNIT_PATH"
	fi
	run systemctl daemon-reload
	if systemctl is-active --quiet freesbc 2>/dev/null; then
		say "freesbc is running the previous binary; restart it to switch: systemctl restart freesbc"
	fi
}

# setup_config writes the config with init when the addresses are given.
# It returns 1 when the operator still has to write it.
setup_config() {
	if [ -e "$CONF_PATH" ]; then
		say "keeping the existing $CONF_PATH"
		return 0
	fi
	if [ -z "${FREESBC_SWITCH:-}" ] || [ -z "${FREESBC_PRIVATE_IP:-}" ] || [ -z "${FREESBC_PUBLIC_IP:-}" ]; then
		return 1
	fi
	# init reads the FREESBC_* addresses from the environment; stdin is
	# closed so it never prompts.
	run "$BIN_DIR/freesbc" init -c "$CONF_PATH" </dev/null
	run chown root:freesbc "$CONF_PATH"
	run chmod 0640 "$CONF_PATH"
	run "$BIN_DIR/freesbc" check -c "$CONF_PATH"
	return 0
}

# cap_low succeeds when the kernel's net.core.$1 is below $2 or cannot be
# read. A larger cap is never touched. The wanted numbers (below) are the ones
# every UDP SIP socket requests (edge.UDPSIPBuffers); a test in internal/app
# keeps them in step.
cap_low() {
	cur=$(cat "/proc/sys/net/core/$1" 2>/dev/null || true)
	case $cur in '' | *[!0-9]*) return 0 ;; esac
	[ "$cur" -lt "$2" ]
}

# sysctl_steps prints the drop-in step for each cap below the request, and
# nothing when none is.
sysctl_steps() {
	RMEM_WANT=8388608
	WMEM_WANT=1048576
	redir='>'
	q="'"
	nl='\n'
	if cap_low rmem_max "$RMEM_WANT"; then
		printf '  printf %snet.core.rmem_max = %s%s%s %s /etc/sysctl.d/90-freesbc.conf\n' "$q" "$RMEM_WANT" "$nl" "$q" "$redir" >&2
		redir='>>'
	fi
	if cap_low wmem_max "$WMEM_WANT"; then
		printf '  printf %snet.core.wmem_max = 8388608%s%s %s /etc/sysctl.d/90-freesbc.conf\n' "$q" "$nl" "$q" "$redir" >&2
		redir='>>'
	fi
	if [ "$redir" = '>>' ]; then
		printf '  sysctl -p /etc/sysctl.d/90-freesbc.conf\n' >&2
	fi
}

# shq prints $1 as one shell word.
shq() {
	case $1 in
	'' | *[!A-Za-z0-9_./:=-]*) printf "'%s'" "$(printf '%s\n' "$1" | sed "s/'/'\\\\''/g")" ;;
	*) printf '%s' "$1" ;;
	esac
}

# init_command prints the init, run with the binary $1, that writes the config.
# The variables go in as flags, because after `curl ... | FREESBC_SWITCH=... sh`
# the shell does not have them. --public-ip is always there: without it init
# asks an outside service for the address.
init_command() {
	printf '%s init -c freesbc.yaml' "$(shq "$1")"
	printf ' --switch %s' "$(shq "${FREESBC_SWITCH:-<SWITCH_IP>}")"
	printf ' --private-ip %s' "$(shq "${FREESBC_PRIVATE_IP:-<PRIVATE_IP>}")"
	printf ' --public-ip %s' "$(shq "${FREESBC_PUBLIC_IP:-<PUBLIC_IP>}")"
	[ -z "${FREESBC_PUBLIC_BIND:-}" ] || printf ' --public-bind %s' "$(shq "$FREESBC_PUBLIC_BIND")"
	[ -z "${FREESBC_UDP_PORT:-}" ] || printf ' --udp-port %s' "$(shq "$FREESBC_UDP_PORT")"
	[ -z "${FREESBC_RTP:-}" ] || printf ' --rtp %s' "$(shq "$FREESBC_RTP")"
}

# plain_steps is next_steps without the service step, where the script writes
# no config. Someone who set the addresses for it is told so. $1 is the binary.
plain_steps() {
	conf=freesbc.yaml
	init="$1 init -c $conf"
	if [ -n "${FREESBC_SWITCH:-}${FREESBC_PRIVATE_IP:-}${FREESBC_PUBLIC_IP:-}" ]; then
		if [ -e "$CONF_PATH" ]; then
			say "keeping the existing $CONF_PATH"
			conf=$CONF_PATH
			init=
		else
			fill=
			if [ -z "${FREESBC_SWITCH:-}" ] || [ -z "${FREESBC_PRIVATE_IP:-}" ] || [ -z "${FREESBC_PUBLIC_IP:-}" ]; then
				fill=', after you replace each <...> in it'
			fi
			say "no config was written: $NO_SERVICE_WHY. Write it with the init command below$fill."
			init=$(init_command "$1")
		fi
	fi
	printf '\nNext steps:\n' >&2
	[ -z "$init" ] || printf '  %s\n' "$init" >&2
	printf '  %s check -c %s\n  %s run -c %s\n' "$1" "$conf" "$1" "$conf" >&2
}

next_steps() {
	cmd=freesbc
	if [ "$(command -v freesbc 2>/dev/null || true)" != "$BIN_DIR/freesbc" ]; then
		cmd=$BIN_DIR/freesbc
	fi
	case $1 in
	service-config)
		printf '\nNext steps (as root):\n' >&2
		printf '  %s check --deploy --local-addresses -c %s\n' "$cmd" "$CONF_PATH" >&2
		sysctl_steps
		printf '  systemctl enable --now freesbc\n' >&2
		;;
	service)
		cat >&2 <<EOF

Next steps (as root):
  $cmd init -c $CONF_PATH
  chown root:freesbc $CONF_PATH
  chmod 0640 $CONF_PATH
  $cmd check --deploy --local-addresses -c $CONF_PATH
EOF
		sysctl_steps
		cat >&2 <<EOF
  systemctl enable --now freesbc

Or set FREESBC_SWITCH, FREESBC_PRIVATE_IP and FREESBC_PUBLIC_IP and re-run
this script to write the config non-interactively.
EOF
		;;
	plain) plain_steps "$cmd" ;;
	esac
	printf '\nMore: %s\n' "$DOCS_URL" >&2
}

main() {
	DRY_RUN=0
	NO_SERVICE=0
	for arg in "$@"; do
		case $arg in
		--no-service) NO_SERVICE=1 ;;
		--dry-run) DRY_RUN=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			printf 'freesbc-install: unknown argument: %s\n\n' "$arg" >&2
			usage >&2
			exit 2
			;;
		esac
	done
	VERIFY=${FREESBC_VERIFY:-auto}
	case $VERIFY in
	auto | require | off) ;;
	*)
		printf 'freesbc-install: FREESBC_VERIFY must be auto, require or off, not: %s\n\n' "$VERIFY" >&2
		usage >&2
		exit 2
		;;
	esac

	BASE_URL=${FREESBC_BASE_URL:-$DEFAULT_BASE_URL}
	BASE_URL=${BASE_URL%/}
	PREFIX=${FREESBC_PREFIX:-/usr/local}
	PREFIX=${PREFIX%/}
	BIN_DIR=$PREFIX/bin
	SUDO=

	detect_platform
	need tar
	need awk
	need mktemp
	if have curl; then
		DOWNLOADER=curl
	elif have wget; then
		DOWNLOADER=wget
	else
		die "curl or wget is required"
	fi
	set_downloader_opts

	TAG=${FREESBC_VERSION:-}
	if [ -z "$TAG" ]; then
		TAG=$(latest_tag) || exit 1
	fi
	case $TAG in
	*[!A-Za-z0-9._+-]*) die "not a release tag: '$TAG' (set FREESBC_VERSION, for example v0.5.0)" ;;
	v[0-9]*) ;;
	[0-9]*) TAG=v$TAG ;;
	*) die "not a release tag: '$TAG' (set FREESBC_VERSION, for example v0.5.0)" ;;
	esac

	NAME=freesbc_${TAG}_${OS}_${ARCH}
	TARBALL=$NAME.tar.gz
	[ "$DRY_RUN" = 0 ] || say "dry run: downloading and verifying (signature: FREESBC_VERIFY=$VERIFY, then the tarball's hash), then printing the changes"
	say "installing freesbc $TAG for $OS/$ARCH into $BIN_DIR"

	TMP=$(mktemp -d)
	trap 'rm -rf -- "$TMP"' EXIT
	trap 'exit 1' HUP INT TERM

	fetch "$BASE_URL/download/$TAG/SHA256SUMS" "$TMP/SHA256SUMS"
	verify_signature
	fetch "$BASE_URL/download/$TAG/$TARBALL" "$TMP/$TARBALL"
	verify
	tar -xzf "$TMP/$TARBALL" -C "$TMP"
	SRC=$TMP/$NAME
	[ -x "$SRC/freesbc" ] || die "the tarball has no freesbc binary"

	install_binary

	if service_wanted; then
		setup_service
		if setup_config; then
			next_steps service-config
		else
			next_steps service
		fi
	else
		next_steps plain
	fi
}

main "$@"
