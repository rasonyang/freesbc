#!/usr/bin/env bash
# End-to-end check of the Asterisk example configs behind a real FreeSBC, and of an
# active/standby takeover (docs/two-node.md).
#
#   examples/switch/asterisk/test/run.sh
#
# Needs docker and a Go toolchain. It builds freesbc for linux, starts the switch (the
# configs in the parent directory, addresses rewritten to the test subnets), two hosts A
# and B for FreeSBC, client simulators, two carrier simulators and a LAN intruder, runs
# the checks and removes everything. The test subnets differ from the documented ones so
# the run does not collide with a lab that already uses 10.77.0.0/24 or 203.0.113.0/24.
#
#   floating pair:        private 10.78.0.2, public 198.18.0.7 (held by A, later by B)
#   private 10.78.0.0/24: host A .11, host B .12, switch .10, intruder .50
#   public  198.18.0.0/24: host A .11, host B .12, client .20, second client .21,
#                          carrier-a .30, carrier-b (mobile) .31:16060
#
# The hosts share one config. FreeSBC runs on A only; B is a standby with it stopped.
# The takeover is done by hand, standing in for a failover manager: A is killed, both
# addresses are added to B, gratuitous ARP is sent, FreeSBC is started. The switch,
# client and carrier configs are not touched. The test shortens three timers of the
# shipped files in the switch's copy: rtp_timeout 30 -> 10 s, the carrier
# qualify_frequency 30 -> 5 s, and it turns qualify on (5 s) for client 1002 only.
#
# Env: IMG (default andrius/asterisk:latest), WORK (default ~/.cache/freesbc-asterisk-test,
# must be under a path docker can bind-mount), KEEP=1 to leave the containers running.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
EX=$(dirname "$HERE")
REPO=$(cd "$EX/../../.." && pwd)
IMG=${IMG:-andrius/asterisk:latest}
WORK=${WORK:-$HOME/.cache/freesbc-asterisk-test}
P=ast108   # name prefix for networks and containers
fail=0

cleanup() {
  [ "${KEEP:-0}" = 1 ] && return
  docker rm -f $P-sw $P-cli $P-cliB $P-carA $P-carB $P-fsa $P-fsb $P-intr >/dev/null 2>&1
  docker network rm $P-pub $P-priv >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

check() { # description, command...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then echo "PASS  $d"; else echo "FAIL  $d"; fail=1; fi
}
log() { docker logs "$P-$1" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'; }
rx() { docker exec "$P-$1" asterisk -rx "$2"; }
has() { log "$1" | grep -Eq "$2"; }   # container, regex
cnt() { log "$1" | grep -Ec "$2"; }   # container, regex: number of matching log lines
secs() { date +%s; }
# wait_cnt container regex above-count timeout-seconds: wait until the log has more than N matching lines
wait_cnt() { local t0; t0=$(secs); until [ "$(cnt "$1" "$2")" -gt "$3" ]; do sleep 1; [ $(( $(secs) - t0 )) -gt "$4" ] && return 1; done; return 0; }
# a call file makes the switch originate a call with a longer timeout than 'channel originate' (30 s)
callfile() { # channel
  printf 'Channel: %s\nApplication: Wait\nData: 120\nWaitTime: 100\n' "$1" | \
    docker exec -i $P-sw sh -c "cat > /tmp/cf$$.call && chown asterisk /tmp/cf$$.call && mv /tmp/cf$$.call /var/spool/asterisk/outgoing/"
}
# number of responses with this status to an OPTIONS, from the pjsip logger of container $1
opt_resp() { log "$1" | awk -v st="$2" '/^SIP\/2.0 /{r=($2==st)} r&&/^CSeq:.*OPTIONS/{n++;r=0} /^$/{r=0} END{print n+0}'; }
wait_for() { local n=0; until "$@" >/dev/null 2>&1; do n=$((n+1)); [ $n -gt 90 ] && return 1; sleep 1; done; }

arch=$(docker version -f '{{.Server.Arch}}' 2>/dev/null); arch=${arch:-arm64}
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK" || exit 1
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$WORK/freesbc" ./cmd/freesbc) || exit 1

# --- configs --------------------------------------------------------------
docker create --name $P-tmp "$IMG" >/dev/null && docker cp $P-tmp:/etc/asterisk base && docker rm $P-tmp >/dev/null
for n in sw cli cliB carA carB; do
  cp -r base $n
  printf '[general]\n[logfiles]\nconsole => notice,warning,error,verbose\n' > $n/logger.conf
done
for f in pjsip.conf extensions.conf acl.conf; do
  sed -e 's/10\.77\.0\./10.78.0./g' -e 's/sip\.carrier-a\.com/198.18.0.30/g' \
      -e 's/198\.51\.100\.10:16060/198.18.0.31:16060/g' "$EX/$f" > sw/$f
done
# Shorter timers for the test (see the header), and qualify on client 1002 only.
sed -e 's/^rtp_timeout=30/rtp_timeout=10/' -e 's/^qualify_frequency=30/qualify_frequency=5/' \
    -e 's/^\[1002\](client-aor)$/&\
qualify_frequency=5\
qualify_timeout=3/' sw/pjsip.conf > sw/pjsip.conf.new && mv sw/pjsip.conf.new sw/pjsip.conf
# probe: dial a user from the switch and log the result and the time it took
cat >> sw/extensions.conf <<'Y'

[t]
; outbound carrier call placed from the switch itself, as user 1001 (does not depend on any FreeSBC node)
exten => _carrier.,1,Set(CALLERID(num)=1001)
 same => n,Gosub(outbound,s,1(${EXTEN:7}))
 same => n,Hangup()
exten => tone,1,Set(TIMEOUT(absolute)=4)
 same => n,Milliwatt()
exten => _probe.,1,Set(S=${EPOCH})
 same => n,Dial(PJSIP/${EXTEN:5},40)
 same => n,NoOp(T-RESULT ${EXTEN:5} DIALSTATUS=${DIALSTATUS} HANGUPCAUSE=${HANGUPCAUSE} SECS=$[${EPOCH}-${S}])
Y

PW=test-admin-pw
HASH=$(printf '%s' "$PW" | docker run --rm -i -v "$WORK:/w" debian:bookworm-slim /w/freesbc hash-password | tail -1)
AUTH=$(printf 'admin:%s' "$PW" | base64)
# The same config on both hosts: it names the floating pair, never a host's own address.
cat > freesbc.yaml <<'Y'
public: {ip: 198.18.0.7}
private: {ip: 10.78.0.2}
rtp: 20000-20999
admin: {listen: "127.0.0.1:8080", password_hash: "${ADMIN_HASH}"}
edge:
  switch: [10.78.0.10:5060]
  switch_carrier_port: 5080
  listen: {udp: 5060}
  carriers:
    carrier-a: 198.18.0.30
    mobile: 198.18.0.31:16060
Y

# client simulator: registers the given users through FreeSBC, answers with Echo
mkcli() { # dir, own public ip, FreeSBC public ip, users...
  local d=$1 me=$2 fs=$3; shift 3
  cat > $d/pjsip.conf <<Y
[global]
type=global
endpoint_identifier_order=ip
[t]
type=transport
protocol=udp
bind=$me:5060
[sw]
type=endpoint
context=incoming
disallow=all
allow=ulaw,alaw
direct_media=no
outbound_auth=1001
aors=sw
from_user=1001
[sw]
type=aor
contact=sip:$fs:5060
[sw]
type=identify
endpoint=sw
match=$fs
Y
  for u in "$@"; do cat >> $d/pjsip.conf <<Y
[$u]
type=auth
auth_type=userpass
username=$u
password=CHANGE-ME-$u
[$u]
type=registration
outbound_auth=$u
server_uri=sip:$fs
client_uri=sip:$u@$fs
contact_user=$u
expiration=120
Y
  done
  cat > $d/extensions.conf <<'Y'
[incoming]
exten => _X.,1,NoOp(CLIENT SIM got call to ${EXTEN})
 same => n,Answer()
 same => n,Echo()
 same => n,Hangup()
[out]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw,30)
[tone]
exten => s,1,Set(TIMEOUT(absolute)=4)
 same => n,Milliwatt()
[spoof]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw,30,b(addhdr^s^1))
[addhdr]
exten => s,1,Set(PJSIP_HEADER(add,X-FreeSBC-Carrier)=carrier-a)
 same => n,Return()
Y
}
mkcli cli 198.18.0.20 198.18.0.7 1001 1002
# More endpoints on the same simulator: the same contact authenticated as 1002 (check d), three
# whose From user does not match their digest user (check b: From 1005, which is no account,
# From 1002, which is another account, and From mobile, which is a carrier endpoint, all with
# the digest of 1001), and one that adds identity headers to its INVITE (the carrier-header check).
cat >> cli/pjsip.conf <<'Y'
[sw2]
type=endpoint
context=out2
disallow=all
allow=ulaw,alaw
direct_media=no
outbound_auth=1002
aors=sw
from_user=1002
[sw2s]
type=endpoint
context=out2s
disallow=all
allow=ulaw,alaw
direct_media=no
outbound_auth=1001
aors=sw
from_user=1002
[sw5]
type=endpoint
context=out5
disallow=all
allow=ulaw,alaw
direct_media=no
outbound_auth=1001
aors=sw
from_user=1005
[swc]
type=endpoint
context=outc
disallow=all
allow=ulaw,alaw
direct_media=no
outbound_auth=1001
aors=sw
from_user=mobile
Y
cat >> cli/extensions.conf <<'Y'
[out2]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw2,30)
[out2s]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw2s,30)
[out5]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw5,30)
[outc]
exten => _X.,1,Dial(PJSIP/${EXTEN}@swc,30)
[outhdr]
exten => _X.,1,Dial(PJSIP/${EXTEN}@sw,30,b(addidhdr^s^1))
[addidhdr]
exten => s,1,Set(PJSIP_HEADER(add,Diversion)=<sip:0201234567@example.com>\;reason=unconditional)
 same => n,Set(PJSIP_HEADER(add,History-Info)=<sip:0208888888@example.com>\;index=1)
 same => n,Set(PJSIP_HEADER(add,P-Charge-Info)=<sip:0209999999@example.com>)
 same => n,Return()
Y
mkcli cliB 198.18.0.21 198.18.0.7 1001

# carrier-a simulator: digest-protected registrar, challenges INVITEs, refuses 0155555559.
# [trunk] is the carrier calling the account's registered Contact.
cat > carA/pjsip.conf <<'Y'
[global]
type=global
endpoint_identifier_order=username,ip
[t]
type=transport
protocol=udp
bind=198.18.0.30:5060
[acct]
type=endpoint
context=from-switch
disallow=all
allow=ulaw,alaw
direct_media=no
auth=acct
aors=acct
[acct]
type=auth
auth_type=userpass
username=acct
password=CHANGE-ME-CARRIER-A
[acct]
type=aor
max_contacts=1
remove_existing=yes
[acct]
type=identify
endpoint=acct
match=198.18.0.7
Y
cat > carA/extensions.conf <<'Y'
[from-switch]
exten => 0155555559,1,NoOp(CARRIER-A SIM refusing ${EXTEN})
 same => n,Congestion()
exten => _X.,1,NoOp(CARRIER-A SIM got call to ${EXTEN} from ${CALLERID(num)})
 same => n,Answer()
 same => n,Echo()
 same => n,Hangup()
[trunk]
exten => _X.,1,Dial(PJSIP/acct,10)
 same => n,NoOp(TRUNK acct DIALSTATUS=${DIALSTATUS})
 same => n,Hangup()
Y

# carrier-b ("mobile") simulator: IP-trusted, port 16060, calls the switch by DID
cat > carB/pjsip.conf <<'Y'
[global]
type=global
endpoint_identifier_order=ip
[t]
type=transport
protocol=udp
bind=198.18.0.31:16060
[fsbc]
type=endpoint
context=from-switch
disallow=all
allow=ulaw,alaw
direct_media=no
aors=fsbc
[fsbc]
type=aor
contact=sip:198.18.0.7:5060
[fsbc]
type=identify
endpoint=fsbc
match=198.18.0.7
Y
cat > carB/extensions.conf <<'Y'
[from-switch]
exten => _X.,1,NoOp(CARRIER-B SIM got call to ${EXTEN} from ${CALLERID(num)})
 same => n,Answer()
 same => n,Echo()
 same => n,Hangup()
; The carrier calling a number at FreeSBC's public address.
[trunk]
exten => _X.,1,Dial(PJSIP/${EXTEN}@fsbc,10)
 same => n,NoOp(TRUNK fsbc DIALSTATUS=${DIALSTATUS})
 same => n,Hangup()
Y

# --- topology -------------------------------------------------------------
docker network create --subnet 198.18.0.0/24 $P-pub >/dev/null
docker network create --subnet 10.78.0.0/24 $P-priv >/dev/null
ast() { docker run -d --name $P-$1 --network $2 --ip $3 -v "$WORK/$4:/etc/asterisk" --entrypoint asterisk "$IMG" -f -vvv >/dev/null; }
# A FreeSBC host: name, last octet of its own addresses. The container only holds the
# network namespace; FreeSBC is started and stopped inside it, like a service.
node() {
  docker create --name $P-$1 --network $P-priv --ip 10.78.0.$2 --cap-add NET_ADMIN -v "$WORK:/w" \
    -e ADMIN_HASH="$HASH" alpine:3 sleep 86400 >/dev/null
  docker network connect --ip 198.18.0.$2 $P-pub $P-$1
  docker start $P-$1 >/dev/null
}
dev() { docker exec $P-$1 ip -o -4 addr show | awk -v p="$2" 'index($4,p)==1{print $2; exit}'; }
# Put the floating pair on a host and announce it: peers still hold the old MAC.
addrs_up() { # host
  local ip d
  for ip in 10.78.0.2 198.18.0.7; do
    d=$(dev $1 ${ip%.*}.)
    docker exec $P-$1 ip addr add $ip/24 dev $d
    docker exec $P-$1 arping -U -c 1 -I $d $ip >/dev/null 2>&1
  done
}
addrs_down() { local ip; for ip in 10.78.0.2 198.18.0.7; do docker exec $P-$1 ip addr del $ip/24 dev $(dev $1 ${ip%.*}.); done; }
sbc_start() { docker exec -d $P-$1 sh -c 'exec /w/freesbc run -c /w/freesbc.yaml >>/proc/1/fd/1 2>&1'; }
sbc_stop() { docker exec $P-$1 sh -c 'pkill -f "^/w/freesbc run"; while pgrep -f "^/w/freesbc run" >/dev/null; do sleep 0.2; done'; }
# admin API of a node, from inside its network namespace (admin listens on loopback)
adm() { # node METHOD path
  docker run --rm --network container:$P-$1 alpine:3 sh -c \
    'printf "%s %s HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nAuthorization: Basic %s\r\nOrigin: http://127.0.0.1:8080\r\n\r\n" "$0" "$1" "$2" | nc -w 3 127.0.0.1 8080' "$2" "$3" "$AUTH" 2>&1
}
# Start order matters: registrations are attempted once at startup and retried only
# after a long interval, so the registrar side (carriers, FreeSBC) comes up before
# the switch, and the switch before the client.
ast carA $P-pub 198.18.0.30 carA
ast carB $P-pub 198.18.0.31 carB
node fsa 11; addrs_up fsa; sbc_start fsa
node fsb 12   # standby: no floating address, FreeSBC not started
sleep 3
ast sw $P-priv 10.78.0.10 sw
sleep 8
ast cli $P-pub 198.18.0.20 cli
docker run -d --name $P-intr --network $P-priv --ip 10.78.0.50 alpine:3 sleep 3000 >/dev/null

echo "Asterisk: $(rx sw 'core show version' 2>/dev/null | head -1)"
nreg() { rx "$1" 'pjsip show registrations' | grep -c Registered; }
reg2() { [ "$(nreg "$1")" -ge 2 ]; }
reg1() { [ "$(nreg "$1")" -ge 1 ]; }
wait_for reg1 sw  || { echo "FAIL  carrier-a registration"; fail=1; }
wait_for reg2 cli || { echo "FAIL  client registrations"; fail=1; }
rx cli 'pjsip set logger on' >/dev/null
rx sw 'pjsip set logger on' >/dev/null

out=$(docker exec $P-fsb /w/freesbc run -c /w/freesbc.yaml 2>&1); rc=$?
check "standby without the addresses: freesbc run exits 1, 'not assigned to any local interface'" \
  test "$rc:$(grep -q 'is not assigned to any local interface' <<<"$out"; echo $?)" = 1:0

# --- 1. clients -----------------------------------------------------------
check "client 1001 registered with digest; stored Contact keeps fsbc=" \
  bash -c "docker exec $P-sw asterisk -rx 'pjsip show contacts' | grep -q 'transport=udp;fsb'"
rx cli 'channel originate Local/600@out extension s@tone' >/dev/null; sleep 7
check "client -> 600 Echo reached the dialplan after a digest challenge" has sw 'Executing \[600@client-routes:[0-9]+\] Echo'
check "client call carried RTP both ways through FreeSBC" has fsa 'carrier=false stats=.*RTPPacketsRx:[1-9]'
rx sw 'channel originate PJSIP/1001 application Milliwatt' >/dev/null; sleep 4; rx sw 'channel request hangup all' >/dev/null; sleep 1
check "switch -> registered client call rang the client" has cli 'CLIENT SIM got call to 1001'

# --- 2. carriers ----------------------------------------------------------
check "carrier-a REGISTER through FreeSBC succeeded" bash -c "docker exec $P-carA asterisk -rx 'pjsip show contacts' | grep -q 'acct/sip:acct@198.18.0.7:5060;fsbc='"
rx cli 'channel originate Local/0112345678@out extension s@tone' >/dev/null; sleep 7
check "outbound via carrier-a (carrier digest-challenged the INVITE)" has carA 'CARRIER-A SIM got call to 0112345678'
check "  ... through FreeSBC" bash -c "docker logs $P-fsa 2>&1 | grep -q 'call ended.*carrier=true'"
rx cli 'channel originate Local/0155555559@out extension s@tone' >/dev/null; sleep 8
check "carrier-a refused 0155555559, Dial failed over to mobile" has carB 'CARRIER-B SIM got call to 0155555559'
check "  ... carrier-a ended CONGESTION first" has sw 'carrier-a DIALSTATUS=CONGESTION'
rx carA 'channel originate PJSIP/acct application Milliwatt' >/dev/null; sleep 4; rx carA 'channel request hangup all' >/dev/null; sleep 1
check "inbound carrier-a call identified by X-FreeSBC-Carrier" has sw 'carrier=carrier-a X-FreeSBC-Carrier=carrier-a DID=acct '
rx carB 'channel originate PJSIP/5551001@fsbc application Milliwatt' >/dev/null; sleep 4; rx carB 'channel request hangup all' >/dev/null; sleep 1
check "inbound DID call from mobile identified as endpoint mobile" has sw 'carrier=mobile X-FreeSBC-Carrier=mobile DID=5551001'
# --- 2c. a client's Diversion, History-Info and P-Charge-Info stop at the switch ----------
# [from-clients] clears the redirecting information a client's Diversion header set, so the
# carrier endpoint's default send_diversion=yes has nothing to send; Asterisk never forwards
# P-Charge-Info, and History-Info toward the carrier is off by default (send_history_info=no).
# The client's three headers must be visible at the switch, or the last check would pass for
# the wrong reason.
rx carA 'pjsip set logger on' >/dev/null
ndiv=$(cnt carA '^Diversion:'); nhi=$(cnt carA '^History-Info:'); npci=$(cnt carA '^P-Charge-Info:')
rx cli 'channel originate Local/0212345678@outhdr application Wait 2' >/dev/null; sleep 7
rx carA 'pjsip set logger off' >/dev/null
check "a client's Diversion, History-Info and P-Charge-Info reach the switch" \
  bash -c "docker logs $P-sw 2>&1 | grep -q '^Diversion: <sip:0201234567@example.com>' && docker logs $P-sw 2>&1 | grep -q '^History-Info: <sip:0208888888@example.com>' && docker logs $P-sw 2>&1 | grep -q '^P-Charge-Info: <sip:0209999999@example.com>'"
check "  ... the call itself reached carrier-a" has carA 'CARRIER-A SIM got call to 0212345678'
check "  ... and carrier-a received none of the three headers" bash -c "[ $(cnt carA '^Diversion:') -eq $ndiv ] && [ $(cnt carA '^History-Info:') -eq $nhi ] && [ $(cnt carA '^P-Charge-Info:') -eq $npci ]"

# --- 3. / 4. boundaries ---------------------------------------------------
invite() { # dst:port, extra header line (may be empty)
  local ip=${1%:*} port=${1#*:}
  printf 'INVITE sip:600@%s SIP/2.0\r\nVia: SIP/2.0/UDP 10.78.0.50:5099;branch=z9hG4bKt%s\r\nFrom: <sip:1001@10.78.0.50>;tag=a%s\r\nTo: <sip:600@%s>\r\nCall-ID: t%s@x\r\nCSeq: 1 INVITE\r\nContact: <sip:1001@10.78.0.50:5099>\r\nMax-Forwards: 70\r\n%bContent-Length: 0\r\n\r\n' \
    "$1" $$ $$ "$1" $$ "${2:+$2\r\n}" | docker exec -i $P-intr sh -c "nc -u -p 5099 -w 2 $ip $port"
}
out=$(invite 10.78.0.10:5080 "X-FreeSBC-Carrier: carrier-a"); sleep 1
check "5080 from a LAN host that is not a FreeSBC private.ip, forged header: rejected by ACL" has sw "failure to pass ACL 'freesbc-only'"
check "  ... and answered 401, never identified as the carrier" bash -c "echo '$out' | grep -q '401 Unauthorized'"
out=$(invite 10.78.0.10:5060 ""); sleep 1
check "5060 INVITE without credentials is challenged (401)" bash -c "echo '$out' | grep -q '401 Unauthorized'"
rx cli 'channel originate Local/600@spoof extension s@tone' >/dev/null; sleep 7
check "client forged X-FreeSBC-Carrier (sent on the wire)" has cli 'X-FreeSBC-Carrier: carrier-a'
check "  ... FreeSBC stripped it: the switch never ran from-carrier for it" bash -c "! docker logs $P-sw 2>&1 | grep -q 'Executing \[600@from-carrier'"

# --- limits ---------------------------------------------------------------
# Per-user concurrent-call limit (extensions.conf, [from-clients]): at most 3 calls per
# authenticated endpoint, the 4th gets Busy(). The key is the endpoint Asterisk
# authenticated (${CHANNEL(endpoint)}), never the From user. "grp" reads the dialplan's
# GROUP(): the group name is that endpoint, the category is "user".
grp() { rx sw 'group show channels' | awk -v k="$1" '$2==k{n++} END{print n+0}'; }
grp_is() { [ "$(grp "$1")" = "$2" ]; }
lcall() { rx cli "channel originate Local/$1@$2 application Wait 120" >/dev/null 2>&1; }  # exten, context: a call that stays up
refused() { # exten, context: place a call that must be refused
  rx cli "channel originate Local/$1@$2 application Wait 1" >/dev/null 2>&1
}
release() { rx cli 'channel request hangup all' >/dev/null 2>&1; rx sw 'channel request hangup all' >/dev/null 2>&1; sleep 3; }
release
wait_for grp_is 1001 0

# a. one user at the limit: 3 up, the 4th refused
for i in 1 2 3; do lcall 600 out; sleep 0.3; done
wait_for grp_is 1001 3
n=$(cnt sw 'from-clients:[0-9]+\] Busy\(')
refused 600 out
wait_cnt sw 'from-clients:[0-9]+\] Busy\(' "$n" 30
check "a. one user: 3 concurrent calls are up, counted under the endpoint the switch authenticated (group 1001 = 3) [$(grp 1001)]" grp_is 1001 3
check "  ... the 4th is refused Busy() in [from-clients]" bash -c "[ $(cnt sw 'from-clients:[0-9]+\] Busy\(') -eq $((n+1)) ]"
check "  ... and takes no slot: the group is still 3 [$(grp 1001)]" grp_is 1001 3

# b. identification binds the From user to the account: a call whose From user differs from
# its digest user is refused at authentication, never reaches the dialplan and is counted
# under nobody. Three sub-cases with the digest of 1001: From user 1005 (no such account),
# From user 1002 (another account) and From user mobile (a carrier endpoint, which has no
# auth=), while 1001 is at its limit.
swnotice() { log sw | grep 'Failed to authenticate' | tail -1 | sed 's/.*Request /Request /; s/ (callid.*//'; }
spoof() { # exten, context: place a call the mismatched From user must lose
  local nf nd nl n486
  nf=$(cnt sw 'Failed to authenticate'); nd=$(cnt sw '@from-(clients|carrier):'); nl=$(cnt sw 'user-limit endpoint'); n486=$(cnt cli 'SIP/2.0 486')
  rx cli "channel originate Local/$1@$2 application Wait 1" >/dev/null 2>&1
  wait_cnt sw 'Failed to authenticate' "$nf" 30
  SP_FAIL=$(( $(cnt sw 'Failed to authenticate') - nf ))
  SP_DP=$(( $(cnt sw '@from-(clients|carrier):') - nd ))
  SP_LIMIT=$(( $(cnt sw 'user-limit endpoint') - nl ))
  SP_486=$(( $(cnt cli 'SIP/2.0 486') - n486 ))
}
refused_at_auth() { [ "$SP_FAIL" -ge 1 ] && [ "$SP_DP" -eq 0 ] && [ "$SP_LIMIT" -eq 0 ] && [ "$SP_486" -eq 0 ]; }
spoof 600 out5
check "b1. digest 1001 with From user 1005 (no such account): refused at authentication [$SP_FAIL auth failures, $SP_DP dialplan runs, $SP_LIMIT user-limit lines, $SP_486 486s at the client]" refused_at_auth
check "  ... the switch rejected it [$(swnotice)]" bash -c "docker logs $P-sw 2>&1 | grep 'Failed to authenticate' | grep -q '<sip:1005@'"
check "  ... nothing is counted under any of them (group 1001 = 3, 1002 = 0, 1005 = 0)" bash -c "[ '$(grp 1001)' = 3 ] && [ '$(grp 1002)' = 0 ] && [ '$(grp 1005)' = 0 ]"
spoof 600 out2s
check "b2. digest 1001 with From user 1002 (another account): refused at authentication [$SP_FAIL auth failures, $SP_DP dialplan runs, $SP_LIMIT user-limit lines, $SP_486 486s at the client]" refused_at_auth
check "  ... the switch rejected it [$(swnotice)]" bash -c "docker logs $P-sw 2>&1 | grep 'Failed to authenticate' | grep -q '<sip:1002@'"
check "  ... nothing is counted under any of them (group 1001 = 3, 1002 = 0, 1005 = 0)" bash -c "[ '$(grp 1001)' = 3 ] && [ '$(grp 1002)' = 0 ] && [ '$(grp 1005)' = 0 ]"
spoof 600 outc
check "b3. digest 1001 with From user mobile (a carrier endpoint): refused at authentication [$SP_FAIL auth failures, $SP_DP dialplan runs]" refused_at_auth
release
wait_for grp_is 1001 0

# c. a user-to-user call counts, against the caller
for i in 1 2 3; do lcall 1002 out; sleep 0.3; done
wait_for grp_is 1001 3
n=$(cnt sw 'from-clients:[0-9]+\] Busy\(')
refused 1002 out
wait_cnt sw 'from-clients:[0-9]+\] Busy\(' "$n" 30
check "c. user-to-user: three calls 1001 -> 1002 are up and count against the caller (group 1001 = 3) [$(grp 1001)]" grp_is 1001 3
check "  ... the callee is not counted (group 1002 = 0) [$(grp 1002)]" grp_is 1002 0
check "  ... the 4th user-to-user call is refused Busy() before any Dial" bash -c "[ $(cnt sw 'from-clients:[0-9]+\] Busy\(') -eq $((n+1)) ]"

# d. another user is still admitted while 1001 is at its limit
lcall 600 out2
wait_for grp_is 1002 1
check "d. another user (1002) is still admitted, and counted under its own key (group 1002 = 1) [$(grp 1002)]" grp_is 1002 1
check "  ... while 1001 stays at its limit (group 1001 = 3) [$(grp 1001)]" grp_is 1001 3
release
wait_for grp_is 1001 0
check "the slots were released when the calls hung up (group 1001 = 0, 1002 = 0)" bash -c "[ '$(grp 1001)' = 0 ] && [ '$(grp 1002)' = 0 ]"

# --- 5. qualify and drain -------------------------------------------------
cstat() { rx sw 'pjsip show contacts' | grep -E "Contact: +$1/" | grep -oE '(Avail|Unavail|NonQual|Unknown)'| head -1; }
echo "INFO  contact status before drain: carrier-a=$(cstat carrier-a) mobile=$(cstat mobile) 1002=$(cstat 1002)"
check "qualify: carrier contacts are Avail" bash -c "[ '$(cstat carrier-a)' = Avail ] && [ '$(cstat mobile)' = Avail ]"

echo "INFO  drain: $(adm fsa POST /api/drain | tail -1)"
check "FreeSBC reports draining" bash -c "docker run --rm --network container:$P-fsa alpine:3 sh -c 'printf \"GET /api/drain HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nAuthorization: Basic $AUTH\r\n\r\n\" | nc -w 3 127.0.0.1 8080' | grep -q '\"draining\":true'"
sleep 12
echo "INFO  contact status while draining: carrier-a=$(cstat carrier-a) mobile=$(cstat mobile)"
check "qualify OPTIONS to a carrier host through the draining FreeSBC were answered 503" bash -c "[ $(opt_resp sw 503) -ge 2 ]"
check "  ... and the 503 did NOT mark the contacts Unavail (any response counts as reachable)" bash -c "[ '$(cstat carrier-a)' = Avail ] && [ '$(cstat mobile)' = Avail ]"
a_ended=$(cnt fsa 'call ended')
na=$(cnt sw 'carrier-a DIALSTATUS=CONGESTION'); nm=$(cnt sw 'mobile DIALSTATUS=CONGESTION')
rx sw 'channel originate Local/carrier0198765401@t application Wait 3' >/dev/null
wait_cnt sw 'mobile DIALSTATUS=CONGESTION' "$nm" 20
check "drain: outbound carrier-a got 503 (CONGESTION), Dial went on to mobile, refused the same way" bash -c "[ $(cnt sw 'carrier-a DIALSTATUS=CONGESTION') -gt $na ] && [ $(cnt sw 'mobile DIALSTATUS=CONGESTION') -gt $nm ]"
rx carB 'channel originate Local/5551001@trunk application Milliwatt' >/dev/null; sleep 4
check "drain: a new inbound mobile call is refused 503" has carB 'TRUNK fsbc DIALSTATUS=CONGESTION'
rx carA 'channel originate Local/7771@trunk application Milliwatt' >/dev/null; sleep 4
check "drain: a new inbound call to carrier-a's registered Contact is refused 503" has carA 'TRUNK acct DIALSTATUS=CONGESTION'
check "  ... and no new call was carried" bash -c "[ $(cnt fsa 'call ended') -eq $a_ended ]"
m=$(adm fsa GET /metrics | grep 'freesbc_edge_invite_rejects_total{reason="draining"}' | awk '{print $2}')
check "FreeSBC counted the draining rejects" bash -c "[ '${m:-0}' -ge 4 ]"
# a registered agent still takes calls from the switch, and places its own
n=$(cnt cli 'CLIENT SIM got call to 1001')
rx sw 'channel originate PJSIP/1001 application Milliwatt' >/dev/null; sleep 4; rx sw 'channel request hangup all' >/dev/null; sleep 2
check "drain: switch -> agent still rings (client calls are admitted)" bash -c "[ $(cnt cli 'CLIENT SIM got call to 1001') -gt $n ]"
c=$(cnt sw 'Executing \[600@client-routes:[0-9]+\] Echo')
rx cli 'channel originate Local/600@out extension s@tone' >/dev/null; sleep 7
check "drain: agent -> 600 still admitted" bash -c "[ $(cnt sw 'Executing \[600@client-routes:[0-9]+\] Echo') -gt $c ]"
echo "INFO  undrain: $(adm fsa DELETE /api/drain | tail -1)"
sleep 12
check "after DELETE /api/drain the carrier contacts are Avail" bash -c "[ '$(cstat carrier-a)' = Avail ] && [ '$(cstat mobile)' = Avail ]"
rx sw 'channel originate Local/carrier0198765409@t extension tone@t' >/dev/null; sleep 7
check "  ... and an outbound carrier call goes through again" has carA 'CARRIER-A SIM got call to 0198765409'

# --- 6. restart of FreeSBC: stale Contacts --------------------------------------
echo "INFO  1001 contacts before restart: $(rx sw 'pjsip show contacts' | grep -cE 'Contact: +1001/')"
sbc_stop fsa; sbc_start fsa; sleep 5   # a restart starts not draining; its bindings are gone
probe() { # user: dial it from the switch, wait for the T-RESULT line
  local n; n=$(cnt sw "T-RESULT $1 ")
  rx sw "channel originate Local/probe$1@t application Wait 1" >/dev/null
  wait_cnt sw "T-RESULT $1 " "$n" 60
  log sw | grep "T-RESULT $1 " | tail -1 | sed 's/.*"T-RESULT/T-RESULT/'
}
n404=$(opt_resp sw 404)
r=$(probe 1001); echo "INFO  switch -> 1001 with a stale Contact (FreeSBC restarted): $r"
check "stale Contact (unknown fsbc= token): FreeSBC answers 404, Dial ends CHANUNAVAIL at once" bash -c "echo '$r' | grep -q 'DIALSTATUS=CHANUNAVAIL' && echo '$r' | grep -qE 'SECS=[0-2]\"'"
sleep 10
check "qualify OPTIONS to the stale Contact of 1002 were answered 404" bash -c "[ $(opt_resp sw 404) -gt $n404 ]"
echo "INFO  1002 (qualify 5 s) stale contact after the restart: $(cstat 1002)  [1001 (no qualify): $(cstat 1001)]"
check "  ... the 404 did NOT mark the stale Contact Unavail (any response counts as reachable)" bash -c "[ '$(cstat 1002)' = Avail ]"
r=$(probe 1002); echo "INFO  switch -> 1002, qualify still says Avail: $r"
check "  ... so Dial still tries it and gets the same 404 -> CHANUNAVAIL" bash -c "echo '$r' | grep -q 'DIALSTATUS=CHANUNAVAIL'"

# --- 7. A dies during calls; B takes the addresses over ----------------------
# Register the agents again (FreeSBC restarted above), then put three channels on A: an
# agent call to 600 and an outbound call to carrier-a (two channels).
docker restart $P-cli >/dev/null
wait_for reg2 cli || { echo "FAIL  client re-registration after FreeSBC restarted"; fail=1; }
sleep 2
# Both calls carry a continuous tone from the originating side, so media only stops when A dies.
rx cli 'channel originate Local/600@out application Milliwatt' >/dev/null
rx cli 'channel originate Local/0112345679@out application Milliwatt' >/dev/null
sleep 15
# One line per channel, "<call> <channel>": the two legs of a bridged call share the bridge
# ID (last field but one); a channel in no bridge is a call of its own.
live=$(rx sw 'core show channels concise' | awk -F'!' '/^PJSIP\//{print ($(NF-1) == "" ? $1 : $(NF-1)), $1}')
check "three channels still up 15 s later (rtp_timeout=10 does not fire while media flows)" test "$(echo "$live" | grep -c .)" -eq 3
# True when the media timeout ended both calls: every channel is gone, and each call has a
# timeout line of one of its own channels. The leg that times out first hangs up the other,
# which then logs none. "Gone" is Asterisk saying so; no answer does not count.
torn_down() {
  local c calls
  calls=$(echo "$live" | cut -d' ' -f1 | sort -u)
  [ "$(echo "$calls" | grep -c .)" -eq 2 ] || return 1
  for c in $(echo "$live" | cut -d' ' -f2); do
    rx sw "core show channel $c" | grep -q 'is not a known channel' || return 1
  done
  for c in $calls; do
    has sw "Disconnecting channel '($(echo "$live" | awk -v k="$c" '$1==k{print $2}' | paste -sd'|' -))' for lack of audio RTP activity" || return 1
  done
}

tloss=$(secs)
docker kill $P-fsa >/dev/null   # the host is gone: no BYE, and the addresses with it
addrs_up fsb; sbc_start fsb     # what the failover manager does
first=; i=0
while [ $(( $(secs) - tloss )) -lt 90 ] && [ -z "$first" ]; do
  i=$((i+1)); num=$(printf '01987655%02d' $i)
  rx sw "channel originate Local/carrier$num@t extension tone@t" >/dev/null
  for _ in 1 2 3; do
    sleep 1
    if has carA "SIM got call to $num" || has carB "SIM got call to $num"; then first=$(( $(secs) - tloss )); break; fi
  done
done
check "takeover: B started on the moved addresses, a switch -> carrier call goes through" test -n "$first"
echo "INFO  TAKEOVER: ${first:-none} s from the loss of A to the first working call (attempt $i; addresses moved by this script at once, so no failover manager's detection time is included)"

wait_for torn_down
check "media timeout: the switch tore down all three channels of the calls that were on A (rtp_timeout=10)" torn_down
echo "INFO  media timeout seen $(( $(secs) - tloss )) s after the loss of A (10 s in this test, 30 s shipped)"
rx cli 'channel request hangup all' >/dev/null; rx carA 'channel request hangup all' >/dev/null

# The client refreshes its registration on its own (120 s interval); nothing on it is touched.
wait_cnt fsb 'registration accepted.*aor=1001@' 0 240
check "client 1001 registered again, through B" has fsb 'registration accepted.*aor=1001@'
echo "INFO  client 1001 registered again $(( $(secs) - tloss )) s after the loss of A"
sleep 2
ended() { cnt fsb "call ended.*carrier=$1 stats=.*RTPPacketsRx:[1-9]"; }   # calls on B that carried RTP

r=$(ended false); c=$(cnt sw 'Executing \[600@client-routes:[0-9]+\] Echo')
rx cli 'channel originate Local/600@out extension s@tone' >/dev/null; sleep 7
check "after takeover: client -> switch call, with RTP through B" bash -c "[ $(cnt sw 'Executing \[600@client-routes:[0-9]+\] Echo') -gt $c ] && [ $(ended false) -gt $r ]"

r=$(ended false); n=$(cnt cli 'CLIENT SIM got call to 1001')
rx sw 'channel originate PJSIP/1001 application Milliwatt' >/dev/null; sleep 4; rx sw 'channel request hangup all' >/dev/null; sleep 2
check "after takeover: switch -> client call, with RTP through B" bash -c "[ $(cnt cli 'CLIENT SIM got call to 1001') -gt $n ] && [ $(ended false) -gt $r ]"

# The switch has not registered its trunk again, so the carrier's Contact carries a token B
# does not know: FreeSBC passes the Request-URI on unchanged.
r=$(ended true); n=$(cnt cli 'CLIENT SIM got call to 1001')
rx carA 'channel originate PJSIP/acct application Milliwatt' >/dev/null; sleep 5; rx carA 'channel request hangup all' >/dev/null; sleep 2
check "after takeover: carrier-a -> switch call to the old registered Contact rings the client, with RTP through B" bash -c "[ $(cnt cli 'CLIENT SIM got call to 1001') -gt $n ] && [ $(ended true) -gt $r ]"
check "  ... and B logged the unknown registration token" has fsb 'unknown or expired registration token'
r=$(ended true); n=$(cnt sw 'carrier=mobile X-FreeSBC-Carrier=mobile DID=5551001')
rx carB 'channel originate PJSIP/5551001@fsbc application Milliwatt' >/dev/null; sleep 5; rx carB 'channel request hangup all' >/dev/null; sleep 2
check "after takeover: inbound DID call from mobile, with RTP through B" bash -c "[ $(cnt sw 'carrier=mobile X-FreeSBC-Carrier=mobile DID=5551001') -gt $n ] && [ $(ended true) -gt $r ]"

r=$(ended true)
rx sw 'channel originate Local/carrier0112340000@t extension tone@t' >/dev/null; sleep 7
check "after takeover: switch -> carrier call, with RTP through B" bash -c "docker logs $P-carA 2>&1 | grep -q 'CARRIER-A SIM got call to 0112340000' && [ $(ended true) -gt $r ]"

# --- 8. one Contact per agent ---------------------------------------------
# The same user from another address, as after a network change. The first client is killed,
# so it neither unregisters nor takes the Contact back with a refresh during the checks.
# $3 is the contact's hash: the printed URI is cut before the fsbc= token
contacts() { rx sw 'pjsip show contacts' | grep -E 'Contact: +1001/' | awk '{print $3}'; }
docker kill $P-cli >/dev/null
before=$(contacts)
ast cliB $P-pub 198.18.0.21 cliB
wait_for reg1 cliB || { echo "FAIL  second client registration"; fail=1; }
sleep 2
check "max_contacts=1 + remove_existing: a registration from another address replaced the Contact (exactly one)" \
  bash -c "[ -n '$before' ] && [ '$(contacts | grep -c .)' = 1 ] && [ '$(contacts)' != '$before' ]"
n=$(cnt cliB 'CLIENT SIM got call to 1001')
rx sw 'channel originate PJSIP/1001 application Milliwatt' >/dev/null; sleep 4; rx sw 'channel request hangup all' >/dev/null; sleep 1
check "  ... and switch -> 1001 rings the new one" bash -c "[ $(cnt cliB 'CLIENT SIM got call to 1001') -gt $n ]"

# --- 9. no FreeSBC at the addresses ----------------------------------------
# B loses the addresses and nobody takes them: what the switch sees until a takeover.
docker stop -t 1 $P-cliB >/dev/null
nd=$(cnt sw 'carrier-a DIALSTATUS=')
addrs_down fsb; tstop=$(secs)
callfile Local/carrier0198765402@t
check "a running FreeSBC that loses its addresses keeps running" docker exec $P-fsb pgrep -f '^/w/freesbc run'
wait_cnt sw 'carrier-a DIALSTATUS=' "$nd" 60
last=$(log sw | grep 'carrier-a DIALSTATUS=' | tail -1 | sed 's/.*"\(carrier-a DIALSTATUS[^"]*\)".*/\1/')
echo "INFO  Dial toward the silent FreeSBC ended after $(( $(secs) - tstop )) s: $last"
check "Dial to a FreeSBC that does not answer ends CHANUNAVAIL" bash -c "echo '$last' | grep -q 'DIALSTATUS=CHANUNAVAIL'"
sleep 10
echo "INFO  contact status with no FreeSBC: carrier-a=$(cstat carrier-a) mobile=$(cstat mobile)"
check "qualify: the carrier contacts are Unavail (OPTIONS timed out)" bash -c "[ '$(cstat carrier-a)' = Unavail ] && [ '$(cstat mobile)' = Unavail ]"
rx sw 'channel request hangup all' >/dev/null; sleep 2
nd=$(cnt sw 'mobile DIALSTATUS='); t0=$(secs)
rx sw 'channel originate Local/carrier0198765403@t application Wait 3' >/dev/null
wait_cnt sw 'mobile DIALSTATUS=' "$nd" 20
check "  ... and Dial skips both at once (CHANUNAVAIL)" bash -c "[ $(( $(secs) - t0 )) -le 8 ] && docker logs $P-sw 2>&1 | grep 'mobile DIALSTATUS=' | tail -1 | grep -q CHANUNAVAIL"

echo; [ $fail = 0 ] && echo "ALL PASS" || echo "SOME CHECKS FAILED"
exit $fail
