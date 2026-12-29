#!/usr/bin/env bash
# End-to-end test. Use a disposable offline VM with a clean systemd boot only.
# The VM must be discarded afterward. No public network or real keys needed.
set -euo pipefail
export LC_ALL=C
die() { echo "$*" >&2; exit 2; }
[ "${ARA_DISPOSABLE_BACKBONE_LAB:-}" = 1 ] && [ "$(id -u)" = 0 ] || die 'Requires an explicitly disposable root test VM'
[ -d /run/systemd/system ] && [ "$(ls -1 /sys/class/net)" = lo ] && [ -z "$(ip netns list)" ] || die 'Disconnect all NICs, use a fresh guest'
[ -n "${ARA_BIN:-}" ] && [[ "$ARA_BIN" = /* ]] || die 'Set ARA_BIN to an absolute path'
work=/run/lab
labbin=/usr/local/lib/ara-test
for path in "$work" "$labbin" /run/lab-ssh /etc/ara-backbone /var/lib/ara-backbone /run/ara-backbone \
    /run/systemd/system/ara-backbone@lab-{edge,exit}.service.d; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || die "Existing path $path"
done
for name in arapairtest aratunneltest; do
    if getent passwd "$name" >/dev/null; then die "Existing account $name"; fi
done
for tool in bash ip nft wg openssl python3 systemctl ssh sshd ssh-keygen runuser useradd timeout; do
    command -v "$tool" >/dev/null || die "Required tool missing: $tool"
done
for f in ara-backbone ara-edge ara-control ara sing-box standbyfixture; do
    test -f "$ARA_BIN/$f" || die "Missing $f"
done
if [ -f "$ARA_BIN/SHA256SUMS" ]; then (cd "$ARA_BIN" && sha256sum --quiet -c SHA256SUMS); fi
cmp "$ARA_BIN/ara-backbone" /usr/bin/ara-backbone
cmp "$ARA_BIN/sing-box" /usr/lib/ara/sing-box
cd "$(dirname "$0")/standby"
install -d -m755 "$labbin"
for tool in ara-edge ara-control ara sing-box; do install -m755 "$ARA_BIN/$tool" "$labbin/$tool"; done
install -m755 "$ARA_BIN/standbyfixture" "$labbin/setup"
for m in ipip ip_gre veth wireguard nf_tables; do modprobe "$m"; done
useradd --system --no-create-home --shell /usr/sbin/nologin arapairtest
cleanup(){
    trap - EXIT
    set +e
    for side in edge exit; do
        systemctl stop "ara-backbone@lab-$side.service" >/dev/null 2>&1
        ip netns pids "$side" 2>/dev/null | xargs -r kill -TERM 2>/dev/null
        ip netns del "$side" 2>/dev/null
    done
    echo "Discard this test guest."
}
trap cleanup EXIT
mkdir -m 0700 "$work"

ip netns add edge
ip netns add exit
ip link add left type veth peer name right
ip link set left netns edge
ip link set right netns exit
for side in edge exit; do
 if [ "$side" = edge ]; then dev=left; addr=192.0.2.10; else dev=right; addr=192.0.2.20; fi
 ip -n "$side" link set lo up
 ip -n "$side" addr add "$addr/24" dev "$dev"
 ip -n "$side" link set "$dev" up
 d="/run/systemd/system/ara-backbone@lab-$side.service.d"
 mkdir -p "$d"; printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$side" > "$d/netns.conf"
 ara-backbone keygen --name lab --side "$side" --json > "/run/lab/$side-public.json"
done
systemctl daemon-reload
public(){ python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["public_key"])' "/run/lab/$1-public.json"; }
mtu=${ARA_TEST_MTU:-0}
ara-backbone plan --name lab --mtu "$mtu" --link test --slot 11 --subnet 10.77.82.0/28 --tcp 20441,20443 --udp 20442 --wg-port 51900 --rescue-ssh --edge 192.0.2.10 --exit 192.0.2.20 --edge-key "$(public edge)" --exit-key "$(public exit)" --out /run/lab/params.json --json > /run/lab/plan.json

# A legacy installation may already send only the inter-node services
# through a separate WireGuard device. Its ordinary SSH route looks normal.
# Test both the destination selector and the reply selector before staging.
(
    hash=$(python3 -c 'import json;print(json.load(open("/run/lab/plan.json"))["data"]["hash"])')
    snapshot(){
        ip -n "$side" -br link
        ip -n "$side" -o -4 route show table all
        ip -n "$side" -o -4 rule show
        ip netns exec "$side" nft list ruleset
    }
    for side in edge exit; do
        if [ "$side" = edge ]; then
            peer=192.0.2.20; localip=192.0.2.10; field=dport
        else
            peer=192.0.2.10; localip=192.0.2.20; field=sport
        fi
        ip -n "$side" link add wg-legacy type wireguard
        ip -n "$side" link set wg-legacy up
        ip -n "$side" route add "$peer"/32 dev wg-legacy src "$localip" table 4119
        ip -n "$side" rule add iif lo to "$peer"/32 ipproto tcp "$field" 20441 priority 4321 table 4119
        ip -n "$side" route get "$peer" from "$localip" ipproto tcp "$field" 20441 | grep -qw wg-legacy
        snapshot > "$work/preflight-before"
        if ip netns exec "$side" timeout 9s ara-backbone test --config "$work/params.json" --side "$side" --hash "$hash" >"$work/refusal" 2>&1; then
            die "The trial accepted a conflicting service route"
        fi
        if ! grep -q 'existing route conflict' "$work/refusal"; then
            cat "$work/refusal" >&2
            die "The trial failed to identify the service route on $side"
        fi
        snapshot > "$work/preflight-after"
        cmp "$work/preflight-before" "$work/preflight-after"
        ip -n "$side" rule del priority 4321 table 4119
        ip -n "$side" link del wg-legacy
        echo "PASS previous route preserved on $side"
    done
)

routes(){
 for x in edge exit; do ara-backbone status --name lab --side "$x"; done
 python3 -IB verify_routes.py
 ip -n edge route get 192.0.2.20 ipproto tcp dport 22 | grep -qw left
 ip -n edge route get 192.0.2.20 ipproto udp dport 53 | grep -qw left
}
both(){
 echo "Waiting for $1 at $(date -u +%T)"
 local stop=$((SECONDS + $2))
 while [ "$SECONDS" -lt "$stop" ]; do
  if [ -f /run/ara-backbone/lab-edge/status.json ] && [ -f /run/ara-backbone/lab-exit/status.json ] && grep -Eq '"route": *"'"$1"'"' /run/ara-backbone/lab-edge/status.json && grep -Eq '"route": *"'"$1"'"' /run/ara-backbone/lab-exit/status.json; then
   echo "$1 both sides at $(date -u +%T)"; routes; return
  fi
  sleep 1
 done
 routes
 echo "FAIL waiting for $1"
 return 1
}
doexit(){ ip netns exec exit nft "$@"; }

umask 077
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 1 -subj '/CN=edge.example' -addext 'subjectAltName=DNS:edge.example,DNS:exit.example' -keyout "$work/key.pem" -out "$work/cert.pem" >"$work/cert.log" 2>&1
"$labbin/setup" "$work/control"
python3 -IB e2e.py prepare
"$labbin/ara" node backbone pair plan --config "$work/e2e.json" --json > "$work/prepared"
hash=$(python3 -c 'import json;print(json.load(open("/run/lab/prepared"))["data"]["hash"])')
pair=(--config "$work/e2e.json" --hash "$hash")
ip netns exec exit python3 -IB e2e.py serve &
for side in exit edge; do
 i=0
 for file in "$work/control/staged/$side/"*.json; do
   i=$((i+1))
   ip netns exec "$side" "$labbin/sing-box" check -c "$file"
   ip netns exec "$side" "$labbin/sing-box" run -c "$file" > "$work/$side-$i.log" 2>&1 &
 done
done
mkdir -p "$work/state"

chown -R arapairtest: "$work"
app(){ ip netns exec edge runuser -u arapairtest -- "$@"; }
panel(){ ip netns exec edge python3 -IB panel.py "$@"; }
current_route(){ python3 -c 'import json;print(json.load(open("/run/ara-backbone/lab-edge/status.json"))["route"])'; }
check(){ ip netns exec edge python3 -IB e2e.py client; }
hy_https(){ ip netns exec edge python3 -IB e2e.py hy-https; }
app env ARA_TRANSIT_DIR="$work/control/staged/descriptors" "$labbin/ara-edge" -config "$work/edge.json" >"$work/data.log" 2>&1 &
edge_pid=$!
start_panel(){
    app "$labbin/ara-control" --state-dir "$work/control" --panel-id owner --listen 127.0.0.1:21104 --monitor-edge-status "$work/edge.status" >> "$work/controller.log" 2>&1 &
    panel_pid=$!
    sleep 2
    kill -0 "$panel_pid"
}
stop_panel(){
    local control=""
    for pid in $(ip netns pids edge); do
        if [ "$(readlink "/proc/$pid/exe" || true)" = "$labbin/ara-control" ]; then
            [ -z "$control" ] || die 'Multiple control processes in the lab'
            control=$pid
        fi
    done
    test -n "$control"
    kill -TERM "$control"
    wait "$panel_pid"
}
start_panel
kill -0 "$edge_pid"
python3 -IB e2e.py healthy
check
panel plan
panel empty
link=$(python3 -c 'import json;print(json.load(open("/run/lab/control/link.json"))["id"])')
ara-backbone plan --name lab --mtu "$mtu" --link "$link" --slot 11 --subnet 10.77.82.0/28 --wg-port 51900 --rescue-ssh \
  --edge 192.0.2.10 --exit 192.0.2.20 --edge-key "$(public edge)" --exit-key "$(public exit)" \
  --edge-status "$work/edge.status" --json > "$work/autoplan"
test "$(python3 -c 'import json;print(json.load(open("/run/lab/autoplan"))["data"]["hash"])')" = "$hash"
echo PASS-detect-ports

ip netns exec edge ara-backbone test "${pair[@]}" --side edge & a=$!
sleep 1.4
ip netns exec exit ara-backbone test "${pair[@]}" --side exit & b=$!
wait "$a"; wait "$b"
for s in edge exit; do
 ! ip -n "$s" -br link | grep -q 'araw-' || exit 4
 ! ip netns exec "$s" nft list tables | grep -q 'ara_pair_lab' || exit 4
done
echo PASS-trial

ip netns exec edge ara-backbone apply "${pair[@]}" --side edge --edge-status "$work/edge.status" --panel-user arapairtest & a=$!
ip netns exec exit ara-backbone apply "${pair[@]}" --side exit & b=$!
wait "$a";wait "$b"

both direct 15
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
check
# Warm up a real QUIC session on the larger ordinary path. Keep the
# adapters running while the same endpoints move to a smaller interface.
hy_https
source private_ssh.sh
ssh_lab_start
doexit 'add table inet outage'
doexit 'add chain inet outage input {type filter hook input priority -155; policy accept;}'
doexit 'add chain inet outage outer {type filter hook input priority -156; policy accept;}'
# Lose the preferred protocol alone. New requests must still take a direct
# TCP transport and return to QUIC automatically once it recovers.
doexit 'add rule inet outage input iifname "right" udp dport 20441-20443 drop'
python3 -IB e2e.py tcp
both direct 5
check
doexit flush chain inet outage input
python3 -IB e2e.py healthy
both direct 5
check
hy_https
echo PASS-UDP-fallback-and-return
doexit 'add rule inet outage input iifname "right" tcp dport {22,20441-20443} drop'
if verify_ssh 192.0.2.20; then echo FAIL-direct-ssh; exit 1; fi
echo PASS-public-ssh-unreachable
python3 -IB e2e.py udp
check
sleep 17
both direct 5
hy_https
echo PASS-UDP-only
# Switching must continue with Control offline and public SSH unreachable.
stop_panel
doexit 'add rule inet outage input iifname "right" udp dport 20441-20443 drop'
both ipip 60
verify_ssh 10.77.82.2
python3 -IB e2e.py healthy
check
hy_https
echo PASS-standby-without-control
start_panel
panel "$(current_route)" healthy
doexit 'add rule inet outage outer iifname "right" ip protocol 4 drop'
both gre 37
verify_ssh 10.77.82.4
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
check
hy_https
doexit 'add rule inet outage outer iifname "right" ip protocol 47 drop'
both unavailable 40
python3 -IB e2e.py down
panel unavailable down
ip netns exec edge python3 -IB e2e.py blocked
python3 -IB verify_routes.py
if [ "${ARA_TEST_BOTH_OFFLINE:-0}" = 1 ]; then
    # Return to the ordinary network while WireGuard cannot convey a choice.
    start=$SECONDS
    doexit flush chain inet outage input
    sleep 158
    test "$(current_route)" = unavailable
    ip netns exec edge python3 -IB e2e.py blocked
    both direct 76
    test $((SECONDS-start)) -ge 180
    python3 -IB e2e.py healthy
    panel direct healthy
    check
    hy_https
    echo "PASS-both-offline $((SECONDS-start))s"
    doexit flush chain inet outage outer
    for attempt in {1..20}; do
        if grep -q '"peer_confirmed":true' /run/ara-backbone/lab-edge/status.json; then break; fi
        sleep 1
    done
    grep -q '"peer_confirmed":true' /run/ara-backbone/lab-edge/status.json
    doexit 'add rule inet outage input iifname "right" tcp dport {22,20441-20443} drop'
    doexit 'add rule inet outage input iifname "right" udp dport 20441-20443 drop'
    both ipip 60
else
    doexit flush chain inet outage outer
    both ipip 22
fi
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
check
# A working route on a different carrier cannot reset a subscription budget.
panel quota 1
sleep 4
ip netns exec edge python3 -IB e2e.py limited
panel mode gre
both gre 18
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
ip netns exec edge python3 -IB e2e.py limited
panel quota 500000000
sleep 4
check
echo PASS-subscription-budget-across-carriers
doexit 'add rule inet outage outer iifname "right" ip protocol 47 drop'
both ipip 35
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
check
hy_https
echo PASS-priority-reversal
if [ "${ARA_TEST_DIRECT_QUIC:-0}" = 1 ]; then
 doexit flush chain inet outage input
 doexit 'add rule inet outage input iifname "right" tcp dport {22,20441-20443} drop'
 start=$SECONDS
 sleep 22
 grep -q quic_recovering /run/ara-backbone/lab-edge/status.json || { cat /run/ara-backbone/lab-edge/status.json; exit 11; }
 echo PASS-separate-QUIC-probe
 both ipip 4
 sleep 147
 both ipip 5
 both direct 51
 test $((SECONDS-start)) -ge 180
 echo "PASS-QUIC-recovery $((SECONDS-start))s"
 python3 -IB e2e.py udp
 check
 hy_https
 doexit delete table inet outage
else
 doexit delete table inet outage
 runuser -u arapairtest -- ara-backbone set --name lab --hash "$hash" --mode auto --retry-direct
 both direct 15
fi
python3 -IB e2e.py healthy
panel "$(current_route)" healthy
check
hy_https
verify_ssh 192.0.2.20
for side in edge exit; do
 ara-backbone rollback --name lab --side "$side" --hash "$hash"
 ! ip -n "$side" rule | grep '51011\|protocol 242' || exit 4
 ! ip -n "$side" -br link | grep 'ara[wo]-' || exit 4
 ! ip netns exec "$side" nft list tables | grep ara_pair_lab || exit 4
 ! systemctl is-enabled "ara-backbone@lab-$side" || exit 4
done
echo PASS-rollback
panel empty
echo PASS-E2E
