#!/system/bin/sh
# Foreground companion for a privileged host. Run AFTER the dual-stack TCP/UDP
# TPROXY listeners are accepting connections. The containing service reserves
# the mark bit, priority and routing table, and stops this helper before them.
set -eu
PATH=/system/bin:/system/xbin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

die() { echo "$*" >&2; exit 1; }
decimal() {
case "$1" in ''|*[!0-9]*|0?*) return 1;; esac
[ "${#1}" -le 9 ] || { [ "${#1}" -eq 10 ] && [ "$1" \< 2147483648 ]; }
}
[ "$#" -eq 5 ] || die 'usage: tproxy.sh ENGINE_PID ENGINE_UID CLIENT_UID V4_PORT V6_PORT'
for arg in "$@"; do decimal "$arg" || die 'expected unsigned decimal arguments'; done
engine=$1
owner=$2
user=$3
v4=$4
v6=$5
[ "$engine" -gt 1 ] && [ "$user" -gt 0 ] && [ "$user" != "$owner" ] || die 'invalid PID or client UID'
for port in "$v4" "$v6"; do [ "$port" -gt 0 ] && [ "$port" -lt 65536 ] || die 'invalid listener port'; done
[ "$(id -u)" = 0 ] || die 'requires a privileged network namespace'
[ "$(stat -c %u "/proc/$engine")" = "$owner" ] || die 'wrong Corduit process owner'
identity=$(cat "/proc/$engine/stat")
birth=$(echo "${identity##*) }" | cut -d ' ' -f 20)
decimal "$birth" || die 'cannot verify engine start time'

table=31481
priority=9950
mark=0x40000000/0x40000000
out=CDOUT_$$
pre=CDPRE_$$
v4_stage=0
v6_stage=0

select_family() {
family=$1
if [ "$family" = -4 ]; then
    xt=iptables; local_ip=127.0.0.1; port=$v4; prefix=0.0.0.0/0; multicast=224.0.0.0/4
else
    xt=ip6tables; local_ip=::1; port=$v6; prefix=::/0; multicast=ff00::/8
fi
}

remove_family() {
select_family "$1"
stage=$2
if [ "$stage" -ge 6 ]; then "$xt" -w 3 -t mangle -D OUTPUT -m owner --uid-owner "$user" -j "$out" || return 1; fi
if [ "$stage" -ge 5 ]; then "$xt" -w 3 -t mangle -D PREROUTING -i lo -m mark --mark "$mark" -j "$pre" || return 1; fi
if [ "$stage" -ge 4 ]; then ip "$family" rule del pref "$priority" fwmark "$mark" lookup "$table" || return 1; fi
if [ "$stage" -ge 3 ]; then ip "$family" route del local "$prefix" dev lo table "$table" || return 1; fi
if [ "$stage" -ge 2 ]; then
    "$xt" -w 3 -t mangle -F "$pre" && "$xt" -w 3 -t mangle -X "$pre" || return 1
fi
if [ "$stage" -ge 1 ]; then
    "$xt" -w 3 -t mangle -F "$out" && "$xt" -w 3 -t mangle -X "$out" || return 1
fi
}

cleanup() {
code=$?
trap - EXIT HUP TERM INT
remove_family -6 "$v6_stage" || code=1
remove_family -4 "$v4_stage" || code=1
exit "$code"
}
trap cleanup EXIT
trap 'exit 0' HUP TERM INT

advance() {
if [ "$family" = -4 ]; then v4_stage=$1; else v6_stage=$1; fi
}

for family in -4 -6; do
select_family "$family"
rules=$(ip "$family" rule show)
if echo "$rules" | grep -Eq "^$priority:|lookup $table( |$)|fwmark 0x40000000(/| )"; then
    die "policy resources in use for $family"
fi
routes=$(ip "$family" route show table all)
if echo "$routes" | grep -Eq " table $table( |$)"; then die "table $table occupied for $family"; fi
"$xt" -w 3 -t mangle -N "$out"
advance 1
"$xt" -w 3 -t mangle -N "$pre"
advance 2

"$xt" -w 3 -t mangle -A "$out" -o lo -j RETURN
"$xt" -w 3 -t mangle -A "$out" -d "$multicast" -j RETURN
if [ "$family" = -4 ]; then
    "$xt" -w 3 -t mangle -A "$out" -d 255.255.255.255/32 -j RETURN
fi
for proto in tcp udp; do
    "$xt" -w 3 -t mangle -A "$out" -p "$proto" -j MARK --set-xmark "$mark"
    "$xt" -w 3 -t mangle -A "$pre" -p "$proto" -j TPROXY --on-ip "$local_ip" --on-port "$port" --tproxy-mark "$mark"
done
ip "$family" route add local "$prefix" dev lo table "$table"
advance 3
ip "$family" rule add pref "$priority" fwmark "$mark" lookup "$table"
advance 4
"$xt" -w 3 -t mangle -I PREROUTING 1 -i lo -m mark --mark "$mark" -j "$pre"
advance 5
done
# Admit client packets only once both address families have a working return path.
for family in -4 -6; do
select_family "$family"
"$xt" -w 3 -t mangle -I OUTPUT 1 -m owner --uid-owner "$user" -j "$out"
advance 6
done
while [ -r "/proc/$engine/stat" ]; do
identity=$(cat "/proc/$engine/stat") || break
[ "$(echo "${identity##*) }" | cut -d ' ' -f 20)" = "$birth" ] || break
    sleep 1
done
