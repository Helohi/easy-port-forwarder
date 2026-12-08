#!/usr/bin/env bash
# portfwd.sh — kernel-level (nftables DNAT) port forwarding manager.
# Traffic is forwarded inside the kernel (no userspace proxy) => maximum speed.
#
# Usage:
#   portfwd.sh add   <name> <tcp|udp|both> <listen_port> <dest_ip> <dest_port>
#   portfwd.sh del   <name>
#   portfwd.sh stop  <name>          # disable rule, keep it in config
#   portfwd.sh start <name>          # re-enable rule
#   portfwd.sh list                  # all rules + state + packet/byte counters
#   portfwd.sh logs  <name> [-f]     # new-connection log for this rule (-f = follow)
#   portfwd.sh conns <name>          # active connections (needs `conntrack`)
#   portfwd.sh apply                 # (re)load all rules from config
#   portfwd.sh flush                 # remove all rules from kernel (config kept)
#   portfwd.sh install               # copy to /usr/local/sbin + systemd boot service
#
# dest_ip may be IPv4 (1.2.3.4) or IPv6 (2001:db8::1). Incoming traffic of the
# same family is forwarded (IPv4->IPv4, IPv6->IPv6). Add two rules for both.
#
# Env options:
#   PORTFWD_CONF=/etc/portfwd/rules   config file
#   FT_DEVS="eth0 eth1"               enable flowtable fast-path offload on these NICs
#   NO_MASQ=1                         don't SNAT (only if dest routes back via this host)
#   LOG_RATE=5/second                 max logged new connections per rule

set -euo pipefail

CONF="${PORTFWD_CONF:-/etc/portfwd/rules}"
TABLE="portfwd"
LOG_RATE="${LOG_RATE:-5/second}"

die()  { echo "error: $*" >&2; exit 1; }
need_root() { [[ $EUID -eq 0 ]] || die "run as root (sudo)"; }
need_nft()  { command -v nft >/dev/null || die "nftables not installed (apt install nftables / dnf install nftables)"; }

init_conf() { mkdir -p "$(dirname "$CONF")"; touch "$CONF"; }

# config line format: name proto lport dest dport enabled(1/0)
rule_exists() { awk -v n="$1" '$1==n{f=1} END{exit !f}' "$CONF"; }

valid_port() { [[ $1 =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }

is_v6() { [[ $1 == *:* ]]; }

build_ruleset() {
    local any6=0
    echo "table inet $TABLE {}"
    echo "delete table inet $TABLE"
    echo "table inet $TABLE {"
    if [[ -n "${FT_DEVS:-}" ]]; then
        echo "  flowtable ft { hook ingress priority 0; devices = { $(echo "$FT_DEVS" | sed 's/ \+/, /g') }; }"
    fi
    echo "  chain nat_pre { type nat hook prerouting priority dstnat; policy accept;"
    while read -r n p l d dp en; do
        [[ -z "${n:-}" || $n == \#* || $en != 1 ]] && continue
        local fam nfp to proto
        if is_v6 "$d"; then fam=ip6; nfp=ipv6; to="[$d]:$dp"; else fam=ip; nfp=ipv4; to="$d:$dp"; fi
        [[ $p == both ]] && proto="{ tcp, udp }" || proto="$p"
        local m="meta nfproto $nfp fib daddr type local meta l4proto $proto th dport $l"
        echo "    $m ct state new limit rate $LOG_RATE log prefix \"portfwd:$n \" level info comment \"pf:$n\""
        echo "    $m counter dnat $fam to $to comment \"pf:$n\""
    done < "$CONF"
    echo "  }"
    echo "  chain nat_post { type nat hook postrouting priority srcnat; policy accept;"
    if [[ -z "${NO_MASQ:-}" ]]; then
        while read -r n p l d dp en; do
            [[ -z "${n:-}" || $n == \#* || $en != 1 ]] && continue
            local fam proto
            if is_v6 "$d"; then fam=ip6; else fam=ip; fi
            [[ $p == both ]] && proto="{ tcp, udp }" || proto="$p"
            echo "    $fam daddr $d meta l4proto $proto th dport $dp ct status dnat counter masquerade comment \"pf:$n\""
        done < "$CONF"
    fi
    echo "  }"
    echo "  chain filter_fwd { type filter hook forward priority filter; policy accept;"
    [[ -n "${FT_DEVS:-}" ]] && echo "    ct status dnat meta l4proto { tcp, udp } flow add @ft"
    echo "    ct status dnat accept"
    echo "  }"
    echo "}"
}

apply() {
    need_root; need_nft; init_conf
    sysctl -qw net.ipv4.ip_forward=1
    if awk '$6==1 && $4 ~ /:/ {f=1} END{exit !f}' "$CONF"; then
        sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null || echo "warning: could not enable IPv6 forwarding" >&2
    fi
    build_ruleset | nft -f - || die "failed to load nft ruleset (see above)"
}

cmd_add() {
    [[ $# -eq 5 ]] || die "usage: add <name> <tcp|udp|both> <listen_port> <dest_ip> <dest_port>"
    local n=$1 p=$2 l=$3 d=$4 dp=$5
    [[ $n =~ ^[A-Za-z0-9_-]{1,24}$ ]] || die "name: letters, digits, _ or -, max 24 chars"
    [[ $p =~ ^(tcp|udp|both)$ ]]       || die "proto must be tcp, udp or both"
    valid_port "$l" && valid_port "$dp" || die "invalid port"
    d=${d#[}; d=${d%]}
    if is_v6 "$d"; then [[ $d =~ ^[0-9A-Fa-f:.]+$ ]] || die "invalid IPv6"
    else [[ $d =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "invalid IPv4"; fi
    need_root; init_conf
    rule_exists "$n" && die "rule '$n' already exists"
    echo "$n $p $l $d $dp 1" >> "$CONF"
    apply && echo "added + started: $n  ($p :$l -> $d:$dp)"
}

set_state() {
    local n=$1 s=$2
    need_root; init_conf
    rule_exists "$n" || die "no such rule: $n"
    awk -v n="$n" -v s="$s" '$1==n{$6=s} {print}' "$CONF" > "$CONF.tmp" && mv "$CONF.tmp" "$CONF"
    apply
}

cmd_del() {
    [[ $# -eq 1 ]] || die "usage: del <name>"
    need_root; init_conf
    rule_exists "$1" || die "no such rule: $1"
    awk -v n="$1" '$1!=n' "$CONF" > "$CONF.tmp" && mv "$CONF.tmp" "$CONF"
    apply && echo "deleted: $1"
}

cmd_list() {
    init_conf
    local live=""
    [[ $EUID -eq 0 ]] && live=$(nft list chain inet $TABLE nat_pre 2>/dev/null || true)
    printf "%-20s %-5s %-7s %-42s %-8s %s\n" NAME PROTO LISTEN DESTINATION STATE "CONNECTIONS"
    while read -r n p l d dp en; do
        [[ -z "${n:-}" || $n == \#* ]] && continue
        local dst st cnt
        is_v6 "$d" && dst="[$d]:$dp" || dst="$d:$dp"
        [[ $en == 1 ]] && st=running || st=stopped
        cnt=$(grep -F "comment \"pf:$n\"" <<<"$live" | grep dnat | grep -oE 'packets [0-9]+ bytes [0-9]+' | awk '{print $2" conns"}' || true)
        [[ $st == running && $EUID -ne 0 ]] && cnt="(sudo for stats)"
        printf "%-20s %-5s %-7s %-42s %-8s %s\n" "$n" "$p" "$l" "$dst" "$st" "${cnt:--}"
    done < "$CONF"
}

cmd_logs() {
    [[ $# -ge 1 ]] || die "usage: logs <name> [-f]"
    local pat="portfwd:$1 "
    if command -v journalctl >/dev/null; then
        if [[ "${2:-}" == -f ]]; then journalctl -k -f --no-hostname | grep --line-buffered -F "$pat"
        else journalctl -k --no-hostname | grep -F "$pat" | tail -n 200; fi
    else
        if [[ "${2:-}" == -f ]]; then dmesg -wT | grep --line-buffered -F "$pat"
        else dmesg -T | grep -F "$pat" | tail -n 200; fi
    fi
}

cmd_conns() {
    [[ $# -eq 1 ]] || die "usage: conns <name>"
    need_root; init_conf
    command -v conntrack >/dev/null || die "install conntrack (apt install conntrack)"
    local line; line=$(awk -v n="$1" '$1==n' "$CONF"); [[ -n $line ]] || die "no such rule: $1"
    read -r _ p l d _ _ <<<"$line"
    local fam=ipv4; is_v6 "$d" && fam=ipv6
    local protos=("$p"); [[ $p == both ]] && protos=(tcp udp)
    for pr in "${protos[@]}"; do conntrack -L -f "$fam" -p "$pr" --dport "$l" --reply-src "$d" 2>/dev/null || true; done
}

cmd_install() {
    need_root
    install -m 755 "$0" /usr/local/sbin/portfwd
    cat > /etc/systemd/system/portfwd.service <<EOF
[Unit]
Description=portfwd nftables port forwarding
After=network-pre.target nftables.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/portfwd apply
ExecStop=/usr/local/sbin/portfwd flush

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable portfwd.service
    echo "installed: /usr/local/sbin/portfwd  (rules restored at boot)"
}

case "${1:-}" in
    add)     shift; cmd_add "$@" ;;
    del|rm)  shift; cmd_del "$@" ;;
    start)   [[ $# -eq 2 ]] || die "usage: start <name>"; set_state "$2" 1; echo "started: $2" ;;
    stop)    [[ $# -eq 2 ]] || die "usage: stop <name>";  set_state "$2" 0; echo "stopped: $2" ;;
    list|ls) cmd_list ;;
    logs)    shift; cmd_logs "$@" ;;
    conns)   shift; cmd_conns "$@" ;;
    apply)   apply; echo "applied" ;;
    flush)   need_root; nft delete table inet $TABLE 2>/dev/null || true; echo "flushed" ;;
    show)    need_root; build_ruleset ;;
    install) cmd_install ;;
    *)       sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
