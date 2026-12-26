#!/bin/bash
# Records docs/demo.svg: sploitscout scanning the practice machine of examples/lab.rs.
#
#   docs/demo.sh                              build both programs, scan, draw the picture
#   docs/demo.sh --rows 80                    options go to docs/make-demo.py (see its --help)
#   SPLOITSCOUT=file LAB=file docs/demo.sh    use programs that are already built
#
# The two computers in the picture are private networks on this one, joined by a virtual cable. That needs
# no root rights, and nothing gets in or out. Needs Linux with Python 3, iproute2 and nftables.
set -euo pipefail

ports="21, 22, 139, 445"  # the machine's firewall hides all its other services
ftp_data="50000-50099"     # where its FTP server sends files
here=$(dirname "$(readlink -f "$0")")

if [ "${1:-}" != inside ]; then
    if [ -z "${SPLOITSCOUT:-}" ] || [ -z "${LAB:-}" ]; then
        cargo build --release --manifest-path "$here/../Cargo.toml" --bin sploitscout --example lab
    fi
    export SPLOITSCOUT=${SPLOITSCOUT:-$here/../target/release/sploitscout}
    export LAB=${LAB:-$here/../target/release/examples/lab}
    # Start again as "root" of a private network. When it ends, every program in it ends too.
    exec unshare --map-root-user --net --pid --fork --kill-child --mount-proc bash "$0" inside "$@"
fi
shift
PATH=$PATH:/usr/sbin:/sbin # where some systems keep ip, tc, nft and sysctl

# The practice machine is a second network. The lab starts there as soon as we say that the cable is in.
coproc MACHINE { exec unshare --net bash -c 'echo; read -r; exec "$LAB" --offset 0 --bind 10.10.10.3'; }
read -r <&"${MACHINE[0]}"
on_machine() { nsenter --net --target "$MACHINE_PID" "$@"; }

ip link add tun0 type veth peer name eth0 netns "$MACHINE_PID"
ip addr add 10.10.14.2/16 dev tun0
ip link set tun0 up
tc qdisc add dev tun0 root netem delay 20ms # about as far away as a lab over a VPN

on_machine ip addr add 10.10.10.3/16 dev eth0
on_machine ip link set eth0 up
on_machine sysctl -qw net.ipv4.ip_local_port_range="${ftp_data/-/ }"
on_machine nft -f - <<EOF
table inet firewall {
    chain input {
        type filter hook input priority 0; policy drop;
        icmp type echo-request accept
        tcp dport { $ports, $ftp_data } accept
    }
}
EOF

echo >&"${MACHINE[1]}"
read -r <&"${MACHINE[0]}" # the lab speaks once all its services are running

python3 "$here/make-demo.py" --out "$here/demo.svg" --rows 56 "$@" -- "$SPLOITSCOUT" 10.10.10.3
