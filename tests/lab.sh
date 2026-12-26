#!/bin/bash
# Runs tests/attack.py in two throw-away network namespaces joined by a cable.
set -e
[ "$RAMPART_LAB" = yes ] || { echo "This resets ufw on this machine. In a virtual machine, run: sudo RAMPART_LAB=yes tests/lab.sh"; exit 1; }
cd "$(dirname "$0")/.."
ip netns del target 2>/dev/null || true; ip netns del attacker 2>/dev/null || true
ip netns add target; ip netns add attacker
ip link add dev va netns attacker type veth peer name vt netns target
for a in 203.0.113.9 203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.13 10.7.0.9; do ip -n attacker addr add $a/24 dev va; done
[ -d /proc/sys/net/ipv6 ] && ip -n attacker addr add 2a00:db8:7::9/64 dev va nodad || true
for a in 203.0.113.1 10.7.0.1; do ip -n target addr add $a/24 dev vt; done
[ -d /proc/sys/net/ipv6 ] && ip -n target addr add 2a00:db8:7::1/64 dev vt nodad || true
for n in target attacker; do ip -n $n link set lo up; done
ip -n attacker link set va up; ip -n target link set vt up; sleep 1
H="${1:-target/debug/rampart-helper}"
[ -x "$H" ] || cargo build -p rampart-helper --features lab
ip netns exec target python3 tests/attack.py "$H"
