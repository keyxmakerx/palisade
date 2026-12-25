#!/usr/bin/env bash
# A visitor outside this host: its own network namespace, with test addresses of IPv4 and of two
# IPv6 /64s, routed over a veth pair. Also what the checks in crates/server/tests/host.rs need.
set -euo pipefail
sudo ip netns add visitor
sudo ip link add pal0 type veth peer name eth0 netns visitor
sudo ip addr add 10.99.0.1/24 dev pal0
sudo ip addr add fd00:99::1/64 dev pal0 nodad
sudo ip link set pal0 up
v() { sudo ip -n visitor "$@"; }
v link set lo up; v link set eth0 up
v addr add 10.99.0.2/24 dev eth0
v addr add fd00:99::2/64 dev eth0 nodad
for a in 203.0.113.9/32 203.0.113.10/32 2001:db8:7:8::9/128 2001:db8:7:8::a/128 2001:db8:7:9::9/128; do v addr add "$a" dev lo; done
v route add default via 10.99.0.1
v -6 route add default via fd00:99::1
sudo ip route add 203.0.113.0/24 via 10.99.0.2
sudo ip -6 route add 2001:db8:7::/48 via fd00:99::2
sudo docker network create --ipv6 --subnet 172.30.77.0/24 --subnet fd00:77::/64 hostcheck
# The checks run as palisade, so polkit decides what they may start; sudo is for the visitor and Docker.
echo 'palisade ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/palisade-host-checks >/dev/null
