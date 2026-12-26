#!/usr/bin/env bash
set -euo pipefail

SITE="${1:-hq}"

if [ "$SITE" = "hq" ]; then
  WAN_IF="eth0"
  LAN_IF="eth1"
  LOCAL_LAN="10.6.1.0/24"
  REMOTE_LAN="10.6.2.0/24"
else
  WAN_IF="eth1"
  LAN_IF="eth0"
  LOCAL_LAN="10.6.2.0/24"
  REMOTE_LAN="10.6.1.0/24"
fi

iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i "$LAN_IF" -j ACCEPT

# WAN: ONLY IKE (UDP 500/4500) and ESP (proto 50)
iptables -A INPUT -i "$WAN_IF" -p udp --dport 500 -j ACCEPT
iptables -A INPUT -i "$WAN_IF" -p udp --dport 4500 -j ACCEPT
iptables -A INPUT -i "$WAN_IF" -p esp -j ACCEPT

# Fail-closed: only allow IPsec-protected LAN <-> LAN traffic
iptables -A FORWARD -s "$LOCAL_LAN" -d "$REMOTE_LAN" -m policy --dir out --pol ipsec -j ACCEPT
iptables -A FORWARD -s "$REMOTE_LAN" -d "$LOCAL_LAN" -m policy --dir in --pol ipsec -j ACCEPT

echo "Firewall applied (fail-closed) for site: ${SITE}"
