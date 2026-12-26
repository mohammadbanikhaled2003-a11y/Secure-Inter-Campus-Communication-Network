#!/usr/bin/env bash
set -e

G="${GROUP_NUM:-6}"
GID="${GROUP_ID:-06}"
ROLE="$1"

# إضافة أسماء النطاقات لمجموعة 6
cat << HOSTS >> /etc/hosts
10.${G}.1.10 portal.g${GID}.scp.lab pki.g${GID}.scp.lab web-hq.g${GID}.scp.lab
10.${G}.1.20 kdc.g${GID}.scp.lab kdc
172.16.${G}.10 gw-hq.g${GID}.scp.lab gw-hq
172.16.${G}.20 gw-branch.g${GID}.scp.lab gw-branch
10.${G}.2.10 client-br.g${GID}.scp.lab client-br
172.16.${G}.66 attacker.g${GID}.scp.lab attacker
HOSTS

case "$ROLE" in
  gw-hq)
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    # مسار للشبكة المقابلة (الفرع) عبر بوابة الفرع على الـ WAN
    ip route replace 10.${G}.2.0/24 via 172.16.${G}.20 || true
    if [ -x /work/ipsec/hardening/gw_firewall.sh ]; then
      /work/ipsec/hardening/gw_firewall.sh hq || true
    fi
    if [ -f /work/ipsec/gw-hq/swanctl.conf ]; then
      cp /work/ipsec/gw-hq/swanctl.conf /etc/swanctl/swanctl.conf
      charon-systemd &
      sleep 2
      swanctl --load-all || true
    fi
    ;;
  gw-branch)
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    # مسار لشبكة المقر الرئيسي عبر بوابة المقر على الـ WAN
    ip route replace 10.${G}.1.0/24 via 172.16.${G}.10 || true
    if [ -x /work/ipsec/hardening/gw_firewall.sh ]; then
      /work/ipsec/hardening/gw_firewall.sh branch || true
    fi
    if [ -f /work/ipsec/gw-branch/swanctl.conf ]; then
      cp /work/ipsec/gw-branch/swanctl.conf /etc/swanctl/swanctl.conf
      charon-systemd &
      sleep 2
      swanctl --load-all || true
    fi
    ;;
  web-hq|kdc)
    ip route replace default via 10.${G}.1.1 || true
    ;;
  client-br)
    ip route replace default via 10.${G}.2.1 || true
    ;;
  attacker)
    # المهاجم على الـ WAN وله وصول لشبكة الفرع فقط وليس له مسار لشبكة HQ
    ip route replace 10.${G}.2.0/24 via 172.16.${G}.20 || true
    ;;
esac

exec sleep infinity
