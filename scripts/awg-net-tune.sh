#!/usr/bin/env bash
# Network tuning for an Amnezia Dashboard server (panel or node).
# Safe to run again. Everything stays after a reboot.
#  - big UDP socket buffers (stops "UdpSndbufErrors" packet drops under load)
#  - larger backlog / NAPI budget, 1M conntrack entries, shorter UDP timeouts
#  - BBR + fq
#  - RPS/RFS/XPS on every interface (packet work spread over all cores),
#    re-applied every 5 minutes for interfaces created later (awg, gre, tun)
#  - UDP GRO forwarding on the NIC, bigger IP fragment buffers (relayed traffic)
#  - longer tx queues on the NIC and tunnels
#  - log size limits (journald 500M, syslog rotates at 500M)
set -u
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

modprobe nf_conntrack 2>/dev/null || true
rm -f /etc/sysctl.d/98-amnezia-dashboard.conf
modprobe tcp_bbr 2>/dev/null || true

cat > /etc/sysctl.d/90-awg-speed.conf <<'CONF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.core.rmem_max=33554432
net.core.wmem_max=33554432
net.core.rmem_default=8388608
net.core.wmem_default=8388608
net.ipv4.udp_rmem_min=16384
net.ipv4.udp_wmem_min=16384
net.core.netdev_max_backlog=65536
net.core.netdev_budget=1200
net.core.netdev_budget_usecs=8000
net.core.rps_sock_flow_entries=65536
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_mtu_probing=1
net.netfilter.nf_conntrack_max=1048576
net.netfilter.nf_conntrack_udp_timeout=30
net.netfilter.nf_conntrack_udp_timeout_stream=120
net.ipv4.ipfrag_high_thresh=33554432
net.ipv4.ipfrag_low_thresh=25165824
net.ipv4.ipfrag_time=10
CONF
sysctl -q -p /etc/sysctl.d/90-awg-speed.conf 2>/dev/null || sysctl -p /etc/sysctl.d/90-awg-speed.conf >/dev/null 2>&1 || true
echo 262144 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/awg-conntrack.conf

cat > /usr/local/sbin/awg-rps.sh <<'RPS'
#!/bin/bash
M=$(printf %x $(( (1<<$(nproc))-1 )))
NIC=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
# Use every NIC queue, but only change it when it differs: on some drivers
# (vmxnet3, ...) "ethtool -L" resets the NIC, a few seconds without network.
MAXC=$(ethtool -l "$NIC" 2>/dev/null | awk '/Combined/{print $2; exit}')
CURC=$(ethtool -l "$NIC" 2>/dev/null | awk '/Combined/{c++; if (c==2) {print $2; exit}}')
if [ -n "$MAXC" ] && [ -n "$CURC" ] && [ "$MAXC" -gt 1 ] 2>/dev/null && [ "$CURC" != "$MAXC" ]; then
  ethtool -L "$NIC" combined "$MAXC" 2>/dev/null
fi
sysctl -qw net.core.rps_sock_flow_entries=65536
ethtool -K "$NIC" rx-udp-gro-forwarding on rx-gro-list off >/dev/null 2>&1
for d in /sys/class/net/*; do
  n=${d##*/}; [ "$n" = lo ] && continue
  for q in "$d"/queues/rx-*; do [ -d "$q" ] && echo "$M" > "$q/rps_cpus" && echo 8192 > "$q/rps_flow_cnt"; done
  for q in "$d"/queues/tx-*; do [ -d "$q" ] && echo "$M" > "$q/xps_cpus"; done
  case "$n" in "$NIC"|awg*|wg*|gre*|tun*|ir*) ip link set "$n" txqueuelen 10000 2>/dev/null ;; esac
done 2>/dev/null
exit 0
RPS
chmod +x /usr/local/sbin/awg-rps.sh
/usr/local/sbin/awg-rps.sh
( crontab -l 2>/dev/null | grep -v '/usr/local/sbin/awg-rps.sh'
  echo "@reboot sleep 60; /usr/local/sbin/awg-rps.sh"
  echo "*/5 * * * * /usr/local/sbin/awg-rps.sh" ) | crontab -

mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=500M\n' > /etc/systemd/journald.conf.d/size.conf
systemctl restart systemd-journald 2>/dev/null || true
if [ -f /etc/logrotate.d/rsyslog ] && ! grep -q maxsize /etc/logrotate.d/rsyslog; then
  sed -i 's/^\(\s*\)\(weekly\|daily\)$/&\n\1maxsize 500M/' /etc/logrotate.d/rsyslog
fi
# earlier versions: one-shot amnezia-tune service, now done by awg-rps.sh
systemctl disable --now amnezia-tune.service >/dev/null 2>&1 || true
echo "network tuning applied"
