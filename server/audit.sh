#!/bin/bash
set -eu
date -u
ip -br address
ip route show default
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
ss -lntup
for service in xray sing-box hysteria-server; do
  systemctl is-active "$service" || true
done
for tool in wg awg; do
  command -v "$tool" >/dev/null || continue
  for nic in $("$tool" show interfaces); do
    echo "$nic UDP $("$tool" show "$nic" listen-port)"
    "$tool" show "$nic" latest-handshakes | awk '{print "peer",NR,($2 ? systime()-$2 " seconds ago" : "never")}'
    "$tool" show "$nic" transfer | awk '{print "peer",NR,"rx",$2,"tx",$3}'
  done
done
