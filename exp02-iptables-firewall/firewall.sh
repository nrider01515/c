#!/usr/bin/env bash
# Experiment 2 - Host-based firewall with iptables
# Run on the TARGET/firewall VM (Linux). Test it from the attacker VM.
# Usage: sudo ./firewall.sh [attacker_ip]
set -euo pipefail

LAB_SUBNET="192.168.56.0/24"   # adjust to your Host-Only subnet
ATTACKER_IP="${1:-}"           # optional: an IP to block outright

echo "[*] Flushing existing rules (lab only)"
iptables -F
iptables -X

echo "[*] Default-deny inbound/forward, allow outbound"
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

echo "[*] Allow loopback and established/related"
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

echo "[*] Allow trusted services"
iptables -A INPUT -p tcp -s "$LAB_SUBNET" --dport 22 -j ACCEPT   # SSH from lab subnet only
iptables -A INPUT -p tcp --dport 80 -j ACCEPT                     # HTTP from anywhere

echo "[*] Rate-limit ping and new TCP connections (anti-flood / anti-scan)"
iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s -j ACCEPT
iptables -A INPUT -p tcp --syn -m limit --limit 5/s --limit-burst 10 -j ACCEPT
iptables -A INPUT -p tcp --syn -j DROP

if [[ -n "$ATTACKER_IP" ]]; then
  echo "[*] Blocking attacker IP: $ATTACKER_IP"
  iptables -I INPUT -s "$ATTACKER_IP" -j DROP
fi

echo "[*] Log dropped packets"
iptables -A INPUT -j LOG --log-prefix "IPTABLES-DROP: " --log-level 4

echo "[*] Current ruleset:"
iptables -L -n -v --line-numbers

echo "[+] Done. To persist across reboots:"
echo "    sudo apt install -y iptables-persistent && sudo netfilter-persistent save"
