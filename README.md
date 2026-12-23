# Cyber Security Lab (23IC5PCCSY)

Lab work and scripts for the Cyber Security course. All attacks are run against
**isolated lab VMs** or `127.0.0.1` only — this isolation is what makes the work lawful.

> ⚠️ Educational use only. Run these tools only on systems you own or are explicitly
> authorised to test.

## Lab environment

- **VirtualBox** with two Kali VMs (an *attacker* and a *target*) on the same
  Host-Only network, plus a NAT adapter for internet/installs.
- Tools: Nmap, Wireshark/TShark, tcpdump, Metasploit, Snort 3, Shodan API, iptables.

## Contents

| Folder | Experiment | What's inside |
| --- | --- | --- |
| `exp02-iptables-firewall/` | Host firewall with iptables | `firewall.sh` — default-deny ruleset + rate limiting |
| `exp08-shodan-iot/` | IoT scanning with Shodan | `lab8_basic.py`, `iot_scanner.py`, `show_csv.py` |
| `exp10-slowloris-monitor/` | Slowloris + TCP monitoring | `monitor.sh` — logs connections/response time to CSV |
| `exp12-snort-ids/` | Snort IDS | `local.rules` — custom ICMP-flood rule |
| `exp13-apt-forensics/` | APT network forensics | `local_apt.rules`, `convert_to_eth.py`, `run_apt_sim.sh` |
| `docs/` | — | Full experiment guide (PDF) |

## Experiments without code here

A few experiments are procedure/analysis only (no standalone script):

- **Exp 1** Kali install · **Exp 3** Nessus/OpenVAS scan · **Exp 4** Metasploit payload
- **Exp 5** Wireshark FTP/HTTP capture · **Exp 6** Slowloris DoS · **Exp 7** Keylogger concept
- **Exp 9** ProxyLogon exposure analysis · **Exp 11** Malware behavioural analysis

See the PDF in `docs/` for the full write-ups.

> **Note on Exp 11:** the `sim_malware.py` sample used in the lab is intentionally
> **not** included in this repo. Supply your own from the lab session; this repo keeps
> only the defensive/analysis side.

## Setup

```bash
# Python deps for the Shodan scripts
sudo apt install -y python3-shodan

# Add your Shodan API key where each script says `your_shodan_api_key`
# (do NOT commit your real key)
```

## Security note

The Shodan scripts read an API key. Keep the placeholder `your_shodan_api_key` in
committed code, or load the key from an environment variable — never push a real key.
