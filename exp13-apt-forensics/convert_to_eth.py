"""
Experiment 13 - Convert a loopback capture (LINUX_SLL2 / DLT 276) to Ethernet
so Snort 3 can read it. Timestamps are preserved.

Usage: python3 convert_to_eth.py            # reads apt_capture.pcap -> apt_capture_eth.pcap
Requires: scapy  (sudo apt install python3-scapy)
"""
from scapy.all import rdpcap, wrpcap, Ether

IN = "apt_capture.pcap"
OUT = "apt_capture_eth.pcap"

pkts = rdpcap(IN)
out = []
for p in pkts:
    e = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / p.payload
    e.time = p.time
    out.append(e)

wrpcap(OUT, out)
print(f"Converted {len(out)} packets to Ethernet -> {OUT}")
