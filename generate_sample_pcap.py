"""
Sample PCAP Generator
---------------------
Creates test PCAP files containing simulated malicious traffic patterns
for demonstrating the analyzer detection capabilities.

Usage:
    python generate_sample_pcap.py
"""

import os
import random
import time
from scapy.all import (
    IP, TCP, UDP, DNS, DNSQR, ICMP, Raw,
    wrpcap, RandShort,
)


OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))


def generate_normal_traffic(base_time, count=200):
    """Generate normal-looking background traffic."""
    packets = []
    src_ip = "192.168.1.100"
    for i in range(count):
        ts = base_time + random.uniform(0, 300)
        dst_ip = f"10.0.{random.randint(1,5)}.{random.randint(1,254)}"
        dst_port = random.choice([80, 443, 8080])
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=RandShort(), dport=dst_port, flags="S")
        pkt.time = ts
        packets.append(pkt)
        if i % 5 == 0:
            domain = random.choice(["www.google.com","api.github.com","cdn.jsdelivr.net"])
            dp = IP(src=src_ip, dst="8.8.8.8") / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
            dp.time = ts + 0.001
            packets.append(dp)
    return packets


def generate_syn_scan(base_time):
    """Generate a SYN scan pattern."""
    packets = []
    attacker = "10.0.0.50"
    target = "192.168.1.10"
    scan_ports = list(range(1, 101)) + [135, 139, 445, 3389, 8080, 8443]
    for i, port in enumerate(scan_ports):
        ts = base_time + (i * 0.01)
        pkt = IP(src=attacker, dst=target) / TCP(sport=RandShort(), dport=port, flags="S")
        pkt.time = ts
        packets.append(pkt)
        if random.random() > 0.3:
            rst = IP(src=target, dst=attacker) / TCP(sport=port, dport=pkt[TCP].sport, flags="RA")
            rst.time = ts + 0.002
            packets.append(rst)
    return packets


def generate_dns_tunnel(base_time):
    """Generate DNS tunneling traffic with high-entropy subdomains."""
    packets = []
    src_ip = "192.168.1.100"
    dns_server = "8.8.8.8"
    tunnel_domain = "evil-c2.example.com"
    charset = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(150):
        ts = base_time + (i * 2)
        slen = random.randint(40, 60)
        subdomain = "".join(random.choices(charset, k=slen))
        qname = f"{subdomain}.{tunnel_domain}"
        pkt = IP(src=src_ip, dst=dns_server) / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
        pkt.time = ts
        packets.append(pkt)
    return packets


def generate_beaconing(base_time):
    """Generate C2 beaconing traffic with regular intervals."""
    packets = []
    infected = "192.168.1.100"
    c2 = "203.0.113.50"
    c2_port = 443
    interval = 60
    for i in range(30):
        jitter = random.uniform(-3, 3)
        ts = base_time + (i * interval) + jitter
        syn = IP(src=infected, dst=c2) / TCP(sport=RandShort(), dport=c2_port, flags="S")
        syn.time = ts
        packets.append(syn)
        sa = IP(src=c2, dst=infected) / TCP(sport=c2_port, dport=syn[TCP].sport, flags="SA")
        sa.time = ts + 0.05
        packets.append(sa)
        ack = IP(src=infected, dst=c2) / TCP(sport=syn[TCP].sport, dport=c2_port, flags="A")
        ack.time = ts + 0.1
        packets.append(ack)
        data = IP(src=infected, dst=c2) / TCP(sport=syn[TCP].sport, dport=c2_port, flags="PA") / Raw(load=os.urandom(random.randint(50,200)))
        data.time = ts + 0.15
        packets.append(data)
    return packets


def generate_icmp_tunnel(base_time):
    """Generate ICMP tunneling with oversized payloads."""
    packets = []
    src_ip = "192.168.1.100"
    dst_ip = "198.51.100.25"
    for i in range(80):
        ts = base_time + (i * 0.5)
        psize = random.randint(200, 1000)
        pkt = IP(src=src_ip, dst=dst_ip) / ICMP(type=8, code=0) / Raw(load=os.urandom(psize))
        pkt.time = ts
        packets.append(pkt)
        reply = IP(src=dst_ip, dst=src_ip) / ICMP(type=0, code=0) / Raw(load=os.urandom(psize))
        reply.time = ts + 0.02
        packets.append(reply)
    return packets


def generate_large_transfer(base_time):
    """Generate a large data transfer to simulate exfiltration."""
    packets = []
    src_ip = "192.168.1.100"
    dst_ip = "198.51.100.99"
    target_bytes = 15 * 1024 * 1024
    total = 0
    sport = random.randint(49152, 65535)
    i = 0
    while total < target_bytes:
        ts = base_time + (i * 0.001)
        seg = min(1460, target_bytes - total)
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=443, flags="PA") / Raw(load=os.urandom(seg))
        pkt.time = ts
        packets.append(pkt)
        total += seg
        i += 1
    return packets


def main():
    """Generate a sample PCAP with various attack patterns."""
    print("[*] Generating sample PCAP file...")
    base_time = time.time() - 3600
    all_pkts = []
    print("    Normal traffic...")
    all_pkts.extend(generate_normal_traffic(base_time))
    print("    SYN scan...")
    all_pkts.extend(generate_syn_scan(base_time + 30))
    print("    DNS tunneling...")
    all_pkts.extend(generate_dns_tunnel(base_time + 60))
    print("    C2 beaconing...")
    all_pkts.extend(generate_beaconing(base_time + 10))
    print("    ICMP tunnel...")
    all_pkts.extend(generate_icmp_tunnel(base_time + 120))
    print("    Large transfer...")
    all_pkts.extend(generate_large_transfer(base_time + 200))
    all_pkts.sort(key=lambda p: float(p.time))
    out = os.path.join(OUTPUT_DIR, "sample_capture.pcap")
    print(f"\n[*] Writing {len(all_pkts)} packets to: {out}")
    wrpcap(out, all_pkts)
    sz = os.path.getsize(out) / (1024*1024)
    print(f"[*] Sample PCAP generated: {sz:.2f} MB")
    print(f"[*] Run: python main.py sample_capture.pcap")


if __name__ == "__main__":
    main()
