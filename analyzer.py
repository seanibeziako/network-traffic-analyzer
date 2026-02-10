"""
Network Traffic Analyzer - Core Engine
--------------------------------------
Loads PCAP files, runs all detection modules, and aggregates results
into a structured report.
"""

import os
import sys
import time
from datetime import datetime

from scapy.all import rdpcap, IP, TCP, UDP, DNS

from detectors import port_scan, dns_tunnel, beaconing, anomalies


def load_pcap(filepath):
    """Load and parse a PCAP file using scapy."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"PCAP file not found: {filepath}")

    print(f"[*] Loading PCAP file: {filepath}")
    start = time.time()
    packets = rdpcap(filepath)
    elapsed = time.time() - start
    print(f"[*] Loaded {len(packets)} packets in {elapsed:.2f}s")
    return packets


def get_capture_stats(packets):
    """Compute basic statistics about the packet capture."""
    stats = {
        "total_packets": len(packets),
        "tcp_packets": 0,
        "udp_packets": 0,
        "icmp_packets": 0,
        "dns_packets": 0,
        "other_packets": 0,
        "unique_src_ips": set(),
        "unique_dst_ips": set(),
        "total_bytes": 0,
        "start_time": None,
        "end_time": None,
    }

    for pkt in packets:
        stats["total_bytes"] += len(pkt)
        ts = float(pkt.time)
        if stats["start_time"] is None or ts < stats["start_time"]:
            stats["start_time"] = ts
        if stats["end_time"] is None or ts > stats["end_time"]:
            stats["end_time"] = ts

        if pkt.haslayer(IP):
            stats["unique_src_ips"].add(pkt[IP].src)
            stats["unique_dst_ips"].add(pkt[IP].dst)

        if pkt.haslayer(TCP):
            stats["tcp_packets"] += 1
        elif pkt.haslayer(UDP):
            stats["udp_packets"] += 1
            if pkt.haslayer(DNS):
                stats["dns_packets"] += 1
        elif pkt.haslayer("ICMP"):
            stats["icmp_packets"] += 1
        else:
            stats["other_packets"] += 1

    stats["unique_src_ips"] = len(stats["unique_src_ips"])
    stats["unique_dst_ips"] = len(stats["unique_dst_ips"])
    if stats["start_time"] and stats["end_time"]:
        stats["duration_sec"] = round(stats["end_time"] - stats["start_time"], 2)
    else:
        stats["duration_sec"] = 0
    return stats


def run_analysis(pcap_path):
    """Run the full analysis pipeline on a PCAP file."""
    packets = load_pcap(pcap_path)
    stats = get_capture_stats(packets)
    print("[*] Running detection modules...")
    ps = port_scan.run_all(packets)
    dns = dns_tunnel.run_all(packets)
    bc = beaconing.run_all(packets)
    an = anomalies.run_all(packets)
    all_alerts = ps + dns + bc + an
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_alerts.sort(key=lambda a: sev_order.get(a.get("severity"), 4))
    sev_counts = {}
    for s in sev_order:
        sev_counts[s] = len([a for a in all_alerts if a.get("severity") == s])
    results = {
        "pcap_file": os.path.basename(pcap_path),
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "capture_stats": stats,
        "total_alerts": len(all_alerts),
        "alerts_by_severity": sev_counts,
        "alerts": all_alerts,
    }
    print(f"[*] Analysis complete: {len(all_alerts)} alerts generated")
    return results
