"""
Port Scan Detector
------------------
Identifies SYN scans, connect scans, NULL scans, and XMAS scans
by analyzing TCP flag patterns and connection frequency.
"""

from collections import defaultdict
from scapy.all import TCP


SYN_SCAN_THRESHOLD = 15
CONNECT_SCAN_THRESHOLD = 10
NULL_SCAN_THRESHOLD = 10
XMAS_SCAN_THRESHOLD = 10


def detect_syn_scan(packets):
    """
    Detect SYN scans by identifying sources that send SYN packets
    to many unique destination ports without completing the handshake.

    Returns:
        list: Detected SYN scan events with source, target, and port details.
    """
    syn_tracker = defaultdict(lambda: defaultdict(set))
    completed = defaultdict(lambda: defaultdict(set))

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue

        tcp = pkt[TCP]
        src_ip = pkt.sprintf("%IP.src%")
        dst_ip = pkt.sprintf("%IP.dst%")
        flags = str(tcp.flags)

        if flags == "S":
            syn_tracker[src_ip][dst_ip].add(tcp.dport)

        if "A" in flags and "S" not in flags:
            completed[src_ip][dst_ip].add(tcp.dport)

    alerts = []
    for src_ip, targets in syn_tracker.items():
        for dst_ip, ports in targets.items():
            completed_ports = completed.get(src_ip, {}).get(dst_ip, set())
            incomplete_ports = ports - completed_ports

            if len(incomplete_ports) >= SYN_SCAN_THRESHOLD:
                alerts.append({
                    "type": "SYN Scan",
                    "severity": "HIGH",
                    "source": src_ip,
                    "target": dst_ip,
                    "ports_scanned": len(incomplete_ports),
                    "sample_ports": sorted(list(incomplete_ports))[:20],
                    "description": (
                        f"Host {src_ip} sent SYN packets to "
                        f"{len(incomplete_ports)} unique ports on {dst_ip} "
                        f"without completing handshakes"
                    )
                })

    return alerts


def detect_connect_scan(packets):
    """
    Detect TCP connect scans by identifying full three-way handshakes
    to many unique ports from a single source.

    Returns:
        list: Detected connect scan events.
    """
    connections = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue

        tcp = pkt[TCP]
        src_ip = pkt.sprintf("%IP.src%")
        dst_ip = pkt.sprintf("%IP.dst%")
        flags = str(tcp.flags)

        if flags == "S":
            connections[src_ip][dst_ip][tcp.dport].add("SYN")
        elif flags == "SA":
            connections[dst_ip][src_ip][tcp.sport].add("SYN-ACK")
        elif "A" in flags and "S" not in flags:
            connections[src_ip][dst_ip][tcp.dport].add("ACK")
        if "R" in flags:
            connections[src_ip][dst_ip][tcp.dport].add("RST")

    alerts = []
    for src_ip, targets in connections.items():
        for dst_ip, ports in targets.items():
            connect_scanned = set()
            for port, stages in ports.items():
                if {"SYN", "SYN-ACK", "ACK"}.issubset(stages):
                    connect_scanned.add(port)

            if len(connect_scanned) >= CONNECT_SCAN_THRESHOLD:
                alerts.append({
                    "type": "Connect Scan",
                    "severity": "HIGH",
                    "source": src_ip,
                    "target": dst_ip,
                    "ports_scanned": len(connect_scanned),
                    "sample_ports": sorted(list(connect_scanned))[:20],
                    "description": (
                        f"Host {src_ip} completed TCP handshakes to "
                        f"{len(connect_scanned)} unique ports on {dst_ip}"
                    )
                })

    return alerts


def detect_null_scan(packets):
    """
    Detect NULL scans - TCP packets sent with no flags set.
    These are used to probe firewall rules and identify open ports.

    Returns:
        list: Detected NULL scan events.
    """
    null_tracker = defaultdict(lambda: defaultdict(set))

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        if tcp.flags == 0:
            src_ip = pkt.sprintf("%IP.src%")
            dst_ip = pkt.sprintf("%IP.dst%")
            null_tracker[src_ip][dst_ip].add(tcp.dport)

    alerts = []
    for src_ip, targets in null_tracker.items():
        for dst_ip, ports in targets.items():
            if len(ports) >= NULL_SCAN_THRESHOLD:
                alerts.append({
                    "type": "NULL Scan",
                    "severity": "HIGH",
                    "source": src_ip,
                    "target": dst_ip,
                    "ports_scanned": len(ports),
                    "sample_ports": sorted(list(ports))[:20],
                    "description": (
                        f"Host {src_ip} sent NULL (no flags) TCP packets to "
                        f"{len(ports)} ports on {dst_ip}"
                    )
                })

    return alerts


def detect_xmas_scan(packets):
    """
    Detect XMAS scans - TCP packets with FIN, PSH, and URG flags set.
    Named because the flags light up the packet like a Christmas tree.

    Returns:
        list: Detected XMAS scan events.
    """
    xmas_tracker = defaultdict(lambda: defaultdict(set))

    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        flags = str(tcp.flags)
        if all(f in flags for f in ["F", "P", "U"]):
            src_ip = pkt.sprintf("%IP.src%")
            dst_ip = pkt.sprintf("%IP.dst%")
            xmas_tracker[src_ip][dst_ip].add(tcp.dport)

    alerts = []
    for src_ip, targets in xmas_tracker.items():
        for dst_ip, ports in targets.items():
            if len(ports) >= XMAS_SCAN_THRESHOLD:
                alerts.append({
                    "type": "XMAS Scan",
                    "severity": "HIGH",
                    "source": src_ip,
                    "target": dst_ip,
                    "ports_scanned": len(ports),
                    "sample_ports": sorted(list(ports))[:20],
                    "description": (
                        f"Host {src_ip} sent XMAS (FIN+PSH+URG) packets to "
                        f"{len(ports)} ports on {dst_ip}"
                    )
                })

    return alerts


def run_all(packets):
    """Run all port scan detection methods and return combined results."""
    alerts = []
    alerts.extend(detect_syn_scan(packets))
    alerts.extend(detect_connect_scan(packets))
    alerts.extend(detect_null_scan(packets))
    alerts.extend(detect_xmas_scan(packets))
    return alerts
