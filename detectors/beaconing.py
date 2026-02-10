"""
Beaconing Detector
------------------
Identifies periodic callback patterns that may indicate
command-and-control (C2) communication. Malware often beacons
at regular intervals to check in with a C2 server.
"""

import statistics
from collections import defaultdict
from scapy.all import IP, TCP, UDP


MIN_CONNECTIONS = 10
JITTER_TOLERANCE = 0.20
MIN_INTERVAL = 5
MAX_INTERVAL = 3600
REGULARITY_THRESHOLD = 0.80


def detect_beaconing(packets):
    """
    Detect periodic communication patterns (beaconing) by analyzing
    the time intervals between connections from a source to a
    specific destination IP and port.

    Returns:
        list: Alerts for detected beaconing behavior.
    """
    connection_times = defaultdict(list)

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        timestamp = float(pkt.time)

        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            key = (src_ip, dst_ip, dst_port, "TCP")
            connection_times[key].append(timestamp)
        elif pkt.haslayer(UDP):
            dst_port = pkt[UDP].dport
            key = (src_ip, dst_ip, dst_port, "UDP")
            connection_times[key].append(timestamp)

    alerts = []
    for key, timestamps in connection_times.items():
        src_ip, dst_ip, dst_port, proto = key

        if len(timestamps) < MIN_CONNECTIONS:
            continue

        timestamps.sort()
        intervals = []
        for i in range(1, len(timestamps)):
            interval = timestamps[i] - timestamps[i - 1]
            if MIN_INTERVAL <= interval <= MAX_INTERVAL:
                intervals.append(interval)

        if len(intervals) < MIN_CONNECTIONS - 1:
            continue

        mean_interval = statistics.mean(intervals)
        if mean_interval == 0:
            continue

        stdev_interval = statistics.stdev(intervals) if len(intervals) > 1 else 0
        jitter_ratio = stdev_interval / mean_interval if mean_interval > 0 else 1.0

        consistent_count = sum(
            1
            for iv in intervals
            if abs(iv - mean_interval) <= mean_interval * JITTER_TOLERANCE
        )
        regularity = consistent_count / len(intervals)

        if regularity >= REGULARITY_THRESHOLD and jitter_ratio <= JITTER_TOLERANCE:
            alerts.append({
                "type": "C2 Beaconing",
                "severity": "CRITICAL",
                "source": src_ip,
                "destination": dst_ip,
                "port": dst_port,
                "protocol": proto,
                "beacon_count": len(timestamps),
                "avg_interval_sec": round(mean_interval, 2),
                "jitter_pct": round(jitter_ratio * 100, 2),
                "regularity_pct": round(regularity * 100, 2),
                "description": (
                    f"Host {src_ip} is beaconing to {dst_ip}:{dst_port}/{proto} "
                    f"every ~{mean_interval:.0f}s "
                    f"({regularity * 100:.0f}% regularity, "
                    f"{jitter_ratio * 100:.1f}% jitter) - "
                    f"possible C2 communication"
                ),
            })

    return alerts


def run_all(packets):
    """Run beaconing detection and return results."""
    return detect_beaconing(packets)
