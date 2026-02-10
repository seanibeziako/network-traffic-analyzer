"""
Network Anomaly Detector
------------------------
Detects unusual protocols, large data transfers, and other
suspicious network behaviors that may indicate compromise.
"""

from collections import defaultdict
from scapy.all import IP, TCP, UDP, ICMP, Raw


LARGE_TRANSFER_BYTES = 10_000_000
UNUSUAL_PORT_THRESHOLD = 5
ICMP_TUNNEL_THRESHOLD = 50
UNCOMMON_PROTOCOLS = {47, 50, 51, 4, 41, 43, 44, 46, 103, 108, 112, 132, 136}


def detect_large_transfers(packets):
    """
    Detect large outbound data transfers that may indicate
    data exfiltration.

    Returns:
        list: Alerts for unusually large data transfers.
    """
    transfer_tracker = defaultdict(int)

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        transfer_tracker[(src_ip, dst_ip)] += len(pkt)

    alerts = []
    for (src_ip, dst_ip), total_bytes in transfer_tracker.items():
        if total_bytes >= LARGE_TRANSFER_BYTES:
            mb = total_bytes / (1024 * 1024)
            alerts.append({
                "type": "Large Data Transfer",
                "severity": "MEDIUM",
                "source": src_ip,
                "destination": dst_ip,
                "bytes_transferred": total_bytes,
                "megabytes": round(mb, 2),
                "description": f"Host {src_ip} transferred {mb:.1f} MB to {dst_ip} (possible data exfiltration)",
            })
    return alerts


def detect_unusual_protocols(packets):
    """Detect use of uncommon IP protocols that may indicate tunneling."""
    proto_tracker = defaultdict(lambda: defaultdict(int))

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        proto = pkt[IP].proto
        if proto in UNCOMMON_PROTOCOLS:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_tracker[proto][(src_ip, dst_ip)] += 1

    proto_names = {
        4: "IP-in-IP", 41: "IPv6 Encap", 47: "GRE",
        50: "ESP", 51: "AH", 103: "PIM",
        132: "SCTP", 136: "UDPLite",
    }

    alerts = []
    for proto, connections in proto_tracker.items():
        for (src_ip, dst_ip), count in connections.items():
            if count >= UNUSUAL_PORT_THRESHOLD:
                proto_name = proto_names.get(proto, f"Protocol-{proto}")
                alerts.append({
                    "type": "Unusual Protocol",
                    "severity": "MEDIUM",
                    "source": src_ip,
                    "destination": dst_ip,
                    "protocol": proto_name,
                    "packet_count": count,
                    "description": f"Host {src_ip} used {proto_name} to communicate with {dst_ip} ({count} packets - possible covert channel)",
                })
    return alerts


def detect_icmp_tunnel(packets):
    """Detect ICMP tunneling via oversized ICMP payloads."""
    icmp_data = defaultdict(lambda: {"count": 0, "total_bytes": 0})

    for pkt in packets:
        if not pkt.haslayer(ICMP) or not pkt.haslayer(Raw):
            continue
        payload_len = len(pkt[Raw].load)
        if payload_len > 48:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            key = (src_ip, dst_ip)
            icmp_data[key]["count"] += 1
            icmp_data[key]["total_bytes"] += payload_len

    alerts = []
    for (src_ip, dst_ip), stats in icmp_data.items():
        if stats["count"] >= ICMP_TUNNEL_THRESHOLD:
            alerts.append({
                "type": "ICMP Tunnel",
                "severity": "HIGH",
                "source": src_ip,
                "destination": dst_ip,
                "packet_count": stats["count"],
                "total_bytes": stats["total_bytes"],
                "description": f"Host {src_ip} sent {stats['count']} ICMP packets with large payloads to {dst_ip} (possible ICMP tunnel)",
            })
    return alerts


def run_all(packets):
    """Run all anomaly detection methods and return combined results."""
    alerts = []
    alerts.extend(detect_large_transfers(packets))
    alerts.extend(detect_unusual_protocols(packets))
    alerts.extend(detect_icmp_tunnel(packets))
    return alerts
