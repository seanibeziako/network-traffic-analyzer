"""
DNS Tunneling and Exfiltration Detector
---------------------------------------
Detects DNS-based data exfiltration by analyzing query patterns,
subdomain lengths, query frequency, and entropy of domain labels.
"""

import math
from collections import defaultdict
from scapy.all import DNS, DNSQR


HIGH_ENTROPY_THRESHOLD = 3.5
LONG_SUBDOMAIN_THRESHOLD = 50
HIGH_QUERY_RATE_THRESHOLD = 100
TXT_QUERY_THRESHOLD = 20


def calculate_entropy(data):
    """
    Calculate Shannon entropy of a string.

    Args:
        data: Input string to analyze.

    Returns:
        float: Shannon entropy value.
    """
    if not data:
        return 0.0
    freq = defaultdict(int)
    for char in data:
        freq[char] += 1
    entropy = 0.0
    length = len(data)
    for count in freq.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return entropy


def extract_query_name(pkt):
    """Extract the queried domain name from a DNS packet."""
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode("utf-8", errors="ignore")
        return qname.rstrip(".")
    return None


def get_base_domain(fqdn):
    """Extract base domain (last two labels) from FQDN."""
    parts = fqdn.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return fqdn


def detect_high_entropy_queries(packets):
    """
    Detect DNS queries with unusually high entropy in subdomain labels.

    Returns:
        list: Alerts for suspicious high-entropy DNS queries.
    """
    suspicious_domains = defaultdict(list)

    for pkt in packets:
        qname = extract_query_name(pkt)
        if not qname:
            continue
        base_domain = get_base_domain(qname)
        subdomain = qname[: -(len(base_domain) + 1)] if len(qname) > len(base_domain) else ""
        if not subdomain:
            continue
        entropy = calculate_entropy(subdomain)
        if entropy >= HIGH_ENTROPY_THRESHOLD:
            src_ip = pkt.sprintf("%IP.src%") if pkt.haslayer("IP") else "unknown"
            suspicious_domains[base_domain].append({
                "query": qname,
                "entropy": round(entropy, 2),
                "source": src_ip,
            })

    alerts = []
    for domain, queries in suspicious_domains.items():
        if len(queries) >= 3:
            alerts.append({
                "type": "DNS Tunneling - High Entropy",
                "severity": "HIGH",
                "domain": domain,
                "query_count": len(queries),
                "avg_entropy": round(sum(q["entropy"] for q in queries) / len(queries), 2),
                "sources": list(set(q["source"] for q in queries)),
                "sample_queries": [q["query"] for q in queries[:5]],
                "description": (
                    f"Detected {len(queries)} DNS queries to {domain} with "
                    f"high-entropy subdomain labels (possible DNS tunneling)"
                ),
            })
    return alerts


def detect_long_subdomains(packets):
    """Detect DNS queries with unusually long subdomain portions."""
    long_queries = defaultdict(list)

    for pkt in packets:
        qname = extract_query_name(pkt)
        if not qname:
            continue
        base_domain = get_base_domain(qname)
        subdomain = qname[: -(len(base_domain) + 1)] if len(qname) > len(base_domain) else ""
        if len(subdomain) >= LONG_SUBDOMAIN_THRESHOLD:
            src_ip = pkt.sprintf("%IP.src%") if pkt.haslayer("IP") else "unknown"
            long_queries[base_domain].append({
                "query": qname,
                "subdomain_length": len(subdomain),
                "source": src_ip,
            })

    alerts = []
    for domain, queries in long_queries.items():
        if len(queries) >= 2:
            alerts.append({
                "type": "DNS Exfiltration - Long Subdomains",
                "severity": "HIGH",
                "domain": domain,
                "query_count": len(queries),
                "max_length": max(q["subdomain_length"] for q in queries),
                "sources": list(set(q["source"] for q in queries)),
                "sample_queries": [q["query"][:80] + "..." for q in queries[:5]],
                "description": (
                    f"Detected {len(queries)} DNS queries to {domain} with "
                    f"abnormally long subdomain labels (possible data exfiltration)"
                ),
            })
    return alerts


def detect_high_query_volume(packets):
    """Detect unusually high volumes of DNS queries to a single domain."""
    domain_counts = defaultdict(lambda: defaultdict(int))

    for pkt in packets:
        qname = extract_query_name(pkt)
        if not qname:
            continue
        base_domain = get_base_domain(qname)
        src_ip = pkt.sprintf("%IP.src%") if pkt.haslayer("IP") else "unknown"
        domain_counts[base_domain][src_ip] += 1

    alerts = []
    for domain, sources in domain_counts.items():
        for src_ip, count in sources.items():
            if count >= HIGH_QUERY_RATE_THRESHOLD:
                alerts.append({
                    "type": "DNS Tunneling - High Query Volume",
                    "severity": "MEDIUM",
                    "domain": domain,
                    "source": src_ip,
                    "query_count": count,
                    "description": f"Host {src_ip} made {count} DNS queries to {domain} (possible DNS tunnel or C2 channel)",
                })
    return alerts


def detect_txt_record_abuse(packets):
    """Detect excessive TXT record queries to a single domain."""
    txt_counts = defaultdict(lambda: defaultdict(int))

    for pkt in packets:
        if not pkt.haslayer(DNSQR):
            continue
        qtype = pkt[DNSQR].qtype
        if qtype != 16:
            continue
        qname = extract_query_name(pkt)
        if not qname:
            continue
        base_domain = get_base_domain(qname)
        src_ip = pkt.sprintf("%IP.src%") if pkt.haslayer("IP") else "unknown"
        txt_counts[base_domain][src_ip] += 1

    alerts = []
    for domain, sources in txt_counts.items():
        for src_ip, count in sources.items():
            if count >= TXT_QUERY_THRESHOLD:
                alerts.append({
                    "type": "DNS Tunneling - TXT Record Abuse",
                    "severity": "HIGH",
                    "domain": domain,
                    "source": src_ip,
                    "query_count": count,
                    "description": f"Host {src_ip} made {count} TXT record queries to {domain} (common DNS tunneling technique)",
                })
    return alerts


def run_all(packets):
    """Run all DNS tunneling detection methods and return combined results."""
    alerts = []
    alerts.extend(detect_high_entropy_queries(packets))
    alerts.extend(detect_long_subdomains(packets))
    alerts.extend(detect_high_query_volume(packets))
    alerts.extend(detect_txt_record_abuse(packets))
    return alerts
