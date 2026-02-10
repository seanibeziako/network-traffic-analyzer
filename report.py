"""
Report Generator
"""
import os


def generate_report(results, output_path=None):
    """Generate a formatted text report."""
    L = []
    w = 70
    L.append("=" * w)
    L.append("NETWORK TRAFFIC ANALYSIS REPORT".center(w))
    L.append("=" * w)
    L.append("")
    s = results["capture_stats"]
    L.append(f"PCAP File: {results['pcap_file']}")
    L.append(f"Date: {results['analysis_time']}")
    L.append("")
    L.append("-" * w)
    L.append("CAPTURE STATISTICS")
    L.append("-" * w)
    L.append(f"  Total Packets: {s['total_packets']:,}")
    L.append(f"  Total Bytes:   {s['total_bytes']:,}")
    L.append(f"  Src IPs:       {s['unique_src_ips']}")
    L.append(f"  Dst IPs:       {s['unique_dst_ips']}")
    L.append("")
    L.append("-" * w)
    L.append("ALERT SUMMARY")
    L.append("-" * w)
    sv = results["alerts_by_severity"]
    L.append(f"  Total: {results['total_alerts']}")
    for k in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        L.append(f"  {k}: {sv.get(k,0)}")
    L.append("")
    if results["alerts"]:
        L.append("-" * w)
        L.append("DETAILED FINDINGS")
        L.append("-" * w)
        for i, a in enumerate(results["alerts"], 1):
            L.append(f"  Alert #{i}: [{a['severity']}] {a['type']}")
            L.append("  " + "." * (w - 2))
            L.append(f"  {a.get('description','')}")
            L.append("")
    L.append("=" * w)
    L.append("END OF REPORT".center(w))
    L.append("=" * w)
    report_text = "\n".join(L)
    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(report_text)
        print(f"[*] Report saved to: {output_path}")
    return report_text
