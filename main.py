"""
Network Traffic Analyzer - CLI Entry Point
"""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analyzer import run_analysis
from report import generate_report


def main():
    """Main entry point for the network traffic analyzer."""
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer - Detect suspicious activity in PCAP files"
    )
    parser.add_argument("pcap", help="Path to the PCAP file to analyze")
    parser.add_argument("-o", "--output", help="Path to save the analysis report", default=None)
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"Error: PCAP file not found: {args.pcap}")
        sys.exit(1)

    print("")
    print("=" * 50)
    print("  Network Traffic Analyzer")
    print("=" * 50)
    print("")

    try:
        results = run_analysis(args.pcap)
    except Exception as e:
        print(f"Error during analysis: {e}")
        sys.exit(1)

    report = generate_report(results, output_path=args.output)

    if not args.output:
        print("")
        print(report)
    else:
        print(f"\n[*] Report written to: {args.output}")

    sev = results["alerts_by_severity"]
    print(f"\n[*] Quick Summary:")
    print(f"    Packets analyzed: {results['capture_stats']['total_packets']}")
    print(f"    Total alerts:     {results['total_alerts']}")
    for k in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if sev.get(k, 0) > 0:
            print(f"    {k} alerts: {sev[k]}")
    print("")
    return 0


if __name__ == "__main__":
    sys.exit(main())
