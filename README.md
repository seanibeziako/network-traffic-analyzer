# Network Traffic Analyzer

A Python-based network traffic analysis tool that inspects packet capture (PCAP) files to detect malicious activity including port scans, DNS tunneling, command-and-control beaconing, and anomalous network behavior. Built for security analysts and incident responders who need to quickly triage network captures and identify indicators of compromise.

## Features

- **Port Scan Detection** - Identifies SYN scans, TCP connect scans, NULL scans, and XMAS scans by analyzing TCP flag patterns and connection frequency across ports
- **DNS Tunneling and Exfiltration** - Detects encoded data hidden in DNS subdomain labels using Shannon entropy analysis, abnormal query lengths, excessive query volumes, and TXT record abuse
- **C2 Beaconing Detection** - Finds periodic callback patterns by computing interval regularity and jitter metrics across connection timestamps
- **ICMP Tunneling** - Flags ICMP echo requests carrying oversized payloads that deviate from normal ping behavior
- **Large Data Transfer Alerts** - Tracks cumulative bytes transferred between host pairs to catch bulk data exfiltration
- **Unusual Protocol Detection** - Identifies traffic using uncommon IP protocols (GRE, ESP, AH, etc.) that may indicate covert channels
- **Structured Text Reports** - Generates formatted analysis reports with severity-ranked findings and capture statistics

## Installation

```bash
# Clone the repository
git clone https://github.com/seanibeziako/network-traffic-analyzer.git
cd network-traffic-analyzer

# Create and activate a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Linux/macOS
venv\\Scripts\\activate           # Windows

# Install dependencies
pip install -r requirements.txt
```

**Note:** Scapy requires Npcap (Windows) or libpcap (Linux/macOS) for full PCAP functionality. See the [scapy documentation](https://scapy.readthedocs.io/en/latest/installation.html) for platform-specific setup.

## Usage

### Generate a Sample PCAP

The project includes a sample PCAP generator that creates test traffic containing known attack patterns:

```bash
python generate_sample_pcap.py
```

This produces `sample_capture.pcap` with simulated SYN scans, DNS tunneling, C2 beaconing, ICMP tunneling, and large data transfers mixed with normal background traffic.

### Analyze a PCAP File

```bash
# Print report to console
python main.py sample_capture.pcap

# Save report to a file
python main.py sample_capture.pcap --output reports/analysis.txt
```

### Command-Line Options

```
positional arguments:
  pcap                  Path to the PCAP file to analyze

optional arguments:
  -o, --output OUTPUT   Path to save the analysis report
```

## Sample Output

```
======================================================================
             NETWORK TRAFFIC ANALYSIS REPORT
======================================================================

PCAP File: sample_capture.pcap
Date: 2026-02-09 14:30:00

----------------------------------------------------------------------
CAPTURE STATISTICS
----------------------------------------------------------------------
  Total Packets: 11,482
  Total Bytes:   16,204,310
  Src IPs:       5
  Dst IPs:       12

----------------------------------------------------------------------
ALERT SUMMARY
----------------------------------------------------------------------
  Total: 5
  CRITICAL: 1
  HIGH: 3
  MEDIUM: 1
  LOW: 0

----------------------------------------------------------------------
DETAILED FINDINGS
----------------------------------------------------------------------

  Alert #1: [CRITICAL] C2 Beaconing
  ....................................................................
  Host 192.168.1.100 is beaconing to 203.0.113.50:443/TCP
  every ~60s (97% regularity, 4.2% jitter) - possible C2 communication

  Alert #2: [HIGH] SYN Scan
  ....................................................................
  Host 10.0.0.50 sent SYN packets to 106 unique ports on
  192.168.1.10 without completing handshakes

======================================================================
                         END OF REPORT
======================================================================
```

## Project Structure

```
network-traffic-analyzer/
    main.py                     # CLI entry point
    analyzer.py                 # Core analysis engine
    report.py                   # Report generation
    generate_sample_pcap.py     # Sample PCAP generator for testing
    requirements.txt            # Python dependencies
    detectors/
        __init__.py
        port_scan.py            # SYN, connect, NULL, XMAS scan detection
        dns_tunnel.py           # DNS tunneling and exfiltration detection
        beaconing.py            # C2 beaconing interval analysis
        anomalies.py            # Protocol anomalies, ICMP tunnels, large transfers
```

## How It Works

1. **Packet Loading** - The analyzer reads a PCAP file using scapy and parses each packet into structured layers (IP, TCP, UDP, DNS, ICMP).

2. **Detection Pipeline** - Each detection module iterates over the packet list and applies specific analysis logic:
   - Port scan detectors track TCP flags per source-destination pair and count unique destination ports
   - DNS detectors parse query names, compute Shannon entropy on subdomain labels, and monitor query frequency
   - The beaconing detector groups connections by destination and calculates timing interval statistics (mean, standard deviation, jitter ratio)
   - Anomaly detectors aggregate byte counts, flag uncommon IP protocol numbers, and identify oversized ICMP payloads

3. **Alert Generation** - When traffic patterns exceed configurable thresholds, structured alerts are created with severity ratings, source/destination details, and human-readable descriptions.

4. **Report Output** - All alerts are sorted by severity and formatted into a text report with capture statistics and detailed findings.

## Technologies

- **Python 3.8+** - Core language
- **Scapy** - Packet parsing, PCAP reading, and protocol dissection
- **Standard Library** - `collections`, `statistics`, `math`, `argparse` for data structures, statistical analysis, entropy calculation, and CLI handling

## About the Author

Sean Ibeziako - Cybersecurity student with a 3.8 GPA, pursuing CompTIA A+ and Security+ certifications. Currently building hands-on skills in network analysis, threat detection, and incident response while working toward a career as a SOC Analyst. This project demonstrates practical experience with packet-level analysis techniques used in real-world security operations.

- GitHub: [github.com/seanibeziako](https://github.com/seanibeziako)
