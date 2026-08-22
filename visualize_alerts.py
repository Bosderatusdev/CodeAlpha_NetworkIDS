#!/usr/bin/env python3
"""
CodeAlpha - Cyber Security Internship
Tache 4 De : Network Intrusion Detection System — Alert Visualization

Parses a Snort alert_fast log file and generates a simple dashboard
(bar chart of alert types + timeline of alert counts) as a PNG image.

Usage:
    python3 visualize_alerts.py -l ~/snort_alerts.log -o dashboard.png
"""

import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime

import matplotlib
matplotlib.use("Agg")  # no GUI needed, just save to file
import matplotlib.pyplot as plt

LINE_RE = re.compile(
    r"^(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2})\.\d+\s+\[\*\*\]\s+"
    r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r'"(?P<msg>[^"]+)"\s+\[\*\*\]\s+'
    r"\[Priority:\s*(?P<priority>\d+)\]\s+"
    r"\{(?P<proto>\w+)\}"
)


def simplify_msg(msg):
    """Group similar alert messages under a short label for the chart."""
    msg = msg.lower()
    if "portscan" in msg or "protocol sweep" in msg:
        return "Port scan"
    if "arp_spoof" in msg or "arp request" in msg:
        return "ARP spoof/request"
    if "datagram length" in msg:
        return "Malformed IPv4 packet"
    return msg[:30]


def parse_log(path):
    alert_types = Counter()
    per_hour = defaultdict(int)
    total = 0

    with open(path, "r", errors="ignore") as f:
        for line in f:
            match = LINE_RE.search(line)
            if not match:
                continue
            total += 1
            alert_types[simplify_msg(match.group("msg"))] += 1
            hour = match.group("timestamp")[:8]  # MM/DD-HH
            per_hour[hour] += 1

    return total, alert_types, per_hour


def build_dashboard(total, alert_types, per_hour, output_path, log_path):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle(f"Snort IDS Alert Dashboard — {total} alerts total", fontsize=13)

    # Bar chart: alert types
    labels = list(alert_types.keys())
    values = [alert_types[k] for k in labels]
    ax1.bar(labels, values, color="#c0392b")
    ax1.set_title("Alerts by type")
    ax1.set_ylabel("Count")
    ax1.tick_params(axis="x", rotation=30)

    # Timeline: alerts per hour bucket
    hours = sorted(per_hour.keys())
    counts = [per_hour[h] for h in hours]
    ax2.plot(hours, counts, marker="o", color="#2980b9")
    ax2.set_title("Alerts over time")
    ax2.set_ylabel("Count")
    ax2.tick_params(axis="x", rotation=45)

    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(output_path, dpi=150)
    print(f"[+] Dashboard saved to {output_path}")
    print(f"[+] Parsed {total} alerts from {log_path}")
    for label, count in alert_types.most_common():
        print(f"    {label:25} {count}")


def main():
    parser = argparse.ArgumentParser(description="Visualize Snort alert log as a dashboard")
    parser.add_argument("-l", "--log", required=True, help="Path to the Snort alert log")
    parser.add_argument("-o", "--output", default="dashboard.png", help="Output PNG path")
    args = parser.parse_args()

    total, alert_types, per_hour = parse_log(args.log)
    if total == 0:
        print("[!] No alerts matched in this log file — nothing to plot.")
        return

    build_dashboard(total, alert_types, per_hour, args.output, args.log)


if __name__ == "__main__":
    main()
