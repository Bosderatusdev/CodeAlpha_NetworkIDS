#!/usr/bin/env python3
"""
CodeAlpha - Cyber Security Internship
Tache 4 de : Network Intrusion Detection System — Automated Response

Usage:
    # Safe mode: just show what WOULD be blocked
    python3 alert_responder.py -l ~/snort_alerts.log

    # Live mode: actually run iptables to block offending IPs
    sudo python3 alert_responder.py -l ~/snort_alerts.log --live

    # List currently blocked IPs
    python3 alert_responder.py --list-blocked

    # Unblock a specific IP
    sudo python3 alert_responder.py --unblock 192.168.43.207
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

BLOCKLIST_FILE = os.path.expanduser("~/.snort_blocklist.json")

# Never auto-block these — your own machine, your gateway, or broadcast/
# multicast ranges. Prevents the script from locking you out of your own
# network. Adjust to match your HOME_NET if it changes.
NEVER_BLOCK = {
    "192.168.43.241",  # this Kali box
    "192.168.43.1",    # gateway
}
NEVER_BLOCK_PREFIXES = ("224.", "255.255")  # multicast / broadcast

# Alert message patterns that should trigger an automatic response.
# Extend this list to react to other alert types (e.g. "arp_spoof").
TRIGGER_PATTERNS = [
    r"portscan",
    r"protocol sweep",
]

LINE_RE = re.compile(
    r"^(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+"
    r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+"
    r'"(?P<msg>[^"]+)"\s+\[\*\*\]\s+'
    r"\[Priority:\s*(?P<priority>\d+)\]\s+"
    r"\{(?P<proto>\w+)\}\s*(?P<src>\S+)?\s*->\s*(?P<dst>\S+)?"
)


def load_blocklist():
    if os.path.exists(BLOCKLIST_FILE):
        with open(BLOCKLIST_FILE) as f:
            return json.load(f)
    return {}


def save_blocklist(blocklist):
    with open(BLOCKLIST_FILE, "w") as f:
        json.dump(blocklist, f, indent=2)


def extract_ip(field):
    """'192.168.43.207:58387' -> '192.168.43.207'. Returns None if empty."""
    if not field:
        return None
    return field.rsplit(":", 1)[0]


def is_trigger(msg):
    return any(re.search(pattern, msg, re.IGNORECASE) for pattern in TRIGGER_PATTERNS)


def block_ip(ip, live):
    if live:
        subprocess.run(
            ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            check=True,
        )
        action = "BLOCKED (iptables rule added)"
    else:
        action = "WOULD BLOCK (dry-run, use --live to actually block)"
    print(f"[!] {datetime.now().strftime('%H:%M:%S')} {action}: {ip}")


def unblock_ip(ip):
    subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=False)
    blocklist = load_blocklist()
    if ip in blocklist:
        del blocklist[ip]
        save_blocklist(blocklist)
    print(f"[+] Unblocked {ip}")


def follow(path):
    """Generator that yields new lines appended to a growing log file (like tail -f)."""
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def process_line(line, blocklist, live):
    match = LINE_RE.search(line)
    if not match:
        return
    msg = match.group("msg")
    src_ip = extract_ip(match.group("src"))

    if not is_trigger(msg) or not src_ip:
        return

    if src_ip in NEVER_BLOCK or src_ip.startswith(NEVER_BLOCK_PREFIXES):
        return  # never block our own machine, gateway, or broadcast/multicast

    if src_ip in blocklist:
        return  # already handled

    print(f"[ALERT] {match.group('timestamp')} — {msg} — source {src_ip}")
    block_ip(src_ip, live)
    blocklist[src_ip] = {
        "reason": msg,
        "sid": match.group("sid"),
        "blocked_at": datetime.now().isoformat(timespec="seconds"),
        "live": live,
    }
    save_blocklist(blocklist)


def main():
    parser = argparse.ArgumentParser(description="Automated response to Snort alerts")
    parser.add_argument("-l", "--log", help="Path to the Snort alert log to monitor")
    parser.add_argument("--live", action="store_true", help="Actually apply iptables blocks (default: dry-run)")
    parser.add_argument("--list-blocked", action="store_true", help="List IPs currently in the blocklist")
    parser.add_argument("--unblock", metavar="IP", help="Remove an IP from iptables and the blocklist")
    args = parser.parse_args()

    if args.list_blocked:
        blocklist = load_blocklist()
        if not blocklist:
            print("No IPs currently blocked.")
        for ip, info in blocklist.items():
            print(f"{ip:16} reason={info['reason']!r} blocked_at={info['blocked_at']} live={info['live']}")
        return

    if args.unblock:
        unblock_ip(args.unblock)
        return

    if not args.log:
        sys.exit("[!] --log is required to monitor alerts (or use --list-blocked / --unblock)")

    if args.live and os.geteuid() != 0:
        sys.exit("[!] --live requires root privileges (use sudo) to modify iptables.")

    if not args.live:
        print("[*] Running in DRY-RUN mode — no firewall rules will be changed. Use --live to enforce blocks.")

    blocklist = load_blocklist()
    print(f"[*] Watching {args.log} for suspicious alerts (patterns: {TRIGGER_PATTERNS})")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        for line in follow(args.log):
            process_line(line, blocklist, args.live)
    except KeyboardInterrupt:
        print("\n[*] Stopped.")


if __name__ == "__main__":
    main()
