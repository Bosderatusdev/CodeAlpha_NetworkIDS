# CodeAlpha_NetworkIDS

**CodeAlpha Cyber Security Internship — Tache 4 de : Network Intrusion Detection System**

A Snort3-based IDS lab with custom detection rules, an automated response
script that blocks offending IPs via iptables, and a dashboard that
visualizes captured alerts.

 Setup:

- **Sensor:** Snort3 on Kali Linux (bare-metal), monitoring interface `wlan0`
- **HOME_NET:** `192.168.43.0/24`
- **Attacker source:** a Cisco CyberOps VM (VirtualBox, Bridged Adapter) on the same network segment
- **Rules:** built-in `port_scan` and `arp_spoof` preprocessors, plus a custom ICMP alert rule (`gid:1 sid:1000001`)

 Running the IDS:


sudo snort -c /etc/snort/snort.lua -i wlan0 -A alert_fast 2>&1 | tee -a ~/snort_alerts.log


**tee -a** mirrors Snort's console output to `~/snort_alerts.log` for later
parsing by the response and visualization scripts.

Detected attack scenarios : 

Attack :                   Tool :                Result :
TCP port scan ,          `nmap -sS <target>`     from the Cisco VM | `(port_scan) TCP portscan` alert, correct source IP identified 
Protocol/port sweep,     `nmap` default scan    `(port_scan) IP filtered protocol sweep` / `UDP filtered portscan` 
ARP spoofing / requests,  Network activity      `(arp_spoof) unicast ARP request` alerts 
Custom ICMP rule,        `ping`                  Custom rule `"Test ICMP ping détecté"` fires on ICMP/ICMPv6 traffic 

## Automated response : `alert_responder.py`

Tails the Snort alert log in real time and blocks (via `iptables`) the
source IP of any alert matching a port-scan pattern.

Dans un terminal : 
# Dry-run (default) — shows what would be blocked, changes nothing
python3 alert_responder.py -l ~/snort_alerts.log

# Live mode — actually applies iptables DROP rules
sudo python3 alert_responder.py -l ~/snort_alerts.log --live

# List currently blocked IPs / unblock one
python3 alert_responder.py --list-blocked
sudo python3 alert_responder.py --unblock <ip>


A safety allowlist (`NEVER_BLOCK`) prevents the script from ever blocking
the local machine, the gateway, or broadcast/multicast addresses.

## Visualization — `visualize_alerts.py`

Parses the alert log and renders a two-panel dashboard: alert counts by
type, and an alert timeline.

dans terminal:
python3 visualize_alerts.py -l ~/snort_alerts.log -o dashboard.png


## Observation: false positives on QUIC traffic

While testing, several `UDP filtered portscan` alerts fired against
legitimate Google/CDN IP addresses on **UDP/443** — this is normal
QUIC (HTTP/3) browser traffic, not an attack. Snort's `port_scan`
preprocessor can flag many short-lived connections from different
external hosts to the same local port as a sweep.

This was left as-is (not tuned away) as a deliberate choice: it's a
realistic example of the kind of noise a SOC analyst has to triage day
to day, and it demonstrates that the alert log and dashboard correctly
surface *both* true positives (the nmap scans) and false positives that
require human judgment before any blocking action is taken.

**What was learned** : 

- How Snort3's preprocessors (`port_scan`, `arp_spoof`) detect
  reconnaissance activity without needing a signature for every attack
- The difference between detection (Snort) and response (a separate
  automated action based on the alert stream)
- Why a blocklist needs an explicit allowlist for local/trusted
  addresses to avoid self-inflicted outages
- That real-world IDS alerts include false positives that need
  triage, not blind automated blocking
