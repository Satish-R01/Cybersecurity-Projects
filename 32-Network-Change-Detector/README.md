# 32 - Network Change Detector

A network is never the same twice. A new device, a port that was closed last week, a database that now runs an older version: each one can be an attack or a mistake. This tool compares two saved scan snapshots (baseline and current, nmap style JSON), finds every change, checks it against approved devices and change tickets, scores each host and gives the whole network a drift score.

It reads files only and never scans anything. The samples are an invented lab network (`10.20.0.0/24`, fake MACs).

## What it finds

- Rogue device: new host with a MAC outside the fleet (high), fleet prefix but not approved (medium), approved MAC (low) (T1200).
- Newly open ports: risky ones (Telnet, FTP, SMB, RDP, VNC, databases, Redis, MongoDB, Elasticsearch) are high or critical, others medium. A port with a change ticket in `config.yaml` is only low.
- Version downgrade (high, possible rollback or tampering), upgrade (low), different product on the same port (medium).
- MAC changed on the same IP, one MAC answering for many IPs: ARP spoofing signs (T1557.002). Device that moved to a new IP is one finding, not two.
- Host missing (high when it is a critical host), closed ports, hostname changes (low).
- Score: severity points per host, x1.5 on critical assets, level low to critical. Network drift score 0-100 mixes how many hosts changed with how risky they are.
- Output: terminal summary, JSON, CSV of all changes and HTML. Exit code 1 when a host is high or critical.

## Architecture

- `netdiff/model.py`: loads snapshots, version compare.
- `netdiff/diff.py`: all change rules with MITRE IDs.
- `netdiff/score.py`: host score and drift score.
- `netdiff/report.py`: JSON, CSV, HTML. `netdiff/cli.py`: command line.
- `config.yaml`: approved MACs, critical hosts, risky ports, change tickets, points.
- `make_samples.py`: builds the two sample snapshots.

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/32-Network-Change-Detector
pip install -r requirements.txt
python -m netdiff samples/scan-baseline.json samples/scan-current.json -o output
```

## Output on the sample scans

The baseline has 10 hosts. The current scan has Redis opened and PostgreSQL downgraded on the database server, a Raspberry Pi with Telnet, an RDP port on a workstation, a changed MAC, an unapproved admin port, a ticketed reverse proxy port (CHG-1042), a moved workstation and a missing server.

```
10 -> 11 hosts, 13 changes, drift score 89 (critical)
10.20.0.11    score= 97 critical risky_port_opened; version_downgrade
10.20.0.77    score= 65 high     risky_port_opened; rogue_host
10.20.0.40    score= 25 medium   mac_changed
10.20.0.50    score= 25 medium   risky_port_opened
```

Low items (the approved ticket port, the SSH upgrade, hostname change) are in `changes.csv` but stay out of the summary on purpose, so the alert list stays short.

## What I would do after this alert

1. 10.20.0.11 (db01): check who opened Redis and why PostgreSQL went from 15.4 to 14.2; compare with the change calendar, treat as incident if no ticket.
2. 10.20.0.77: unknown Raspberry Pi with Telnet, find the switch port and unplug it.
3. 10.20.0.40: ask the owner if the NIC was replaced; if not, check ARP tables.
4. 10.20.0.50: close RDP or confirm with the HR team.

## Limitations

- Only as good as the scans: a host that was offline during the scan looks missing.
- Approved lists and change tickets are hand written in the config.
- No history beyond two snapshots.

## Next steps

- Keep a timeline of snapshots, import nmap XML directly and open tickets automatically.

## Tests

```bash
python -m pytest -q
```
12 tests: identical scans, risky port, approved ticket, version upgrade/downgrade/product change, rogue vs fleet MAC, moved device, duplicate MAC and MAC change, critical host down, multiplier, end to end, bad input, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
