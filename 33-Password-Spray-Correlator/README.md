# 33 - Password Spray Correlator

A password spray tries one or two common passwords against many accounts, so no single account locks and no single log looks bad. Attackers also spread it over many IPs and mix in MFA fatigue. This tool reads saved login events from VPN, Microsoft 365 style and SSH logs plus an IP geo table, finds each pattern, joins everything that belongs to the same attacker network into one incident, and gives the list of accounts to reset.

It reads files only. The samples are invented (`example.test` users, documentation IP ranges, fake ASN names). Lab use only (permission ke bina use mat karo): this is a defender tool and it never logs in anywhere.

## What it finds

- Password spray: one IP failing against 8 or more different users with at most 4 tries each inside 60 minutes (T1110.003).
- Distributed low-and-slow spray: 4 or more IPs in the same /24 with the same client string covering 8 or more users.
- Brute force: 15 or more failures on one account from one IP (T1110.001).
- MFA fatigue: 4 or more denied pushes followed by an approve (T1621).
- Impossible travel: successful logins from two countries faster than 900 km/h (haversine distance from the geo table).
- Follow-up: success from an IP that sprayed or brute forced (account compromise, T1078) and legacy protocol logins (IMAP/POP3) that skip MFA.
- Correlation: IP based findings group by attacker network (/24), MFA fatigue joins the network of the IP that did the password step, and an impossible travel login joins the incident if that account was already hit. Score = points per stage plus victims bonus; success or MFA approve makes the incident critical.
- Output: terminal summary, JSON, HTML and `accounts_to_reset.csv`. Exit code 1 for high or critical incidents.

## Architecture

- `spraycorr/parser.py`: auth JSON lines and geo CSV, counts bad lines.
- `spraycorr/detectors.py`: detections and follow-ups.
- `spraycorr/correlate.py`: incidents, score, verdict, reset list.
- `spraycorr/report.py`: JSON, HTML, CSV. `spraycorr/cli.py`: command line.
- `config.yaml`: thresholds, window, legacy protocols, points, MITRE IDs.
- `make_samples.py`: builds the fake logs.

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/33-Password-Spray-Correlator
pip install -r requirements.txt
python -m spraycorr samples/auth.jsonl samples/geo.csv -o output
```

## Output on the sample logs

The sample has 190 events: a normal day for 24 users (with typos), and five scenarios: a spray from one IP with a hit and then IMAP use, a low-and-slow spray from 11 IPs, an SSH brute force on a service account, MFA fatigue, and an impossible travel login.

```
190 events (0 bad), 11 findings, 4 incidents
INC-001 score=100 critical Accounts compromised - reset a.shah@example.test, m.rao@example.test, revoke sessions and tokens
    actor: 203.0.113.0/24   IN AS64500 HomeISP/RU AS64511 BulletHost   stages: spray > fatigue > compromise > legacy > travel   MITRE: T1078, T1110.003, T1621
INC-002 score= 95 critical Accounts compromised - reset d.khan@example.test, revoke sessions and tokens
    actor: 198.51.100.0/24   NL AS64512 CloudVPS   stages: distributed > compromise   MITRE: T1078, T1110.003
INC-003 score= 85 critical Accounts compromised - reset k.iyer@example.test, revoke sessions and tokens
    actor: user:k.iyer@example.test   DE AS64513 EuroNet/IN AS64500 HomeISP   stages: travel   MITRE: T1078
INC-004 score= 27 medium   Brute force against one account, no success seen
    actor: 192.0.2.0/24   IN AS64500 HomeISP   stages: brute   MITRE: T1110.001
```

## What I would do after this alert

1. INC-001: reset `m.rao` and `a.shah`, revoke sessions, block the network, check mailbox rules and IMAP access, move users to modern auth only.
2. INC-002: reset `d.khan`, block the /24 and the client string, tell the VPN team to add lockout by IP range.
3. INC-003: confirm with `k.iyer` if the German login was them; if not, reset.
4. INC-004: `svc_backup` was hit 40 times with no success, keep it limited to the backup host and rotate its key.

## Limitations

- Needs failed login events with the user and IP; some cloud logs hide failures.
- Geo is a small hand written table in the sample; use a real GeoIP database in practice (VPN users cause false travel alerts).
- Grouping is by /24 only, not by ASN or by shared password.

## Next steps

- Group by ASN, add a "same password across users" signal from the identity provider and push the reset list to a ticket.

## Tests

```bash
python -m pytest -q
```
12 tests: spray vs brute force, window, distributed, MFA fatigue, impossible travel (and the same-country and slow cases), follow-up success and legacy, severity, bad lines, end to end on the sample, missing file.

---
Satish R - https://www.linkedin.com/in/cybersatish
