# 31 - Attack Timeline Builder

One log shows one step. A web log shows scanning, the SSH log shows brute force, the firewall shows data leaving, but the story only appears when they are joined by attacker IP. This tool reads a saved web access log, an SSH auth log and a firewall CSV, builds a kill-chain timeline per external IP (recon, exploit, credential access, initial access, exfiltration), checks that the stages happen in order, and scores each attacker.

It reads files only and never connects anywhere. The sample logs are made up (documentation IP ranges, fake host `web01`).

## What it checks

- Recon: many 404s, a scanner user agent (gobuster, sqlmap, nikto...) or many ports in the firewall log (T1595).
- Exploit: SQL injection, traversal, XSS and similar patterns in the URL, also when URL-encoded, and whether a large 200 came back (T1190).
- Credential access: many failed SSH logins (T1110).
- Initial access: a successful login after failures. A user who mistypes twice and then logs in is ignored (T1078).
- Exfiltration: huge outbound firewall flows or web responses (T1041).
- Chain: three or more stages in kill-chain order inside the time window adds a bonus. Score 0 to 100 with level Low / Medium / High / Critical.
- Internal IPs are skipped. Output: terminal timeline, JSON and HTML. Exit code 1 for High or Critical.

## Architecture

- `timeline/parsers.py`: three log parsers, count bad lines.
- `timeline/stages.py`: stage detection for one IP.
- `timeline/build.py`: ordering, chain check, score.
- `timeline/report.py`: JSON and HTML.
- `timeline/cli.py`: command line.
- `config.yaml`: thresholds, patterns, internal networks, stage points, MITRE mapping.

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/31-Attack-Timeline-Builder
pip install -r requirements.txt
python -m timeline --web samples/access.log --auth samples/auth.log --fw samples/firewall.csv -o output
```

## Output on the sample logs

```
280 events, 3 attacker IPs
203.0.113.50    score=100 Critical recon > exploit > credential_access > initial_access > exfiltration
    09:00:00 recon             T1595  30 404s, scanner user agent
    09:02:00 exploit           T1190  3 exploit-looking requests, 2 returned a large 200
    09:10:00 credential_access T1110  12 failed SSH logins on 3 accounts
    09:11:40 initial_access    T1078  SSH login as deploy succeeded after 12 failures
    09:25:00 exfiltration      T1041  9.8 MB sent to this IP
203.0.113.99    score= 20 Low      credential_access
    13:00:00 credential_access T1110  15 failed SSH logins on 3 accounts
192.0.2.77      score= 10 Low      recon
    11:00:20 recon             T1595  port scan, 25 ports
```

## What I'd do as L1

1. 203.0.113.50: escalate as critical, block the IP, disable the `deploy` account and check what that session did.
2. 203.0.113.99 and 192.0.2.77: block or watch, no success seen.

## Limitations

- Only three log types and IPv4 addresses. Attackers behind many IPs are not joined.
- Timestamps must be UTC or carry an offset.
- Thresholds are tuned for the small sample.

## Next steps

- Add DNS and proxy logs, and group IPs by shared user agent or account.

## Tests

```bash
python -m pytest -q
```
10 tests: parsers, bad lines, scanner and encoded payload detection, typo-then-login false positive, brute force then success, internal IPs, end to end, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
