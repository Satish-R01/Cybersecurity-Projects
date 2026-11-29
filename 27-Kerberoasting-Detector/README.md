# Kerberoasting Detector

Python script that reads Windows event 4769 (Kerberos service ticket requests) and flags accounts that ask for many RC4 tickets in a short time. I made it to practice how a SOC analyst spots Kerberoasting in Active Directory logs.

## What it does
- Reads one JSON event per line (Event ID 4769)
- Keeps only successful requests that use RC4 encryption (0x17)
- Ignores krbtgt and computer accounts (names ending with $)
- Groups requests by account and source IP
- Counts different services requested inside a time window
- HIGH when 5 or more different services, MEDIUM when 2 to 4
- Exit code is 1 when something is found, `--json` gives JSON output
- Only uses the Python standard library

## How to run
```
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/27-Kerberoasting-Detector

python3 kerberoast.py samples/events_4769.jsonl
python3 kerberoast.py samples/events_4769.jsonl --min-spns 3 --window 5
python3 kerberoast.py samples/events_4769.jsonl --json
```

Options:
- `--min-spns` different services needed for HIGH (default 5)
- `--window` window in minutes (default 10)
- `--json` print JSON

## Output on the sample log
```
$ python3 kerberoast.py samples/events_4769.jsonl
[!] 2 possible Kerberoasting source(s) in 43 event(s)

  HIGH    dave         from 10.10.1.52   7 RC4 service(s) from 2026-11-27T10:42:10
            - FTP/ftp01.corp.local
            - HTTP/intranet.corp.local
            - HTTP/jira.corp.local
            - MSSQLSvc/SQL01.corp.local:1433
            - MSSQLSvc/SQL02.corp.local:1433
            - svc_backup/BK01.corp.local
            - svc_sap/SAP01.corp.local
  MEDIUM  carol        from 10.10.1.40   2 RC4 service(s) from 2026-11-27T11:05:12
            - HTTP/intranet.corp.local
            - MSSQLSvc/SQL01.corp.local:1433
```

The sample file is 43 fake events. Most are normal AES tickets. Bob has one old RC4 request to SQL, which is not flagged. Dave asks for 7 RC4 tickets in about 30 seconds. Eve has a failed request, which is ignored.

## What I'd do as L1 after an alert
- Check the account and the source IP. Is it a normal user on a normal workstation?
- Look at which services were requested. Service accounts with SPNs and weak passwords are the target
- Check if the user has any reason to touch all those services (almost never)
- Isolate the host and escalate to L2, the attacker now has hashes to crack offline
- Ask for a password reset of every service account that was requested

MITRE ATT&CK: T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting.

To prevent it: long random passwords (25+ characters) on service accounts, use gMSA, and set AES only so RC4 tickets are not issued.

## Limitations
- Depends on RC4. If the attacker asks for AES tickets this will miss it
- Old apps that still use RC4 can give false positives
- Only reads JSON lines, not .evtx files directly

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
