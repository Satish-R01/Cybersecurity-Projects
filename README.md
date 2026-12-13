# Cybersecurity Projects

Small security tools I'm building while learning SOC, networking, Linux and VAPT. Each folder has its own README, sample data and tests.

| No. | Project | Description |
|---|---|---|
| 01 | [SSH Brute-Force Detector](./01-SSH-Brute-Force-Detector) | Finds brute-force and password spraying in Linux auth.log |
| 02 | [Phishing Email Checker](./02-Phishing-Email-Checker) | Checks .eml files for phishing signs (SPF/DKIM/DMARC, lookalike domains, bad links, attachments) and gives a risk score |
| 03 | [Nmap Automation and Report](./03-Nmap-Automation-Report) | Runs an nmap scan (or reads saved XML) and makes CSV and HTML reports with risky ports highlighted |
| 04 | [File Integrity Monitor](./04-File-Integrity-Monitor) | Makes a SHA-256 baseline of a folder and reports modified, new, deleted files and permission changes |
| 05 | [Web Attack Log Detector](./05-Web-Attack-Log-Detector) | Reads Apache/Nginx access logs and finds SQL injection, XSS, path traversal, scanners and directory brute-forcing |
| 06 | [DNS Tunneling Detector](./06-DNS-Tunneling-Detector) | Reads Zeek dns.log and finds DNS tunneling and data exfiltration using length, entropy, TXT/NULL queries and hex decoding |
| 07 | [JWT Security Tester](./07-JWT-Security-Tester) | Checks a JSON Web Token for alg none, weak HMAC secrets, missing or long expiry and sensitive claims, and can forge an alg:none token to test the server |
| 08 | [Windows Event Log Analyzer](./08-Windows-Event-Log-Analyzer) | Reads Windows event logs (JSON lines) and finds brute force, new admin users, encoded PowerShell, bad services and cleared logs |
| 09 | [HTTP Security Headers Checker](./09-HTTP-Security-Headers-Checker) | Reads saved HTTP responses and checks CSP, HSTS, clickjacking headers, CORS, cookie flags and version leaks, then gives a score and grade |
| 10 | [Suricata Alert Summarizer](./10-Suricata-Alert-Summarizer) | Reads Suricata eve.json and summarizes alerts by signature, maps them to MITRE ATT&CK and lists high severity alerts that were not blocked |
| 11 | [Open Redirect Tester](./11-Open-Redirect-Tester) | Tests URL parameters with redirect payloads and bypass tricks against a local lab app and reports when the Location header leaves the host |
| 12 | [Honeypot Log Parser](./12-Honeypot-Log-Parser) | Reads Cowrie SSH honeypot logs and finds brute force, scanners and attackers who logged in, then flags downloads, SSH keys, miners and maps them to MITRE ATT&CK |
| 13 | [Reflected XSS Tester](./13-Reflected-XSS-Tester) | Sends XSS payloads to URL parameters of a local lab app and checks if the value comes back unencoded, and in which context |
| 14 | [Firewall Log Analyzer](./14-Firewall-Log-Analyzer) | Reads iptables/UFW logs and finds port scans, host sweeps, repeated hits on sensitive ports and blocked outbound beaconing, with MITRE ATT&CK IDs |
| 15 | [SQL Injection Tester](./15-SQL-Injection-Tester) | Tests URL parameters for error-based and boolean-based SQL injection against a local lab app and shows the evidence |
| 16 | [Linux Auditd Analyzer](./16-Linux-Auditd-Analyzer) | Reads the Linux audit log and finds reverse shells, encoded commands, programs run from /tmp, changes to passwd and shadow, new accounts and audit tampering, with MITRE ATT&CK IDs |
| 17 | [IDOR Tester](./17-IDOR-Tester) | Walks a range of object IDs with one user's token against a local lab app and reports the ones that return another user's data |
| 18 | [ARP Spoofing Detector](./18-ARP-Spoofing-Detector) | Reads saved tcpdump ARP traffic or an arp -a table and finds ARP spoofing, like a changed gateway MAC, one MAC for many IPs, unsolicited replies and ARP scans (CEH Module 08 Sniffing) |
| 19 | [SIEM Correlation Engine](./19-SIEM-Correlation-Engine) | Reads JSON log events and a rules file and finds attack chains like brute force then successful login, new admin user, download then execute and VPN login then big uploads, with MITRE ATT&CK IDs |
| 20 | [CSRF Token Checker](./20-CSRF-Token-Checker) | Finds POST forms and tests a local lab app to see if the CSRF token is missing, static, or not really checked by the server |
| 21 | [IOC Extractor and Matcher](./21-IOC-Extractor-Matcher) | Reads a threat report, pulls out IPs, domains, URLs, hashes, emails and CVEs (even defanged ones) and matches them with a blocklist |
| 22 | [Login Rate Limit Tester](./22-Login-Rate-Limit-Tester) | Sends a fixed number of wrong logins to a local lab app and checks if the server ever blocks, rate limits or locks the account |
| 23 | [Beaconing Detector](./23-Beaconing-Detector) | Reads proxy logs and finds C2 beaconing by checking for connections to one domain at regular intervals, with MITRE ATT&CK IDs |
| 24 | [Directory Fuzzer](./24-Directory-Fuzzer) | Tries paths from a wordlist on a local lab app and finds hidden files like .env, .git and backups, while filtering out soft 404 pages |
| 25 | [Sigma Rule Tester](./25-Sigma-Rule-Tester) | Runs Sigma detection rules against JSON log events, shows which rules fire with MITRE ATT&CK IDs and checks the rule files for missing fields |
| 26 | [Subdomain Takeover Checker](./26-Subdomain-Takeover-Checker) | Reads saved DNS and HTTP data for subdomains and finds dangling CNAMEs to GitHub Pages, S3, Heroku, Azure and more that anyone could claim |
| 27 | [Kerberoasting Detector](./27-Kerberoasting-Detector) | Reads Windows 4769 events and finds accounts that request many RC4 service tickets in a short time, with MITRE ATT&CK ID |
| 28 | [SSRF Tester](./28-SSRF-Tester) | Sends localhost, cloud metadata, file:// and IP bypass payloads to a URL parameter of a local lab app and checks if the server fetched them |
| 29 | [Vulnerability Risk Prioritizer](./29-Vulnerability-Risk-Prioritizer) | Joins Nmap and scanner results with asset data, EPSS/KEV and IDS alerts, gives each CVE a risk score, P1-P4 priority and fix date, and shows pivot risk |
| 30 | [TLS Certificate Auditor](./30-TLS-Certificate-Auditor) | Reads a saved TLS inventory and finds expired or mismatched certificates, weak keys and signatures, legacy protocols and ciphers, missing HSTS and one certificate shared by many hosts, with score, P1-P4 priority and fix date |
| 31 | [Attack Timeline Builder](./31-Attack-Timeline-Builder) | Joins a saved web log, SSH log and firewall CSV by attacker IP into a kill-chain timeline (recon, exploit, brute force, login, exfiltration), checks the order, scores each IP and maps stages to MITRE ATT&CK |
| 32 | [Network Change Detector](./32-Network-Change-Detector) | Compares two saved network scans and finds rogue devices, newly open risky ports, version downgrades, MAC changes and missing servers, checks them against change tickets and scores each host and the whole network |
| 33 | [Password Spray Correlator](./33-Password-Spray-Correlator) | Joins VPN, M365 and SSH login events to find password spray, distributed low-and-slow spray, brute force, MFA fatigue and impossible travel, groups them by attacker network and lists accounts to reset. |
| 34 | [IAM Policy Risk Auditor](./34-IAM-Policy-Risk-Auditor) | Reads saved AWS IAM policies, finds admin wildcards, privilege escalation paths, missing MFA and risky role trust, and ranks identities by risk. |
| 35 | [Web Server Config Hardening Auditor](./35-Web-Server-Config-Hardening-Auditor) | Reads saved nginx and Apache configs and finds weak TLS and ciphers, missing security headers, directory listing, unprotected status pages and the off-by-slash alias bug, then grades each file with fixes |
| 36 | [Git Secrets History Scanner](./36-Git-Secrets-History-Scanner) | Reads a saved git log -p, finds AWS keys, tokens, private keys, JWTs and database passwords, follows each secret across commits (still in HEAD or only in history), redacts values and ranks them P1-P4 |
| 37 | [Docker Compose Security Auditor](./37-Docker-Compose-Security-Auditor) | Reads saved Dockerfiles and compose files and finds root users, privileged containers, docker.sock mounts, exposed database ports, secrets in ENV and unpinned images, maps them to CIS Docker and MITRE, and grades each file with fixes |
| 38 | [S3 Bucket Exposure Auditor](./38-S3-Bucket-Exposure-Auditor) | Reads saved S3 bucket ACLs, policies and Block Public Access settings, works out which buckets are really public or open to unknown accounts, weights by data classification, maps to CIS AWS and MITRE T1530, and grades each bucket with fixes |
| 39 | [Terraform Security Auditor](./39-Terraform-Security-Auditor) | Reads saved Terraform files, finds open admin ports, public S3 and RDS, unencrypted storage, IAM star policies, hardcoded secrets and weak IMDS, and scores internet-reachable instances higher |

Satish R - https://www.linkedin.com/in/cybersatish
