# 30 - TLS Certificate Auditor

Expired certificates, wrong hostnames and old TLS versions cause outages and let attackers read traffic. This tool reads a saved TLS inventory (JSON, one record per host and port) and audits it: certificate problems, protocol and cipher problems, and one certificate shared across many hosts. Each endpoint gets a score, a grade, a P1-P4 priority and a fix-by date.

It reads a file only and never connects to any host. The sample inventory is made up (`*.lab.example`).

## What it checks

- Expiry: expired, or expiring within 30 days. Validity longer than 398 days.
- Hostname: the host must match a SAN. A wildcard covers exactly one label, so `deep.a1.lab.example` is not covered by `*.lab.example`.
- Self-signed certificates, incomplete chain.
- Weak RSA key (under 2048 bits) and weak signature (SHA-1, MD5).
- Legacy protocols (SSLv3, TLS 1.0, 1.1), no TLS 1.2/1.3 at all, weak ciphers (RC4, 3DES, NULL, EXPORT).
- HSTS missing on 443/8443.
- Correlation: the same certificate fingerprint on 4 or more hosts is reported as a big blast radius.
- Every rule has a CWE and a standard reference (NIST SP 800-52r2, PCI DSS 4.2.1, CA/B Forum). Score 0-100, grade A-F, priority P1-P4 (a critical finding is at least P2), fix-by date from severity.
- Output: terminal, JSON and HTML. Exit code 1 when P1 or P2 exists.

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/30-TLS-Certificate-Auditor
pip install -r requirements.txt
python -m tlsaudit samples/tls_inventory.json -o output
python -m tlsaudit samples/tls_inventory.json --as-of 2027-01-15   # re-run for another date
```

## Output on the sample

```
As of 2026-12-04: 14 endpoints, 13 with findings
P1 F 100  old-intranet.lab.example:8443 fix by 2026-12-06  no_modern, weak_key, weak_sig, legacy_proto, weak_cipher, no_hsts
P2 D  44  legacy-erp.lab.example:443 fix by 2026-12-11  legacy_proto, weak_cipher, chain
P2 D  38  deep.a1.lab.example:443    fix by 2026-12-06  hostname, shared_cert
P2 C  33  vpn.lab.example:443        fix by 2026-12-06  hostname, long_validity
P2 C  30  shop.lab.example:443       fix by 2026-12-06  expired
P3 C  21  build.lab.example:8443     fix by 2026-12-11  self_signed, no_hsts
P4 B  14  blog.lab.example:443       fix by 2027-01-03  expiring, long_validity, no_hsts
P4 B   8  api.lab.example:443        fix by 2027-01-03  expiring
P4 B   8  a1.lab.example:443         fix by 2027-01-03  shared_cert
P4 B   8  a2.lab.example:443         fix by 2027-01-03  shared_cert
P4 B   8  a3.lab.example:443         fix by 2027-01-03  shared_cert
P4 B   8  a4.lab.example:443         fix by 2027-01-03  shared_cert
P4 B   8  a5.lab.example:443         fix by 2027-01-03  shared_cert
```

`shop.lab.example` expired four days before the as-of date, so it is P2 even with a low score. `old-intranet` is the worst: SSLv3/TLS 1.0 only, 1024-bit key, SHA-1 and RC4.

## Files

- `tlsaudit/checks.py`: all rules and the wildcard matcher.
- `tlsaudit/scoring.py`: score, grade, priority, fix-by date.
- `tlsaudit/report.py`: JSON and HTML.
- `tlsaudit/cli.py`: command line.
- `config.yaml`: thresholds, weights, rule text and mapping.

## Limitations

- Needs an inventory from a scan tool (openssl, sslyze, nmap ssl-enum-ciphers converted to JSON). It does not scan.
- No revocation (OCSP/CRL) or Certificate Transparency checks yet.

## Tests

```bash
python -m pytest -q
```
11 tests: each rule, wildcard matching, shared certificates, priority rules, end to end on the sample, CLI.

Use only on inventories of systems you own or have permission to assess.

---
Satish R - https://www.linkedin.com/in/cybersatish
