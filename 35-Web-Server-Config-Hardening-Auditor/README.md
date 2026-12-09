# 35 - Web Server Config Hardening Auditor

Most web server problems are not zero-days, they are config mistakes. This tool reads saved nginx and Apache config files, parses the directives with their block context and line numbers, and reports weak TLS, weak ciphers, missing security headers, directory listing, exposed status pages, the nginx off-by-slash `alias` bug and more. Each file gets a risk score and grade, and every finding has a CWE, OWASP A05:2021 mapping and a fix.

It reads files only. Nothing is scanned or contacted. Samples are fake lab configs (`*.lab.example`). Lab use only (permission ke bina use mat karo).

## What it finds

- WS-001 version leaks (`server_tokens`, `ServerTokens`, `ServerSignature`).
- WS-002 / WS-003 weak TLS protocols and ciphers. Understands Apache `-TLSv1` style and ignores `!RC4` (disabled cipher).
- WS-004 missing HSTS (only when TLS is configured), X-Content-Type-Options, X-Frame-Options, CSP.
- WS-005 directory listing (`autoindex on`, `Options Indexes`).
- WS-006 `location /static` + `alias /path/;` without matching slash (path traversal, CWE-22).
- WS-007 proxy passes client-controlled `$http_host`.
- WS-008 TRACE enabled. WS-009 status pages (`/nginx_status`, `/server-status`) with no allow/deny/Require.
- WS-010 no upload limit / `AllowOverride All`. WS-011 port 80 serving content instead of redirecting to HTTPS.

## Architecture

`webaudit/parser.py` (nginx brace parser, Apache section parser, auto-detect) -> `rules.py` (11 rules) -> `scoring.py` (risk 0-100, grade A-F) -> `report.py` (JSON + HTML), `cli.py`, `config.yaml` (weak lists, required headers, points).

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/35-Web-Server-Config-Hardening-Auditor
pip install -r requirements.txt
python -m webaudit samples -o output        # a folder of *.conf or single files
python -m pytest -q
```

Exit code 1 when any high or critical finding exists, 2 when no files found.

## Output on the samples

```
apache_bad.conf    apache risk=100 grade=F findings=12
    [high  ] WS-002 line 8   Weak TLS protocols enabled: SSLv3, TLSv1, TLSv1.1
    [high  ] WS-003 line 9   Weak ciphers allowed: RC4
    [high  ] WS-009 line 17  Sensitive path /server-status has no access control
    [medium] WS-004 line -   Missing security header Strict-Transport-Security
    [medium] WS-004 line -   Missing security header X-Content-Type-Options
    [medium] WS-004 line -   Missing security header X-Frame-Options
    [medium] WS-008 line 3   HTTP TRACE enabled
    [medium] WS-005 line 12  Directory listing on
    [low   ] WS-004 line -   Missing security header Content-Security-Policy
    [low   ] WS-001 line 1   Server version is shown
    [low   ] WS-001 line 2   Server signature on error pages
    [low   ] WS-010 line 13  AllowOverride All lets .htaccess change security settings
apache_good.conf   apache risk=  0 grade=A findings=0
nginx_bad.conf     nginx  risk=100 grade=F findings=13
    [high  ] WS-002 line 8   Weak TLS protocols enabled: TLSv1, TLSv1.1
    [high  ] WS-003 line 9   Weak ciphers allowed: RC4, 3DES
    [high  ] WS-006 line 13  location '/static' without trailing slash + alias (off-by-slash path traversal)
    [high  ] WS-009 line 19  Sensitive path /nginx_status has no access control
    [medium] WS-004 line -   Missing security header Strict-Transport-Security
    [medium] WS-004 line -   Missing security header X-Content-Type-Options
    [medium] WS-004 line -   Missing security header X-Frame-Options
    [medium] WS-011 line 3   Port 80 serves content instead of redirecting to HTTPS
    [medium] WS-010 line 11  No upload size limit
    [medium] WS-005 line 16  Directory listing on
    [medium] WS-007 line 23  Backend gets the client-controlled Host header
    [low   ] WS-001 line -   Server version is shown
    [low   ] WS-004 line -   Missing security header Content-Security-Policy
nginx_good.conf    nginx  risk=  0 grade=A findings=0
```

The two `*_good.conf` files are controls and must stay clean (grade A, no findings).

## Limitations

Simplified parser: no `include`, no `if` logic, no variables. Does not know your distro defaults, so "not set" is reported as a note. Weak lists are lab sample values, not a compliance standard.

## Tests

11 tests: parser context and line numbers, off-by-slash alias with and without slash, TLS lists incl. Apache minus syntax, negated ciphers, guarded status page, HSTS only with TLS, listing/TRACE/AllowOverride, grades, samples end to end, no-file exit code.

---
Satish R - https://www.linkedin.com/in/cybersatish
