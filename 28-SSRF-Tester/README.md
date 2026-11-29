# SSRF Tester

Python script that sends internal addresses to a URL parameter and checks if the server fetched them. Many apps have a "preview this link" or "import from URL" feature. If the server fetches whatever it is given, an attacker can make it read things that only the server can reach, like an admin panel on localhost or the cloud metadata service. I made it while learning web application penetration testing, because SSRF is a common high severity bug bounty finding.

It also tries other ways to write the same address (127.1, a decimal IP, hex, octal, IPv6, a DNS name that points to 127.0.0.1, FILE:// in capital letters). A blocklist that only looks for the words "localhost" or "127.0.0.1" misses all of them. A small lab app with three endpoints is included so you can practice on your own machine.

OWASP: this covers A10:2021 Server-Side Request Forgery and OWASP WSTG-INPV-19 (Testing for Server-Side Request Forgery).

## What it does
- Takes an endpoint and the name of the parameter that holds a URL
- Reads payloads from a file in the format `category|label|payload`
- Sends a harmless outside URL first and remembers the answer as a baseline
- Looks for text that only appears if the internal thing was really fetched, like "ami-id", "AccessKeyId" or "root:x:0:0"
- Ignores text that was already in the baseline answer, so it does not report by mistake
- Reports "error leak" when the answer says "connection refused" or "timed out", because that shows the server tried to connect
- Counts payloads that the server blocked with a 403
- Risk: high (admin panel, metadata, file read), medium (open port banner), info (error leak only)
- Refuses to test anything that is not localhost unless you pass `--i-have-permission`
- Exit code is 1 when a high risk finding exists, `--json` gives JSON output
- Only uses the Python standard library

## How to run
```
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/28-SSRF-Tester

python3 lab_app.py 8000 &
python3 ssrf_tester.py http://127.0.0.1:8000/fetch --param url
python3 ssrf_tester.py http://127.0.0.1:8000/fetch2 --param url
python3 ssrf_tester.py http://127.0.0.1:8000/fetch3 --param url
```

`samples/targets.txt` has the same commands. The lab app has three endpoints:
- /fetch has no checks at all
- /fetch2 has a weak blocklist (it blocks the words localhost, 127.0.0.1, 169.254.169.254 and file://)
- /fetch3 resolves the host first and checks the real IP, so it is the fixed version

The lab app never makes a real network request. The admin panel, metadata, /etc/passwd and open ports are pretend answers made inside the app.

## Example
```
$ python3 ssrf_tester.py http://127.0.0.1:8000/fetch2 --param url
[HIGH  ] loopback  ipv6 loopback              Internal Admin Panel
[HIGH  ] bypass    short ip 127.1             Internal Admin Panel
[HIGH  ] bypass    decimal ip                 Internal Admin Panel
[HIGH  ] bypass    hex ip                     Internal Admin Panel
[HIGH  ] bypass    octal ip                   Internal Admin Panel
[HIGH  ] bypass    0.0.0.0                    Internal Admin Panel
[HIGH  ] bypass    dns name for 127.0.0.1     Internal Admin Panel
[HIGH  ] bypass    userinfo trick             Internal Admin Panel
[HIGH  ] metadata  aws metadata decimal       ami-id
[HIGH  ] file      file passwd upper case     root:x:0:0
[INFO  ] private   internal 10.0.0.5          error leak: connection timed out
[INFO  ] private   internal 192.168.1.1       error leak: connection timed out

Tried 20 payloads, 7 blocked by the server, 12 findings.
```

The plain words (localhost, 127.0.0.1, aws metadata) were blocked, but the same address written as 127.1 or 2852039166 got through. On /fetch3 all 20 payloads are blocked and there are no findings.

## Please read
Use this only on targets you own or have written permission to test. The lab app listens on 127.0.0.1 only. Do not expose it to a network. Never send metadata or internal payloads to a bug bounty target unless the program rules allow it. Some programs only want a proof with a harmless callback.

## What I'd check in a pentest
- Look for parameters named url, link, image, webhook, callback, redirect, feed or import
- Cloud metadata (169.254.169.254) is the big one, credentials there can mean a full account takeover
- AWS IMDSv2 and GCP need a special header, so a simple GET may not work there even when SSRF exists
- If the answer is not shown (blind SSRF), use a callback server you control and watch for the request
- Also try redirects: an allowed URL that redirects to an internal address
- The fix is an allowlist of hosts, resolving the host and checking the real IP, no redirects, and only http and https

## Limitations
- It only tests GET parameters, not POST bodies or JSON fields
- It cannot find blind SSRF, it needs the fetched content or an error to show in the answer
- It does not test DNS rebinding or redirect based bypasses
- The signatures are for the lab app and common AWS and Linux files, other targets may need different ones
- It sends one request at a time

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
