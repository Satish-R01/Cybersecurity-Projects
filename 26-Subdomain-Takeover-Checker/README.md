# Subdomain Takeover Checker

Python script that reads saved DNS and HTTP data for subdomains and finds ones that can be taken over. A takeover happens when a subdomain has a CNAME to a cloud service (GitHub Pages, S3, Heroku, Azure) but the account or bucket behind it was deleted. Anyone can then claim that name and serve content on the company's domain. I made it while learning web application penetration testing, because this is a common bug bounty finding.

The script does not send any network request. It works on a JSON lines file, so you can collect the data with your own tools (for example dig and curl) on domains you are allowed to test.

OWASP: this covers A05:2021 Security Misconfiguration and OWASP WSTG-CONF-10 (Test for Subdomain Takeover).

## What it does
- Reads one subdomain per line with its CNAME, whether the CNAME target resolves, the HTTP status and the page body
- Matches the CNAME against known services (GitHub Pages, AWS S3, Heroku, Azure, Shopify, Fastly, Surge)
- Checks the page for the "unclaimed" message of that service, like NoSuchBucket
- Flags Azure style targets that give NXDOMAIN, because anyone can register that name
- Flags unknown CNAME targets that do not resolve as medium
- Sorts findings by risk (high, medium, low), exit code is 1 when a high one is found, `--json` gives JSON output
- Only uses the Python standard library

## How to run
```
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/26-Subdomain-Takeover-Checker

python3 takeover_checker.py samples/subdomains.jsonl
python3 takeover_checker.py samples/subdomains.jsonl --json
```

Each line of the input looks like this:
```
{"name": "blog.example-corp.test", "cname": "examplecorp.github.io", "cname_resolves": true, "status": 404, "body": "There isn't a GitHub Pages site here."}
```

## Example
```
$ python3 takeover_checker.py samples/subdomains.jsonl
[HIGH  ] app.example-corp.test       -> examplecorp-app.azurewebsites.net  (Azure Web Apps)
         CNAME target gives NXDOMAIN. Anyone can register this name.
[HIGH  ] assets.example-corp.test    -> example-assets.s3.amazonaws.com    (AWS S3)
         Page says 'NoSuchBucket'. Resource is unclaimed.
...
Checked 10 subdomains, found 6 candidates.
```

## Please read
Use this only on domains you own or have written permission to test. The sample data uses a made-up domain. Finding a candidate is not the same as a confirmed takeover. Never claim a resource on a real company's domain unless the program rules allow it.

## What I'd check in a pentest
- Confirm the finding by hand with dig and curl before reporting it
- Read the program rules, some programs want only a proof file on the subdomain
- Look at old DNS records after a service is cancelled, that is when they get left behind
- The fix is to delete the DNS record when the service is removed, or claim the resource again

## Limitations
- The fingerprint list is small and services change their error pages over time
- It does not do the DNS or HTTP lookups itself
- Some services (like Fastly) need a manual check before it is a real takeover
- A false positive is possible when a page copies the same text

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
