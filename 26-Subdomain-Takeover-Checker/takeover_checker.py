#!/usr/bin/env python3
"""Subdomain takeover checker.

Reads saved DNS + HTTP data for subdomains (JSON lines) and finds
dangling records that point to a cloud service nobody owns anymore.
It does not make any network request. Only use it on data from
domains you own or have permission to test.
"""
import argparse
import json
import sys

# Each service: CNAME suffixes, text the unclaimed page shows, risk note
FINGERPRINTS = [
    {"service": "GitHub Pages", "cname": [".github.io"],
     "body": ["There isn't a GitHub Pages site here"], "nxdomain_ok": False},
    {"service": "AWS S3", "cname": [".s3.amazonaws.com", ".s3-website"],
     "body": ["NoSuchBucket", "The specified bucket does not exist"], "nxdomain_ok": False},
    {"service": "Heroku", "cname": [".herokuapp.com", ".herokudns.com"],
     "body": ["No such app", "no-such-app"], "nxdomain_ok": False},
    {"service": "Azure Web Apps", "cname": [".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net"],
     "body": [], "nxdomain_ok": True},
    {"service": "Shopify", "cname": [".myshopify.com"],
     "body": ["Sorry, this shop is currently unavailable"], "nxdomain_ok": False},
    {"service": "Fastly", "cname": [".fastly.net"],
     "body": ["Fastly error: unknown domain"], "nxdomain_ok": False},
    {"service": "Surge.sh", "cname": [".surge.sh"],
     "body": ["project not found"], "nxdomain_ok": False},
]


def load_records(path):
    records = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                print("Skipping bad JSON on line %d" % n, file=sys.stderr)
    return records


def find_service(cname):
    cname = (cname or "").lower().rstrip(".")
    for fp in FINGERPRINTS:
        for suffix in fp["cname"]:
            if cname.endswith(suffix) or suffix in cname:
                return fp
    return None


def check_record(rec):
    """Returns a finding dict or None."""
    name = rec.get("name", "")
    cname = rec.get("cname")
    if not cname:
        return None
    fp = find_service(cname)
    status = rec.get("status")
    body = rec.get("body", "") or ""
    target_resolves = rec.get("cname_resolves", True)

    if fp is None:
        # Unknown service, but the target does not exist at all
        if target_resolves is False:
            return {"name": name, "cname": cname, "service": "unknown",
                    "risk": "medium",
                    "reason": "CNAME target does not resolve (NXDOMAIN). Check who owns it."}
        return None

    for text in fp["body"]:
        if text.lower() in body.lower():
            return {"name": name, "cname": cname, "service": fp["service"],
                    "risk": "high",
                    "reason": "Page says '%s'. Resource is unclaimed." % text}
    if target_resolves is False and fp["nxdomain_ok"]:
        return {"name": name, "cname": cname, "service": fp["service"],
                "risk": "high",
                "reason": "CNAME target gives NXDOMAIN. Anyone can register this name."}
    if target_resolves is False:
        return {"name": name, "cname": cname, "service": fp["service"],
                "risk": "medium",
                "reason": "CNAME target does not resolve. Verify manually."}
    if status in (404, 410) and not body:
        return {"name": name, "cname": cname, "service": fp["service"],
                "risk": "low",
                "reason": "Service returns %s with an empty page. Worth a manual look." % status}
    return None


def scan(records):
    findings = []
    for rec in records:
        f = check_record(rec)
        if f:
            findings.append(f)
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda x: (order[x["risk"]], x["name"]))
    return findings


def main():
    p = argparse.ArgumentParser(description="Find subdomain takeover candidates in saved DNS/HTTP data")
    p.add_argument("input", help="JSON lines file, one subdomain per line")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args()

    records = load_records(args.input)
    findings = scan(records)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print("[%-6s] %-26s -> %-34s (%s)" % (f["risk"].upper(), f["name"], f["cname"], f["service"]))
            print("         %s" % f["reason"])
        print("\nChecked %d subdomains, found %d candidates." % (len(records), len(findings)))
    return 1 if any(f["risk"] == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
