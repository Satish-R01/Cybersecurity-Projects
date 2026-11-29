#!/usr/bin/env python3
"""SSRF tester.

Sends internal addresses (localhost, cloud metadata, file://, private IPs)
in a URL parameter and checks if the server fetched them and showed the
result. It also tries IP tricks like 127.1 and decimal IPs to get past weak
blocklists. Only use it on targets you own or have permission to test.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
MAX_PAYLOADS = 200

# text that only shows up if the server really fetched the internal thing
SIGNATURES = {
    "loopback": ["Internal Admin Panel"],
    "bypass": ["Internal Admin Panel"],
    "metadata": ["ami-id", "AccessKeyId", "computeMetadata"],
    "file": ["root:x:0:0"],
    "port": ["SSH-2.0"],
}
# error text that leaks when the server tried to connect somewhere
ERROR_HINTS = ("connection refused", "connection timed out", "timed out",
               "no route to host", "could not resolve")

RISK = {"loopback": "high", "bypass": "high", "metadata": "high", "file": "high",
        "port": "medium", "private": "info"}


def load_payloads(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("|", 2)
            if len(parts) != 3:
                continue
            out.append({"category": parts[0], "label": parts[1], "payload": parts[2]})
    return out


def fetch(url, timeout=5):
    """GET without a proxy. Returns (status, body text)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "ssrf-tester/1.0"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(100000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(100000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return 0, ""


def build_url(target, param, payload):
    sep = "&" if "?" in target else "?"
    return "%s%s%s=%s" % (target, sep, param, quote(payload, safe=""))


def judge(item, status, body, baseline_body):
    """Return (risk, evidence) for one payload, or None when nothing was found."""
    cat = item["category"]
    for sig in SIGNATURES.get(cat, []):
        # the same text in the baseline answer would not prove anything
        if sig in body and sig not in baseline_body:
            return RISK.get(cat, "info"), sig
    low = body.lower()
    for hint in ERROR_HINTS:
        if hint in low and hint not in baseline_body.lower():
            return "info", "error leak: " + hint
    return None


def snippet(body, n=60):
    return " ".join(body.split())[:n]


def run(target, param, payloads, delay=0.0, fetcher=fetch):
    base_item = next((p for p in payloads if p["category"] == "baseline"), None)
    if base_item is None:
        base_item = {"category": "baseline", "label": "outside host",
                     "payload": "http://93.184.216.34/"}
    status, baseline_body = fetcher(build_url(target, param, base_item["payload"]))
    if status == 0:
        raise RuntimeError("could not reach %s" % target)
    findings, blocked, tried = [], 0, 0
    for item in payloads:
        if item["category"] == "baseline":
            continue
        tried += 1
        status, body = fetcher(build_url(target, param, item["payload"]))
        if status == 403:
            blocked += 1
        else:
            res = judge(item, status, body, baseline_body)
            if res:
                findings.append({"category": item["category"], "label": item["label"],
                                 "payload": item["payload"], "status": status,
                                 "risk": res[0], "evidence": res[1],
                                 "response": snippet(body)})
        if delay:
            time.sleep(delay)
    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda f: order[f["risk"]])
    return {"target": target, "param": param, "tried": tried, "blocked": blocked,
            "baseline_status": status, "findings": findings}


def check_target(url, allow):
    host = urlparse(url).hostname
    if host not in LOCAL_HOSTS and not allow:
        sys.exit("Refusing to test %s. Use --i-have-permission only if you are allowed to test it." % host)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SSRF tester")
    ap.add_argument("url", help="endpoint, for example http://127.0.0.1:8000/fetch")
    ap.add_argument("--param", default="url", help="name of the parameter that takes a URL")
    ap.add_argument("--payloads", default="samples/payloads.txt")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--i-have-permission", action="store_true")
    a = ap.parse_args(argv)
    check_target(a.url, a.i_have_permission)
    payloads = load_payloads(a.payloads)
    if len(payloads) > MAX_PAYLOADS:
        sys.exit("Too many payloads (%d). Keep it at %d or less." % (len(payloads), MAX_PAYLOADS))
    try:
        rep = run(a.url, a.param, payloads, a.delay)
    except RuntimeError as e:
        sys.exit(str(e))
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        for f in rep["findings"]:
            print("[%-6s] %-9s %-26s %s" % (f["risk"].upper(), f["category"], f["label"], f["evidence"]))
        print("\nTried %d payloads, %d blocked by the server, %d findings."
              % (rep["tried"], rep["blocked"], len(rep["findings"])))
        if not rep["findings"]:
            print("No SSRF found with these payloads. That does not prove the app is safe.")
    return 1 if any(f["risk"] == "high" for f in rep["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
