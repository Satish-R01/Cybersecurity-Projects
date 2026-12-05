"""Parsers for three saved log types. Each returns events: dict(t, ts, ip, source, kind, ...)."""
import csv
import re
from datetime import datetime, timezone

ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+) "[^"]*" "([^"]*)"')
AUTH = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) \S+ sshd\[\d+\]: (Failed|Accepted) password for (?:invalid user )?(\S+) from (\S+)')


def _t(s, fmt):
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp() if "%z" not in fmt else datetime.strptime(s, fmt).timestamp()


def parse_access(path):
    ev, bad = [], 0
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        m = ACCESS.match(line)
        if not m:
            bad += 1
            continue
        ip, ts, method, url, status, size, ua = m.groups()
        t = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        ev.append({"t": t, "ts": datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "ip": ip,
                   "source": "web", "method": method, "url": url, "status": int(status), "bytes": int(size), "ua": ua})
    return ev, bad


def parse_auth(path):
    ev, bad = [], 0
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        m = AUTH.match(line)
        if not m:
            bad += 1
            continue
        ts, res, user, ip = m.groups()
        ev.append({"t": _t(ts, "%Y-%m-%dT%H:%M:%SZ"), "ts": ts, "ip": ip, "source": "ssh", "ok": res == "Accepted", "user": user})
    return ev, bad


def parse_firewall(path):
    ev, bad = [], 0
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            try:
                ev.append({"t": _t(r["ts"], "%Y-%m-%dT%H:%M:%SZ"), "ts": r["ts"], "ip": r["src"], "source": "fw", "dst": r["dst"],
                           "dport": int(r["dport"]), "action": r["action"], "bytes": int(r["bytes"]), "direction": r["direction"]})
            except (KeyError, ValueError):
                bad += 1
    return ev, bad
