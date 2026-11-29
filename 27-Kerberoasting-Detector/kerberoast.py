#!/usr/bin/env python3
"""Find possible Kerberoasting in Windows event 4769 (Kerberos service ticket requests)."""
import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta

RC4 = "0x17"
TIME_FMT = "%Y-%m-%dT%H:%M:%S"


def load_events(path):
    """Read one JSON event per line. Bad lines are skipped."""
    events = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def is_candidate(e):
    """4769, success, RC4 ticket, for a normal service account (not krbtgt or a computer)."""
    if str(e.get("EventID")) != "4769":
        return False
    if e.get("Status", "0x0") != "0x0":
        return False
    if str(e.get("TicketEncryptionType", "")).lower() != RC4:
        return False
    svc = e.get("ServiceName", "")
    if svc.lower() == "krbtgt" or svc.endswith("$"):
        return False
    return True


def parse_time(e):
    return datetime.strptime(e["TimeCreated"][:19], TIME_FMT)


def find_kerberoasting(events, min_spns=5, window=10):
    """Group RC4 requests by account and source IP. Flag many different SPNs in a short window."""
    groups = defaultdict(list)
    for e in events:
        if is_candidate(e):
            groups[(e.get("TargetUserName", "?"), e.get("IpAddress", "?"))].append(e)

    alerts = []
    span = timedelta(minutes=window)
    for (user, ip), evs in groups.items():
        evs.sort(key=parse_time)
        best = set()
        best_start = None
        for i, first in enumerate(evs):
            t0 = parse_time(first)
            spns = {x["ServiceName"] for x in evs[i:] if parse_time(x) - t0 <= span}
            if len(spns) > len(best):
                best, best_start = spns, t0
        if len(best) >= min_spns:
            severity = "HIGH"
        elif len(best) >= 2:
            severity = "MEDIUM"
        else:
            continue
        alerts.append({
            "user": user,
            "ip": ip,
            "severity": severity,
            "spn_count": len(best),
            "start": best_start.strftime(TIME_FMT),
            "services": sorted(best),
        })
    alerts.sort(key=lambda a: (-a["spn_count"], a["user"]))
    return alerts


def main():
    p = argparse.ArgumentParser(description="Detect Kerberoasting in 4769 events")
    p.add_argument("log", help="JSON lines file with 4769 events")
    p.add_argument("--min-spns", type=int, default=5, help="different services for HIGH (default 5)")
    p.add_argument("--window", type=int, default=10, help="window in minutes (default 10)")
    p.add_argument("--json", action="store_true", help="JSON output")
    args = p.parse_args()

    try:
        events = load_events(args.log)
    except OSError as err:
        print(f"Cannot read file: {err}", file=sys.stderr)
        return 2
    alerts = find_kerberoasting(events, args.min_spns, args.window)

    if args.json:
        print(json.dumps(alerts, indent=2))
    elif not alerts:
        print(f"[+] No Kerberoasting found in {len(events)} event(s)")
    else:
        print(f"[!] {len(alerts)} possible Kerberoasting source(s) in {len(events)} event(s)\n")
        for a in alerts:
            print(f"  {a['severity']:<7} {a['user']:<12} from {a['ip']:<12} "
                  f"{a['spn_count']} RC4 service(s) from {a['start']}")
            for s in a["services"]:
                print(f"            - {s}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
