"""Five detections plus the follow-up success checks. A finding is a dict with type, ips, users, time, message."""
import ipaddress
import math
from datetime import timedelta


def f(kind, t, msg, ips, users, **x):
    d = {"type": kind, "time": t.isoformat(), "message": msg, "ips": sorted(set(ips)), "users": sorted(set(users)), "_t": t}
    d.update(x)
    return d


def spray(events, cfg):
    win = timedelta(minutes=cfg["window_minutes"])
    by = {}
    for e in events:
        if e["result"] == "fail":
            by.setdefault(e["ip"], []).append(e)
    for ip, fs in by.items():
        best = None
        for i, a in enumerate(fs):
            w = [x for x in fs[i:] if x["_t"] - a["_t"] <= win]
            users = {x["user"] for x in w}
            per = max(sum(1 for x in w if x["user"] == u) for u in users)
            if len(users) >= cfg["spray_min_users"] and per <= cfg["spray_max_per_user"]:
                if best is None or len(users) > len(best[0]):
                    best = (users, per, w)
        if best:
            users, per, w = best
            yield f("spray", w[-1]["_t"], "%s failed against %d different users, at most %d tries each (%d attempts)" % (ip, len(users), per, len(w)),
                    [ip], users, source=w[0]["source"])


def distributed(events, cfg):
    groups = {}
    for e in events:
        if e["result"] != "fail":
            continue
        net = str(ipaddress.ip_network("%s/%d" % (e["ip"], cfg["cluster_prefix"]), strict=False))
        groups.setdefault((net, e["user_agent"]), []).append(e)
    for (net, ua), fs in groups.items():
        ips = {x["ip"] for x in fs}
        users = {x["user"] for x in fs}
        if len(ips) >= cfg["cluster_min_ips"] and len(users) >= cfg["cluster_min_users"]:
            yield f("distributed", fs[-1]["_t"], "%d IPs in %s with the same client '%s' failed against %d users (%d attempts, %.1f per IP)" % (
                len(ips), net, ua, len(users), len(fs), len(fs) / len(ips)), ips, users, network=net)


def brute(events, cfg):
    c = {}
    for e in events:
        if e["result"] == "fail":
            c.setdefault((e["ip"], e["user"]), []).append(e)
    for (ip, u), fs in c.items():
        if len(fs) >= cfg["brute_min_fails"]:
            yield f("brute", fs[-1]["_t"], "%d failures for %s from %s on %s" % (len(fs), u, ip, fs[0]["source"]), [ip], [u])


def fatigue(events, cfg):
    by = {}
    for e in events:
        by.setdefault(e["user"], []).append(e)
    win = timedelta(minutes=cfg["window_minutes"])
    for u, es in by.items():
        for i, e in enumerate(es):
            if e["result"] != "mfa_approved":
                continue
            denies = [x for x in es[:i] if x["result"] == "mfa_denied" and e["_t"] - x["_t"] <= win]
            if len(denies) >= cfg["mfa_deny_threshold"]:
                yield f("fatigue", e["_t"], "%d denied MFA pushes for %s, then one approved (from %s)" % (len(denies), u, e["ip"]),
                        [e["ip"]], [u], approved=True)


def haversine(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))


def travel(events, cfg, geo):
    last = {}
    for e in events:
        if e["result"] != "success":
            continue
        g = geo.lookup(e["ip"])
        if not g:
            continue
        p = last.get(e["user"])
        last[e["user"]] = (e, g)
        if not p or p[1]["country"] == g["country"]:
            continue
        hours = max((e["_t"] - p[0]["_t"]).total_seconds() / 3600, 1 / 60)
        dist = haversine(p[1], g)
        speed = dist / hours
        if speed > cfg["max_speed_kmh"]:
            yield f("travel", e["_t"], "%s logged in from %s then %s %d min later (%d km, %d km/h)" % (
                e["user"], p[1]["country"], g["country"], round(hours * 60), dist, speed), [p[0]["ip"], e["ip"]], [e["user"]])


def follow_ups(events, attackers, cfg):
    """Success and legacy-protocol logins from IPs that sprayed, brute-forced or joined a distributed campaign."""
    seen = set()
    for e in events:
        if e["ip"] in attackers and e["result"] == "success":
            if (e["user"], "ok") not in seen:
                seen.add((e["user"], "ok"))
                yield f("compromise", e["_t"], "%s logged in successfully from attacker IP %s" % (e["user"], e["ip"]), [e["ip"]], [e["user"]])
            if e["protocol"] in cfg["legacy_protocols"]:
                yield f("legacy", e["_t"], "%s used legacy protocol %s from %s (no MFA)" % (e["user"], e["protocol"], e["ip"]), [e["ip"]], [e["user"]])


def run_all(events, cfg, geo):
    out = list(spray(events, cfg)) + list(distributed(events, cfg)) + list(brute(events, cfg))
    attackers = {ip for x in out for ip in x["ips"]}
    out += list(fatigue(events, cfg)) + list(travel(events, cfg, geo)) + list(follow_ups(events, attackers, cfg))
    out.sort(key=lambda x: x["_t"])
    return out
