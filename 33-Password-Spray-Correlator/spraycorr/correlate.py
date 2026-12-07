"""Group findings into incidents: IP based findings by attacker network, user based ones by network of the IP when known."""
import ipaddress

COMPROMISE = ("compromise", "fatigue", "travel")
ORDER = ["spray", "distributed", "brute", "fatigue", "compromise", "legacy", "travel"]


def key_for(f, cfg):
    if f["type"] == "travel":
        return "user:" + f["users"][0]
    ip = f["ips"][0]
    return str(ipaddress.ip_network("%s/%d" % (ip, cfg["cluster_prefix"]), strict=False))


def build(findings, cfg, geo):
    groups = {}
    for x in findings:
        if x["type"] != "travel":
            groups.setdefault(key_for(x, cfg), []).append(x)
    owner = {}
    for k, fs in groups.items():
        for x in fs:
            if x["type"] in ("compromise", "fatigue"):
                owner[x["users"][0]] = k
    for x in findings:   # an impossible-travel login for an account already hit by an attacker network joins that incident
        if x["type"] == "travel":
            groups.setdefault(owner.get(x["users"][0], key_for(x, cfg)), []).append(x)
    for fs in groups.values():
        fs.sort(key=lambda x: x["_t"])
    incs = []
    for key, fs in groups.items():
        types = [t for t in ORDER if any(x["type"] == t for x in fs)]
        pts = cfg["points"]
        score = min(100, sum(pts[t] for t in types) + 5 * min(6, len({u for x in fs for u in x["users"]})) // 2)
        reset = sorted({u for x in fs if x["type"] in COMPROMISE for u in x["users"]})
        if reset:
            sev = "critical"
            verdict = "Accounts compromised - reset %s, revoke sessions and tokens" % ", ".join(reset)
            score = max(score, 85)
        elif "spray" in types or "distributed" in types:
            sev, verdict = "high", "Password spray in progress, no success seen - block and watch for late logins"
        else:
            sev, verdict = "medium", "Brute force against one account, no success seen"
        ips = sorted({ip for x in fs for ip in x["ips"]})
        geos = sorted({"%s %s" % (g["country"], g["asn"]) for g in (geo.lookup(i) for i in ips) if g})
        techniques = sorted({cfg["mitre"][t] for t in types})
        victims = sorted({u for x in fs if x["type"] in ("spray", "distributed", "brute") for u in x["users"]})
        incs.append({"id": "", "actor": key, "severity": sev, "score": score, "verdict": verdict, "stages": types, "ips": ips, "geo": geos,
                     "victims_tried": len(victims), "accounts_to_reset": reset, "mitre": techniques,
                     "findings": [{k: v for k, v in x.items() if k != "_t"} for x in fs]})
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs
