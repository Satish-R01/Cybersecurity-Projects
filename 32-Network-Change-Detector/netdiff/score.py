def score_hosts(findings, cfg):
    pts = cfg["severity_points"]
    mult = cfg.get("critical_host_multiplier", 1.5)
    per = {}
    for f in findings:
        per.setdefault(f["host"], []).append(f)
    hosts = []
    for ip, fs in per.items():
        s = sum(pts[f["severity"]] for f in fs)
        if ip in cfg["critical_hosts"]:
            s = int(s * mult)
        s = min(100, s)
        hosts.append({"host": ip, "score": s, "level": level(s, cfg), "critical_asset": ip in cfg["critical_hosts"], "findings": fs})
    hosts.sort(key=lambda h: (-h["score"], h["host"]))
    return hosts


def level(s, cfg):
    t = cfg["drift_levels"]
    return "critical" if s >= 75 else "high" if s >= t["high"] else "medium" if s >= t["medium"] else "low"


def drift(hosts, total_hosts):
    """Network drift score 0-100: how much of the estate changed in a risky way."""
    if not total_hosts:
        return 0
    risky = sum(1 for h in hosts if h["level"] in ("medium", "high", "critical"))
    weighted = sum(h["score"] for h in hosts) / (total_hosts * 100.0)
    return min(100, int(100 * (0.5 * risky / total_hosts + 0.5 * weighted) * 3))
