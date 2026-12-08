ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def rank(findings, identities, cfg):
    pts = cfg["severity_points"]
    by = {}
    for f in findings:
        by.setdefault(f["identity"], []).append(f)
    rows = []
    for i in identities:
        fl = sorted(by.get(i["name"], []), key=lambda f: ORDER[f["severity"]])
        score = min(100, sum(pts[f["severity"]] for f in fl))
        level = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 15 else "low" if score else "clean"
        rows.append({"identity": i["name"], "type": i["type"], "score": score, "level": level, "findings": fl,
                     "techniques": sorted({f["technique"] for f in fl})})
    rows.sort(key=lambda r: (-r["score"], r["identity"]))
    return rows
