from datetime import date, timedelta

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def grade(score):
    return "A" if score == 0 else "B" if score < 15 else "C" if score < 35 else "D" if score < 60 else "F"


def score_endpoint(findings, cfg):
    return min(100, sum(cfg["weights"][f["severity"]] for f in findings))


def fix_by(findings, cfg, today):
    if not findings:
        return None
    worst = min(findings, key=lambda f: ORDER[f["severity"]])["severity"]
    return (today + timedelta(days=cfg["fix_days"][worst])).isoformat()


def priority(score, findings=()):
    p = "P1" if score >= 60 else "P2" if score >= 35 else "P3" if score >= 15 else "P4"
    if any(f["severity"] == "critical" for f in findings) and p in ("P3", "P4"):
        p = "P2"          # an expired cert or wrong hostname breaks users now, whatever the score
    return p
