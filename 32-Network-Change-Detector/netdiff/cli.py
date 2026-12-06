import argparse

from . import config, diff, model, report, score


def analyze(old_path, new_path, cfg):
    old, t_old, w1 = model.load_scan(old_path)
    new, t_new, w2 = model.load_scan(new_path)
    findings = diff.compare(old, new, cfg)
    hosts = score.score_hosts(findings, cfg)
    d = score.drift(hosts, max(len(old), len(new)))
    return {"summary": {"baseline_time": t_old, "current_time": t_new, "old_hosts": len(old), "new_hosts": len(new),
                        "changes": len(findings), "drift_score": d, "drift_level": score.level(d, cfg), "warnings": w1 + w2},
            "hosts": hosts}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netdiff", description="Compare two saved network scans and flag risky changes (saved files only)")
    ap.add_argument("baseline", help="older scan JSON")
    ap.add_argument("current", help="newer scan JSON")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    res = analyze(a.baseline, a.current, config.load(a.config))
    report.write(res, a.out)
    s = res["summary"]
    print("%d -> %d hosts, %d changes, drift score %d (%s)" % (s["old_hosts"], s["new_hosts"], s["changes"], s["drift_score"], s["drift_level"]))
    for h in res["hosts"]:
        if h["level"] != "low" or h["critical_asset"]:
            print("%-13s score=%3d %-8s %s" % (h["host"], h["score"], h["level"], "; ".join(sorted({f["rule"] for f in h["findings"]}))))
    return 1 if any(h["level"] in ("high", "critical") for h in res["hosts"]) else 0
