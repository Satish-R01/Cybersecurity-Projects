import argparse

from . import checks, config, loader, report, scoring


def audit(identities_path, policies_path, cfg):
    ids, pols = loader.load(identities_path, policies_path)
    findings = checks.run(ids, pols, cfg)
    rows = scoring.rank(findings, ids, cfg)
    return {"identities": len(ids), "policies": len(pols), "findings": len(findings)}, rows


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iamaudit", description="IAM policy risk auditor (saved JSON only)")
    ap.add_argument("identities")
    ap.add_argument("policies")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    summary, rows = audit(a.identities, a.policies, config.load(a.config))
    report.write(rows, summary, a.out)
    print("%d identities, %d policies, %d findings" % (summary["identities"], summary["policies"], summary["findings"]))
    for r in rows:
        print("%-18s score=%3d %-8s %s" % (r["identity"], r["score"], r["level"], ", ".join(f["check"] for f in r["findings"]) or "-"))
    return 1 if any(r["level"] in ("high", "critical") for r in rows) else 0
