import argparse
import glob
import os

from . import config, parser, report, rules, scoring

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def audit_file(path, cfg):
    kind, ds = parser.load(path)
    fs = sorted(rules.run(kind, ds, cfg), key=lambda f: (ORDER[f["severity"]], f["line"]))
    s, g = scoring.score(fs, cfg)
    return {"file": os.path.basename(path), "server": kind, "directives": len(ds), "risk": s, "grade": g, "findings": fs}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="webaudit", description="nginx/Apache config hardening auditor (saved files only)")
    ap.add_argument("paths", nargs="+", help="config files or folders")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    files = []
    for p in a.paths:
        files += sorted(glob.glob(os.path.join(p, "*.conf"))) if os.path.isdir(p) else [p]
    if not files:
        print("ERROR: no config files found")
        return 2
    res = {"files": [audit_file(f, cfg) for f in files]}
    report.write(res, a.out)
    for r in res["files"]:
        print("%-18s %-6s risk=%3d grade=%s findings=%d" % (r["file"], r["server"], r["risk"], r["grade"], len(r["findings"])))
        for f in r["findings"]:
            print("    [%-6s] %s line %-3s %s" % (f["severity"], f["id"], f["line"] or "-", f["title"]))
    return 1 if any(f["severity"] in ("high", "critical") for r in res["files"] for f in r["findings"]) else 0
