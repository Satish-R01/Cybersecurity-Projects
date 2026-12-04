import argparse
import json
import sys
from datetime import date

from . import checks, config, report, scoring


def audit(path, cfg, as_of=None):
    today = date.fromisoformat(as_of or cfg["as_of"])
    with open(path, encoding="utf-8") as f:
        eps = json.load(f)
    shared = checks.shared_certs(eps, cfg)
    results = []
    for ep in eps:
        fs = checks.audit_endpoint(ep, cfg, today)
        fp = ep["cert"]["fingerprint"]
        if fp in shared:
            fs.append(checks._f(cfg, "shared_cert", "same certificate on %d hosts (%s)" % (shared[fp], fp[:11])))
        fs.sort(key=lambda f: scoring.ORDER[f["severity"]])
        s = scoring.score_endpoint(fs, cfg)
        results.append({"host": ep["host"], "port": ep["port"], "score": s, "grade": scoring.grade(s),
                        "priority": scoring.priority(s, fs), "fix_by": scoring.fix_by(fs, cfg, today), "findings": fs})
    results.sort(key=lambda r: -r["score"])
    return {"as_of": today.isoformat(), "endpoints": results, "with_findings": sum(1 for r in results if r["findings"])}


def main(argv=None):
    p = argparse.ArgumentParser(prog="tlsaudit", description="Audit a saved TLS inventory (JSON). Never connects to anything.")
    p.add_argument("inventory")
    p.add_argument("-c", "--config")
    p.add_argument("--as-of", help="YYYY-MM-DD used as today")
    p.add_argument("-o", "--output", default="output")
    a = p.parse_args(argv)
    res = audit(a.inventory, config.load(a.config), a.as_of)
    report.write_all(res, a.output)
    print("As of %s: %d endpoints, %d with findings" % (res["as_of"], len(res["endpoints"]), res["with_findings"]))
    for r in res["endpoints"]:
        if r["findings"]:
            print("%s %s %3d  %-26s fix by %s  %s" % (r["priority"], r["grade"], r["score"], "%s:%d" % (r["host"], r["port"]),
                  r["fix_by"], ", ".join(f["rule"] for f in r["findings"])))
    return 1 if any(r["priority"] in ("P1", "P2") for r in res["endpoints"]) else 0


if __name__ == "__main__":
    sys.exit(main())
