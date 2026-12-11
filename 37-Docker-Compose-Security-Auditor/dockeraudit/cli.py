import argparse
from pathlib import Path
import yaml
from . import config, rules, scoring, report


def audit_file(path, cfg):
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.name.lower().startswith("dockerfile") or path.suffix == ".dockerfile":
        f = rules.check_dockerfile(text, cfg)
    else:
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            return {"file": path.name, "error": "invalid YAML", "findings": [], "points": 0, "grade": "?"}
        f = rules.check_compose(doc, cfg) if isinstance(doc, dict) else []
    pts, g = scoring.grade_file(f, cfg)
    return {"file": path.name, "findings": f, "points": pts, "grade": g}


def collect(target):
    t = Path(target)
    if t.is_file():
        return [t]
    return sorted(p for p in t.iterdir() if p.is_file() and (p.name.lower().startswith("dockerfile") or p.suffix in (".yml", ".yaml", ".dockerfile")))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dockeraudit", description="Audit saved Dockerfiles and compose files (offline)")
    ap.add_argument("target", help="file or folder")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    res = [audit_file(p, cfg) for p in collect(a.target)]
    res.sort(key=lambda r: -r["points"])
    report.write(res, a.output)
    for r in res:
        crit = sum(1 for x in r["findings"] if x["severity"] == "CRITICAL")
        print(f"{r['file']:28} grade={r['grade']} points={r['points']:3} findings={len(r['findings']):2} critical={crit}")
    return 1 if any(r["grade"] in ("D", "F") for r in res) else 0
