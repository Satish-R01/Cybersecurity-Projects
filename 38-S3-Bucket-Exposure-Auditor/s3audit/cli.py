import argparse
from . import config, checks, report


def analyze(folder, cfg):
    buckets, bad = checks.load_buckets(folder)
    findings, grades = [], {}
    for b in buckets:
        fs = checks.audit_bucket(b, cfg)
        grades[b["name"]] = checks.bucket_grade(fs)
        for x in fs:
            findings.append({"rule": x["rule"], "name": x["name"], "object": x["bucket"], "score": x["score"],
                             "ref": x["ref"], "detail": f"[{x['class']}] {x['detail']}", "fix": x["fix"]})
    meta = {"buckets": len(buckets), "bad_files": len(bad), "grades": {k: f"{v[1]} ({v[0]})" for k, v in grades.items()}}
    return findings, meta, grades


def main(argv=None):
    ap = argparse.ArgumentParser(prog="s3audit", description="Audit saved S3 bucket configs (ACL, policy, public access block, encryption)")
    ap.add_argument("folder", help="folder with one JSON file per bucket")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings, meta, grades = analyze(a.folder, cfg)
    report.write(findings, meta, a.output)
    print(f"buckets={meta['buckets']} findings={len(findings)}")
    for n, (s, g) in sorted(grades.items(), key=lambda kv: -kv[1][0]):
        print(f"  {n:26} grade={g} score={s}")
    for x in sorted(findings, key=lambda x: -x["score"])[:8]:
        print(f"    {x['rule']} {x['object']:26} {x['detail']}")
    return 2 if any(s >= 60 for s, _ in grades.values()) else 0
