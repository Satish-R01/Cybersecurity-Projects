import argparse

from . import config, lifecycle, parser, report


def analyze(path, cfg, public_repo=False):
    with open(path, encoding="utf-8", errors="replace") as f:
        commits = parser.parse_history(f.read())
    if not commits:
        raise ValueError("no commits found - expected `git log -p` output")
    return {"commits": len(commits), "secrets": lifecycle.build(commits, cfg, public_repo)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="leakscan", description="Git secrets history scanner (reads saved `git log -p` text only, values are redacted)")
    ap.add_argument("history", help="saved output of: git log -p > history.diff")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    ap.add_argument("--public", action="store_true", help="the repo is public: add exposure bonus")
    a = ap.parse_args(argv)
    try:
        res = analyze(a.history, config.load(a.config), a.public)
    except (OSError, ValueError) as e:
        print("ERROR:", e)
        return 2
    report.write(res, a.out)
    print("%d commits, %d secrets" % (res["commits"], len(res["secrets"])))
    for s in res["secrets"]:
        print("%s %3d %-16s %-34s %s  first: %s (%s)" % (s["priority"], s["score"], s["kind"], s["status"], s["preview"], s["first_commit"]["sha"], s["first_commit"]["author"].split("<")[0].strip()))
    return 1 if any(s["priority"] in ("P1", "P2") for s in res["secrets"]) else 0
