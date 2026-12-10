"""Join the same secret across commits: when it appeared, whether it was removed, whether it is still in HEAD."""
import hashlib

from . import detectors


def build(commits, cfg, public_repo=False):
    secrets = {}
    # commits are newest first in git log; walk oldest -> newest
    for c in reversed(commits):
        for ch in c["changes"]:
            for kind, sev, cwe, val, note in detectors.scan_line(ch["line"], ch["path"], cfg):
                key = hashlib.sha256(val.encode()).hexdigest()[:12]
                s = secrets.setdefault(key, {"id": key, "kind": kind, "severity": sev, "cwe": cwe, "preview": "[private key block]" if kind == "private_key" else detectors.redact(val, cfg["redact_keep"]),
                                             "note": note, "paths": set(), "first_commit": None, "events": [], "present": False})
                s["paths"].add(ch["path"])
                if ch["op"] == "add":
                    if s["first_commit"] is None:
                        s["first_commit"] = {"sha": c["sha"], "author": c["author"], "date": c["date"], "message": c["message"]}
                    s["present"] = True
                    s["events"].append("added in %s" % c["sha"])
                else:
                    s["present"] = False
                    s["events"].append("removed in %s" % c["sha"])
    out = []
    for s in secrets.values():
        if s["first_commit"] is None:
            continue  # only seen as a removed line, history window starts after it was added
        s["in_test_path"] = all(detectors.is_test_path(p, cfg) for p in s["paths"])
        s["status"] = "still in HEAD" if s["present"] else "removed but still in git history"
        pts = cfg["points"][s["severity"]]
        pts += cfg["exposure_bonus"]["still_in_head" if s["present"] else "removed_but_in_history"]
        if public_repo:
            pts += cfg["exposure_bonus"]["public_repo_flag"]
        if s["in_test_path"]:
            pts = pts // 2
        s["score"] = min(100, pts)
        c = cfg["priority_cutoffs"]
        s["priority"] = "P1" if s["score"] >= c["P1"] else "P2" if s["score"] >= c["P2"] else "P3" if s["score"] >= c["P3"] else "P4"
        s["action"] = ("Rotate the secret now, then remove it from HEAD and history (git filter-repo)" if s["present"] else
                       "Treat as leaked: rotate the secret, history rewrite is optional but anyone who cloned has it")
        s["paths"] = sorted(s["paths"])
        out.append(s)
    out.sort(key=lambda x: (-x["score"], x["id"]))
    return out
