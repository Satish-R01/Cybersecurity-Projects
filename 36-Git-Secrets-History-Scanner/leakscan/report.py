import csv
import html
import json
import os


def write(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    with open(os.path.join(out, "report.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["priority", "score", "kind", "status", "preview", "paths", "first_commit", "author", "cwe"])
        for s in res["secrets"]:
            w.writerow([s["priority"], s["score"], s["kind"], s["status"], s["preview"], ";".join(s["paths"]), s["first_commit"]["sha"], s["first_commit"]["author"], s["cwe"]])
    rows = "".join("<tr class='%s'><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        s["priority"], s["priority"], s["score"], s["kind"], s["status"], html.escape(s["preview"]), html.escape(", ".join(s["paths"])),
        s["first_commit"]["sha"] + " " + html.escape(s["first_commit"]["author"]), html.escape(s["action"])) for s in res["secrets"])
    page = ("<!doctype html><meta charset=utf-8><title>Secrets scan</title><style>body{font-family:sans-serif;margin:2em}.P1 td{background:#fde0e0}.P2 td{background:#ffe9d6}</style>"
            "<h1>Git secrets history scan</h1><p>%d commits, %d secrets (values redacted, lab sample data).</p>"
            "<table border=1 cellpadding=4><tr><th>Priority</th><th>Score</th><th>Type</th><th>Status</th><th>Preview</th><th>Files</th><th>First seen</th><th>Action</th></tr>%s</table>" % (
                res["commits"], len(res["secrets"]), rows))
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
