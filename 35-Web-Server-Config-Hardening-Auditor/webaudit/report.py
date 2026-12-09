import html
import json
import os


def write(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    body = ""
    for r in res["files"]:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            f["severity"], f["id"], f["line"] or "-", html.escape(f["title"]), f["cwe"], html.escape(f["fix"])) for f in r["findings"])
        body += "<h2>%s (%s) risk %d, grade %s</h2><table border=1 cellpadding=4><tr><th>Sev</th><th>Rule</th><th>Line</th><th>Issue</th><th>CWE</th><th>Fix</th></tr>%s</table>" % (
            html.escape(r["file"]), r["server"], r["risk"], r["grade"], rows)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Config audit</title><body style='font-family:sans-serif'><h1>Web server hardening report (saved files)</h1>%s</body>" % body)
