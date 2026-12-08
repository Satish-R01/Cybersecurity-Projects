import html
import json
import os


def write(rows, summary, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "identities": rows}, f, indent=2)
    body = ""
    for r in rows:
        body += "<h3>%s (%s) - score %d, %s</h3><ul>%s</ul>" % (html.escape(r["identity"]), r["type"], r["score"], r["level"], "".join(
            "<li><b>%s</b> %s: %s [%s]</li>" % (f["severity"], html.escape(f["check"]), html.escape(f["detail"]), f["technique"]) for f in r["findings"]))
    doc = ("<!doctype html><meta charset=utf-8><title>IAM Audit</title><body style='font-family:sans-serif'><h1>IAM Policy Risk Report</h1>"
           "<p>Saved sample policies only (example account IDs). %d identities, %d findings.</p>%s</body>" % (
               summary["identities"], summary["findings"], body))
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(doc)
