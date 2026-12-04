import html
import json
import os


def write_all(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    rows = "".join("<tr><td>%s</td><td>%s</td><td>%s %d</td><td>%s</td><td>%s</td></tr>" % (
        e["priority"], html.escape("%s:%d" % (e["host"], e["port"])), e["grade"], e["score"], e["fix_by"] or "-",
        html.escape("; ".join("%s (%s)" % (f["title"], f["severity"]) for f in e["findings"]))) for e in res["endpoints"])
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>TLS Audit</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>TLS Certificate Audit</h1><p>As of %s. %d endpoints, %d with findings.</p>"
                "<table><tr><th>Pri</th><th>Endpoint</th><th>Grade</th><th>Fix by</th><th>Findings</th></tr>%s</table>" % (
                    res["as_of"], len(res["endpoints"]), res["with_findings"], rows))
