import html
import json
import os


def write(attackers, summary, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "attackers": attackers}, f, indent=2)
    body = []
    for a in attackers:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s %s</td><td>%s</td></tr>" % (
            s["ts"], s["stage"], s["mitre"], s["technique"], html.escape(s["detail"])) for s in a["stages"])
        body.append("<h2>%s - %s %d/100%s</h2><table><tr><th>Time</th><th>Stage</th><th>MITRE</th><th>Detail</th></tr>%s</table>" % (
            a["ip"], a["level"], a["score"], " (full attack chain)" if a["chain"] else "", rows))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Attack Timeline</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>Attack Timeline Report</h1><p>%d events, %d attacker IPs</p>%s" % (summary["events"], len(attackers), "".join(body)))
