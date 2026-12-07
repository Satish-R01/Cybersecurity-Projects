import csv
import html
import json
import os


def write(incs, summary, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "incidents": incs}, f, indent=2)
    with open(os.path.join(out, "accounts_to_reset.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["account", "incident", "reason"])
        for i in incs:
            for u in i["accounts_to_reset"]:
                w.writerow([u, i["id"], i["verdict"].split(" - ")[0]])
    rows = []
    for i in incs:
        fl = "".join("<li>[%s] %s <i>%s</i></li>" % (x["type"], html.escape(x["message"]), x["time"]) for x in i["findings"])
        rows.append("<section class=%s><h2>%s - %s (score %d)</h2><p>Actor %s, IPs %s, %s. Stages: %s. MITRE: %s</p><ul>%s</ul></section>" % (
            i["severity"], i["id"], html.escape(i["verdict"]), i["score"], html.escape(i["actor"]), html.escape(", ".join(i["ips"])),
            html.escape(", ".join(i["geo"]) or "unknown geo"), " &gt; ".join(i["stages"]), ", ".join(i["mitre"]), fl))
    page = ("<!doctype html><meta charset=utf-8><title>Password spray report</title><style>body{font-family:sans-serif;margin:2em}"
            "section{border-left:6px solid #888;padding:.5em 1em;margin:1em 0;background:#f6f6f6}.critical{border-color:#b00020}"
            ".high{border-color:#e65100}.medium{border-color:#f9a825}</style><h1>Password spray correlation report</h1>"
            "<p>%d events, %d findings, %d incidents</p>%s") % (summary["events"], summary["findings"], len(incs), "".join(rows))
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
