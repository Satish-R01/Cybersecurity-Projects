import csv
import html
import json
import os


def write(result, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    with open(os.path.join(out, "changes.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["host", "severity", "rule", "message", "mitre"])
        for h in result["hosts"]:
            for x in h["findings"]:
                w.writerow([h["host"], x["severity"], x["rule"], x["message"], x["mitre"]])
    rows = ""
    for h in result["hosts"]:
        items = "".join("<li class=%s>[%s] %s <i>%s</i></li>" % (x["severity"], x["severity"], html.escape(x["message"]), x["mitre"]) for x in h["findings"])
        rows += "<section><h3>%s - %s (%d)%s</h3><ul>%s</ul></section>" % (h["host"], h["level"], h["score"], " CRITICAL ASSET" if h["critical_asset"] else "", items)
    s = result["summary"]
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Network change report</title><style>body{font-family:sans-serif;margin:2em}"
                "li.critical,li.high{color:#b00020}li.medium{color:#b26a00}li.low{color:#555}</style><h1>Network change report</h1>"
                "<p>%s vs %s: %d old hosts, %d new hosts, drift score %d (%s)</p>%s" % (
                    s["baseline_time"], s["current_time"], s["old_hosts"], s["new_hosts"], s["drift_score"], s["drift_level"], rows))
