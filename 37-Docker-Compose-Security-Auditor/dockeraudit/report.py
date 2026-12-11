import csv
import html
import json
from pathlib import Path


def write(results, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with open(out / "report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["file", "id", "severity", "cis", "mitre", "where", "evidence", "fix"])
        for r in results:
            for x in r["findings"]:
                w.writerow([r["file"], x["id"], x["severity"], x["cis"], x["mitre"], x["where"], x["evidence"], x["fix"]])
    p = ["<!doctype html><meta charset=utf-8><title>Docker audit</title><style>body{font-family:sans-serif;max-width:950px;margin:2em auto}</style><h1>Docker / Compose Audit</h1>"]
    for r in results:
        p.append(f"<h2>{html.escape(r['file'])} - grade {r['grade']} ({r['points']})</h2><ul>")
        for x in r["findings"]:
            p.append(f"<li><b>{x['severity']}</b> {x['id']} {html.escape(x['title'])} ({x['cis']}, {x['mitre']}) - {html.escape(x['where'])}: {html.escape(x['evidence'])}<br><i>Fix: {html.escape(x['fix'])}</i></li>")
        p.append("</ul>")
    (out / "report.html").write_text("\n".join(p), encoding="utf-8")
