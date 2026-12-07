import argparse

from . import config, correlate, detectors, parser, report


def analyze(auth, geo_path, cfg):
    events, bad = parser.load_auth(auth)
    geo = parser.load_geo(geo_path)
    findings = detectors.run_all(events, cfg, geo)
    incs = correlate.build(findings, cfg, geo) if findings else []
    return {"events": len(events), "bad_lines": bad, "findings": len(findings)}, incs


def main(argv=None):
    ap = argparse.ArgumentParser(prog="spraycorr", description="Correlate VPN, M365 and SSH logins into password spray incidents (saved logs only)")
    ap.add_argument("auth", help="authentication events, JSON lines")
    ap.add_argument("geo", help="IP network to country/ASN CSV")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    try:
        summary, incs = analyze(a.auth, a.geo, config.load(a.config))
    except (OSError, KeyError) as e:
        print("error:", e)
        return 2
    report.write(incs, summary, a.out)
    print("%d events (%d bad), %d findings, %d incidents" % (summary["events"], summary["bad_lines"], summary["findings"], len(incs)))
    for i in incs:
        print("%s score=%3d %-8s %s" % (i["id"], i["score"], i["severity"], i["verdict"]))
        print("    actor: %s   %s   stages: %s   MITRE: %s" % (i["actor"], "/".join(i["geo"]) or "-", " > ".join(i["stages"]), ", ".join(i["mitre"])))
    return 1 if any(i["severity"] in ("high", "critical") for i in incs) else 0
