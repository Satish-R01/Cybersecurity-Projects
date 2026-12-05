import argparse

from . import build, config, parsers, report


def analyze(cfg, web=None, auth=None, fw=None):
    events, bad = [], 0
    for fn, path in ((parsers.parse_access, web), (parsers.parse_auth, auth), (parsers.parse_firewall, fw)):
        if path:
            e, b = fn(path)
            events += e
            bad += b
    return {"events": len(events), "bad_lines": bad}, build.build(events, cfg)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="timeline", description="Join web, SSH and firewall logs into one attack timeline per IP (saved files only)")
    ap.add_argument("--web", help="Apache/Nginx combined access log")
    ap.add_argument("--auth", help="sshd auth log (ISO timestamps)")
    ap.add_argument("--fw", help="firewall CSV: ts,src,dst,dport,action,bytes,direction")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    if not (a.web or a.auth or a.fw):
        ap.error("give at least one log")
    summary, att = analyze(config.load(a.config), a.web, a.auth, a.fw)
    report.write(att, summary, a.out)
    print("%d events, %d attacker IPs" % (summary["events"], len(att)))
    for x in att:
        print("%-15s score=%3d %-8s %s" % (x["ip"], x["score"], x["level"], " > ".join(s["stage"] for s in x["stages"])))
        for s in x["stages"]:
            print("    %s %-17s %-6s %s" % (s["ts"][11:19], s["stage"], s["mitre"], s["detail"]))
    return 1 if any(x["level"] in ("High", "Critical") for x in att) else 0
