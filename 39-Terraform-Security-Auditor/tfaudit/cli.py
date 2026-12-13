import argparse
from . import config, parser, rules, report


def audit(folder, cfg):
    res = parser.parse_dir(folder)
    findings = []
    for r in res:
        findings.extend(rules.check(r, cfg))
    # correlation: a public security group attached to an instance with a public IP is directly reachable
    public_sg = {f["object"].split(".", 1)[1]: f for f in findings if f["rule"] in ("TF001", "TF008")}
    for r in res:
        if r["type"] != "aws_instance":
            continue
        ref = str(r.get("vpc_security_group_ids", ""))
        for sg, f in public_sg.items():
            if f"aws_security_group.{sg}" in ref and r.get("associate_public_ip_address") is True:
                f["score"] = min(100, f["score"] + cfg["exposed_bonus"])
                f["detail"] += f" -> attached to {r['name']} which has a public IP (reachable from internet)"
    meta = {"resources": len(res), "findings": len(findings)}
    return findings, meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tfaudit", description="Audit saved Terraform files for insecure AWS settings (offline)")
    ap.add_argument("folder")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings, meta = audit(a.folder, cfg)
    report.write(findings, meta, a.output)
    print(f"resources={meta['resources']} findings={meta['findings']}")
    for x in findings:
        print(f"  [{x['severity']:8}] {x['rule']} {x['score']:3} {x['object']}: {x['name']} ({x['detail']})")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
