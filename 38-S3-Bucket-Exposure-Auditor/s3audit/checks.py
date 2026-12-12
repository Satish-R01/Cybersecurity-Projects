import json
import re
from pathlib import Path

INFO = {
    "S3001": ("Public ACL grant", "CIS AWS 2.1.5, MITRE T1530"),
    "S3002": ("Bucket policy allows everyone", "CIS AWS 2.1.5, MITRE T1530"),
    "S3003": ("Block Public Access not fully enabled", "CIS AWS 2.1.5"),
    "S3004": ("No default encryption", "CIS AWS 2.1.1"),
    "S3005": ("Versioning off", "CIS AWS 2.1.3 (ransomware / delete risk, T1485)"),
    "S3006": ("Access logging off", "CIS AWS 3.6 (detection gap)"),
    "S3007": ("No TLS-only deny in policy", "CIS AWS 2.1.2"),
    "S3008": ("Access for an untrusted AWS account", "MITRE T1530, T1078.004"),
    "S3009": ("Wildcard s3:* action granted", "Least privilege, CIS AWS 1.16"),
}
FIX = {
    "S3001": "Remove the AllUsers / AuthenticatedUsers grant and set ObjectOwnership to BucketOwnerEnforced.",
    "S3002": "Replace Principal * with named roles or add aws:PrincipalOrgID / VPC endpoint conditions.",
    "S3003": "Turn on all four Block Public Access settings at bucket and account level.",
    "S3004": "Enable default SSE-KMS (or at least SSE-S3).",
    "S3005": "Enable versioning (and MFA delete for restricted data).",
    "S3006": "Enable server access logs or CloudTrail data events to a log bucket.",
    "S3007": "Add a Deny statement with aws:SecureTransport = false.",
    "S3008": "Remove the account or document the business owner and add an ExternalId / condition.",
    "S3009": "List only the actions the principal really needs.",
}


def as_list(x):
    return x if isinstance(x, list) else [x] if x is not None else []


def principals(st):
    p = st.get("Principal")
    if p == "*":
        return ["*"]
    if isinstance(p, dict):
        return [v for vals in p.values() for v in as_list(vals)]
    return []


def account_of(arn):
    m = re.match(r"arn:aws:iam::(\d{12}):", arn)
    return m.group(1) if m else (arn if re.fullmatch(r"\d{12}", arn) else None)


def pab_complete(b):
    p = b.get("public_access_block") or {}
    return all(p.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))


def audit_bucket(b, cfg):
    f, name = [], b["name"]
    pab = b.get("public_access_block") or {}
    stmts = as_list((b.get("policy") or {}).get("Statement"))

    def add(rid, detail):
        f.append({"rule": rid, "name": INFO[rid][0], "bucket": name, "detail": detail, "ref": INFO[rid][1], "fix": FIX[rid], "base": cfg["weights"][rid]})

    for g in b.get("acl", []):
        if g["grantee"] in ("AllUsers", "AuthenticatedUsers") and not pab.get("IgnorePublicAcls"):
            add("S3001", f"{g['grantee']} has {g['permission']} and IgnorePublicAcls is off")
    for st in stmts:
        if st.get("Effect") != "Allow":
            continue
        ps = principals(st)
        acts = as_list(st.get("Action"))
        if "*" in ps and not st.get("Condition") and not pab.get("RestrictPublicBuckets"):
            add("S3002", f"Allow {', '.join(acts)} for everyone with no condition")
        for p in ps:
            acc = account_of(p)
            if acc and acc not in cfg["trusted_accounts"] and not st.get("Condition"):
                add("S3008", f"account {acc} can {', '.join(acts)}")
        if "s3:*" in acts and "*" not in ps:
            add("S3009", f"s3:* granted to {', '.join(ps)}")
    if not pab_complete(b):
        off = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not pab.get(k)]
        add("S3003", "off: " + ", ".join(off))
    if not b.get("encryption"):
        add("S3004", "no default encryption configured")
    if not b.get("versioning"):
        add("S3005", "versioning disabled")
    if not b.get("logging"):
        add("S3006", "no access logging target")
    tls = any(s.get("Effect") == "Deny" and "aws:SecureTransport" in json.dumps(s.get("Condition", {})) for s in stmts)
    if not tls:
        add("S3007", "no Deny on aws:SecureTransport=false")
    mult = cfg["classification_multiplier"].get(b.get("classification", "internal"), 1.0)
    for x in f:
        x["score"] = min(100, round(x["base"] * mult))
        x["class"] = b.get("classification", "internal")
    return f


def bucket_grade(findings):
    if not findings:
        return 0, "A"
    worst = max(x["score"] for x in findings)
    total = min(100, worst + 4 * (len(findings) - 1))
    return total, "A" if total < 10 else "B" if total < 35 else "C" if total < 60 else "D" if total < 80 else "F"


def load_buckets(folder):
    out, bad = [], []
    for p in sorted(Path(folder).glob("*.json")):
        try:
            out.append(json.loads(p.read_text()))
        except ValueError:
            bad.append(p.name)
    return out, bad
