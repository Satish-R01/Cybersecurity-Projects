import re

CIS = {"TF001": "CIS AWS 5.2 / MITRE T1190", "TF002": "CIS AWS 2.1.5 / T1530", "TF003": "CIS AWS 2.3.3 / T1190",
       "TF004": "CIS AWS 2.3.1", "TF005": "CIS AWS 1.16 / T1078.004", "TF006": "T1552.001",
       "TF007": "CIS AWS 2.2.1", "TF008": "CIS AWS 5.2", "TF009": "CIS AWS 5.6 / T1552.005", "TF010": "CIS AWS 3.1-3.2"}


def _f(cfg, rule, res, name, detail, fix):
    return {"rule": rule, "name": name, "object": f"{res['type']}.{res['name']}", "score": cfg["weights"][rule],
            "ref": CIS[rule], "detail": f"{res['file']}:{res['line']} {detail}", "fix": fix}


def _ports(b):
    f, t = b.get("from_port"), b.get("to_port")
    if not isinstance(f, int) or not isinstance(t, int):
        return None
    return f, t


def _public(b, cfg):
    return any(c in str(b.get("cidr_blocks", "")) + str(b.get("ipv6_cidr_blocks", "")) for c in cfg["public_cidrs"])


def check(res, cfg):
    t, out = res["type"], []
    if t == "aws_security_group":
        for n, b in res["blocks"]:
            if n != "ingress" or not _public(b, cfg):
                continue
            p = _ports(b)
            if p is None:
                continue
            if p == (0, 0) or p == (0, 65535) or str(b.get("protocol")) == "-1":
                out.append(_f(cfg, "TF008", res, "Security group open to the world on all ports",
                              "ingress 0.0.0.0/0 all ports", "Allow only the ports the service needs from known CIDRs."))
            else:
                hit = [x for x in cfg["sensitive_ports"] if p[0] <= x <= p[1]]
                if hit:
                    out.append(_f(cfg, "TF001", res, "Admin or database port open to the internet",
                                  f"ingress 0.0.0.0/0 port(s) {hit}", "Restrict to a VPN or bastion CIDR, or use SSM Session Manager."))
    if t in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        if str(res.get("acl", "")).startswith("public"):
            out.append(_f(cfg, "TF002", res, "S3 bucket ACL is public", f"acl = {res['acl']}",
                          "Use private ACL and add an aws_s3_bucket_public_access_block."))
    if t == "aws_db_instance":
        if res.get("publicly_accessible") is True:
            out.append(_f(cfg, "TF003", res, "RDS instance is publicly accessible", "publicly_accessible = true",
                          "Set false and keep the DB in private subnets."))
        if res.get("storage_encrypted") is not True:
            out.append(_f(cfg, "TF004", res, "RDS storage not encrypted", "storage_encrypted missing or false",
                          "Set storage_encrypted = true with a KMS key."))
    if t in ("aws_ebs_volume",) and res.get("encrypted") is not True:
        out.append(_f(cfg, "TF007", res, "EBS volume not encrypted", "encrypted missing or false", "Set encrypted = true."))
    if t in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
        raw = res["raw"]
        if re.search(r'"Action"\s*:\s*"\*"', raw) and re.search(r'"Resource"\s*:\s*"\*"', raw):
            out.append(_f(cfg, "TF005", res, "IAM policy allows * on *", 'Action "*" and Resource "*"',
                          "Write least privilege actions and scoped resources."))
    if t in ("aws_instance", "aws_launch_template"):
        for n, b in res["blocks"]:
            if n == "metadata_options" and b.get("http_tokens") != "required":
                out.append(_f(cfg, "TF009", res, "IMDSv2 not enforced", f"http_tokens = {b.get('http_tokens')}",
                              'Set http_tokens = "required" to block SSRF credential theft.'))
    if t == "aws_cloudtrail" and not (res.get("is_multi_region_trail") is True and res.get("enable_log_file_validation") is True):
        out.append(_f(cfg, "TF010", res, "CloudTrail not multi-region or no log validation",
                      "is_multi_region_trail / enable_log_file_validation not both true", "Enable both."))
    for k, v in res.items():
        if isinstance(v, str) and any(w in k.lower() for w in cfg["secret_words"]) and v and not v.startswith(("var.", "data.", "aws_", "${")):
            if k.lower() not in ("secret_string_arn",) and not v.startswith("arn:"):
                out.append(_f(cfg, "TF006", res, "Hardcoded secret in Terraform", f"{k} = <literal, {len(v)} chars>",
                              "Use variables from a secret store (SSM, Secrets Manager, Vault)."))
    return out
