import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from s3audit import config, checks, cli

CFG = config.load()
SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "buckets"
PAB = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
TLS = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


def good(**kw):
    b = {"name": "b", "classification": "internal", "public_access_block": dict(PAB), "acl": [], "policy": {"Statement": [TLS]},
         "encryption": "aws:kms", "versioning": True, "logging": True}
    b.update(kw)
    return b


def rules(b):
    return {x["rule"] for x in checks.audit_bucket(b, CFG)}


def test_clean_bucket_has_no_findings():
    assert rules(good()) == set()
    assert checks.bucket_grade([])[1] == "A"


def test_public_acl_needs_ignore_public_acls_off():
    acl = [{"grantee": "AllUsers", "permission": "READ"}]
    assert "S3001" not in rules(good(acl=acl))
    assert "S3001" in rules(good(acl=acl, public_access_block={**PAB, "IgnorePublicAcls": False}))


def test_policy_everyone_and_condition_exception():
    st = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
    open_pab = {**PAB, "RestrictPublicBuckets": False}
    assert "S3002" in rules(good(policy={"Statement": [st, TLS]}, public_access_block=open_pab))
    assert "S3002" not in rules(good(policy={"Statement": [{**st, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-x"}}}, TLS]}, public_access_block=open_pab))
    assert "S3002" not in rules(good(policy={"Statement": [st, TLS]}))


def test_untrusted_account_and_wildcard_action():
    st = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "s3:*", "Resource": "*"}
    r = rules(good(policy={"Statement": [st, TLS]}))
    assert {"S3008", "S3009"} <= r


def test_trusted_account_ok():
    st = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/x"}, "Action": "s3:GetObject", "Resource": "*"}
    assert "S3008" not in rules(good(policy={"Statement": [st, TLS]}))


def test_hygiene_rules():
    r = rules(good(encryption=None, versioning=False, logging=False, policy={"Statement": []}))
    assert {"S3004", "S3005", "S3006", "S3007"} <= r


def test_classification_multiplier():
    a = checks.audit_bucket(good(encryption=None, classification="restricted"), CFG)[0]["score"]
    b = checks.audit_bucket(good(encryption=None, classification="public"), CFG)[0]["score"]
    assert a > b


def test_bad_json_file_is_skipped(tmp_path):
    (tmp_path / "x.json").write_text("{nope")
    (tmp_path / "y.json").write_text(json.dumps(good(name="y")))
    buckets, bad = checks.load_buckets(tmp_path)
    assert len(buckets) == 1 and bad == ["x.json"]


def test_sample_grades(tmp_path):
    f, meta, grades = cli.analyze(SAMPLES, CFG)
    assert grades["lab-secure-vault"][1] == "A"
    assert grades["lab-hr-records-backup"][1] == "F"
    assert grades["lab-finance-reports"][0] >= 60
    assert cli.main([str(SAMPLES), "-o", str(tmp_path)]) == 2
    assert (tmp_path / "findings.csv").exists()
