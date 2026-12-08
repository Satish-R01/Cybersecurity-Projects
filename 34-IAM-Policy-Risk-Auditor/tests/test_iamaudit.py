import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from iamaudit import checks, cli, config, loader, scoring  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDS = os.path.join(ROOT, "samples", "identities.json")
POL = os.path.join(ROOT, "samples", "policies.json")
CFG = config.load()


def pol(*stmts):
    return {"Statement": list(stmts)}


def run(identity, policies):
    return checks.run([identity], policies, CFG)


def test_wildcard_admin_without_mfa_is_critical():
    p = {"P": pol({"Effect": "Allow", "Action": "*", "Resource": "*"})}
    f = run({"name": "a", "type": "user", "mfa": True, "policies": ["P"]}, p)
    assert f[0]["check"] == "admin-wildcard" and f[0]["severity"] == "critical"


def test_mfa_condition_lowers_admin_to_high():
    p = {"P": pol({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}})}
    assert run({"name": "a", "type": "role", "policies": ["P"]}, p)[0]["severity"] == "high"


def test_deny_statements_ignored():
    p = {"P": pol({"Effect": "Deny", "Action": "*", "Resource": "*"})}
    assert run({"name": "a", "type": "role", "policies": ["P"]}, p) == []


def test_priv_esc_via_wildcard_service_action():
    p = {"P": pol({"Effect": "Allow", "Action": ["ec2:*", "iam:PassRole"], "Resource": "*"})}
    names = [f["check"] for f in run({"name": "a", "type": "role", "policies": ["P"]}, p)]
    assert "priv-esc:PassRole + RunInstances" in names


def test_read_only_policy_clean():
    p = {"P": pol({"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"})}
    assert run({"name": "a", "type": "role", "policies": ["P"]}, p) == []


def test_no_mfa_user_severity_depends_on_power():
    weak = {"P": pol({"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"})}
    assert run({"name": "a", "type": "user", "mfa": False, "policies": ["P"]}, weak)[0]["severity"] == "low"
    strong = {"P": pol({"Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": "*"})}
    assert any(f["check"] == "no-mfa" and f["severity"] == "high" for f in run({"name": "a", "type": "user", "mfa": False, "policies": ["P"]}, strong))


def test_trust_policies():
    ids, pols = loader.load(IDS, POL)
    by = {i["name"]: checks.trust(i, pols, CFG) for i in ids if i.get("trust")}
    assert by["public-role"][0]["check"] == "trust-anyone"
    assert by["vendor-access"][0]["check"] == "trust-external-no-externalid"
    assert by["ci-deployer"] == []


def test_external_id_condition_accepted():
    p = {"T": pol({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole",
                   "Condition": {"StringEquals": {"sts:ExternalId": "x"}}})}
    assert checks.trust({"name": "r", "type": "role", "trust": "T", "policies": []}, p, CFG) == []


def test_ranking_on_sample():
    summary, rows = cli.audit(IDS, POL, CFG)
    assert rows[0]["identity"] == "dev-ravi" and rows[0]["level"] == "critical"
    assert [r for r in rows if r["identity"] == "reports-reader"][0]["level"] == "clean"
    assert summary["findings"] == 12


def test_score_capped_at_100():
    f = [{"identity": "a", "check": "x", "severity": "critical", "technique": "T1", "detail": ""}] * 5
    assert scoring.rank(f, [{"name": "a", "type": "user"}], CFG)[0]["score"] == 100


def test_cli_reports(tmp_path):
    assert cli.main([IDS, POL, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["identities"] and (tmp_path / "report.html").exists()
