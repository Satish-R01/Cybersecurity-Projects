import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tfaudit import cli, config, parser, report

S = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "lab-infra")


def run():
    return cli.audit(S, config.load())


def rules_for(findings, obj):
    return {f["rule"] for f in findings if f["object"] == obj}


def test_parser_counts_resources():
    assert len(parser.parse_dir(S)) == 12


def test_parser_nested_blocks():
    sg = [r for r in parser.parse_dir(S) if r["name"] == "web"][0]
    assert len([b for b in sg["blocks"] if b[0] == "ingress"]) == 2


def test_open_ssh_and_exposure_bonus():
    f, _ = run()
    web = [x for x in f if x["rule"] == "TF001" and x["object"].endswith(".web")][0]
    assert web["score"] == 95 and "public IP" in web["detail"]


def test_office_sg_clean():
    f, _ = run()
    assert not rules_for(f, "aws_security_group.office")


def test_all_ports_rule():
    f, _ = run()
    assert "TF008" in rules_for(f, "aws_security_group.internal")


def test_s3_public_vs_private():
    f, _ = run()
    assert "TF002" in rules_for(f, "aws_s3_bucket.assets")
    assert not rules_for(f, "aws_s3_bucket.logs")


def test_rds_rules_and_hardcoded_password():
    f, _ = run()
    assert rules_for(f, "aws_db_instance.orders") == {"TF003", "TF004", "TF006"}
    assert not rules_for(f, "aws_db_instance.reports")


def test_secret_value_not_echoed():
    f, _ = run()
    assert "LabOnlyNotReal123" not in json.dumps(f)


def test_iam_star_and_ebs_and_trail():
    f, _ = run()
    assert "TF005" in rules_for(f, "aws_iam_policy.admin_all")
    assert "TF007" in rules_for(f, "aws_ebs_volume.data")
    assert "TF010" in rules_for(f, "aws_cloudtrail.main")


def test_imds_rule():
    f, _ = run()
    assert "TF009" in rules_for(f, "aws_instance.web1")
    assert "TF009" not in rules_for(f, "aws_instance.app1")


def test_cli_exit_and_reports(tmp_path):
    rc = cli.main([S, "-o", str(tmp_path)])
    assert rc == 2
    assert json.loads((tmp_path / "report.json").read_text())["meta"]["resources"] == 12
    assert (tmp_path / "report.html").exists() and (tmp_path / "findings.csv").exists()
