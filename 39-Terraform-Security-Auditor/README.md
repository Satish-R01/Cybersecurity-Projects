# 39 - Terraform Security Auditor

## What it does

Reads saved Terraform `.tf` files (no `terraform` binary, no cloud account needed), parses resource and nested blocks with a small built-in HCL reader, and flags insecure AWS settings *before* they are deployed. It also correlates: a security group open to the internet scores +15 when it is attached to an instance that has a public IP, because that one is directly reachable. Secret values found in code are never printed, only the key name and length. Maps to CIS AWS Foundations and MITRE ATT&CK.

## Checks

| Rule | Finding | Reference |
|---|---|---|
| TF001 | Admin or database port (22, 3389, 3306...) open to 0.0.0.0/0 | CIS AWS 5.2, MITRE T1190 |
| TF002 | S3 bucket with public ACL | CIS AWS 2.1.5, T1530 |
| TF003 | RDS publicly accessible | CIS AWS 2.3.3 |
| TF004 | RDS storage not encrypted | CIS AWS 2.3.1 |
| TF005 | IAM policy Action * on Resource * | CIS AWS 1.16 |
| TF006 | Hardcoded password/secret/token literal (value never printed) | T1552.001 |
| TF007 | EBS volume not encrypted | CIS AWS 2.2.1 |
| TF008 | Security group open on all ports | CIS AWS 5.2 |
| TF009 | IMDSv2 not enforced on instance | T1552.005 |
| TF010 | CloudTrail not multi-region / no log validation | CIS AWS 3.1 |

## How to run

```bash
pip install -r requirements.txt
python -m tfaudit samples/lab-infra
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
resources=12 findings=10
  [CRITICAL] TF001  95 aws_security_group.web: Admin or database port open to the internet (main.tf:2 ingress 0.0.0.0/0 port(s) [22] -> attached to web1 which has a public IP (reachable from internet))
  [CRITICAL] TF006  90 aws_db_instance.orders: Hardcoded secret in Terraform (data.tf:10 password = <literal, 17 chars>)
  [CRITICAL] TF002  85 aws_s3_bucket.assets: S3 bucket ACL is public (data.tf:1 acl = public-read)
  [CRITICAL] TF005  85 aws_iam_policy.admin_all: IAM policy allows * on * (data.tf:32 Action "*" and Resource "*")
  [HIGH    ] TF003  75 aws_db_instance.orders: RDS instance is publicly accessible (data.tf:10 publicly_accessible = true)
  [HIGH    ] TF008  70 aws_security_group.internal: Security group open to the world on all ports (main.tf:17 ingress 0.0.0.0/0 all ports)
  [MEDIUM  ] TF004  55 aws_db_instance.orders: RDS storage not encrypted (data.tf:10 storage_encrypted missing or false)
  [MEDIUM  ] TF007  50 aws_ebs_volume.data: EBS volume not encrypted (data.tf:27 encrypted missing or false)
  [MEDIUM  ] TF009  45 aws_instance.web1: IMDSv2 not enforced (main.tf:37 http_tokens = optional)
  [MEDIUM  ] TF010  40 aws_cloudtrail.main: CloudTrail not multi-region or no log validation (data.tf:39 is_multi_region_trail / enable_log_file_validation not both true)
```

## Architecture

`parser.py` (HCL reader) -> `rules.py` (10 rules) -> `cli.py` (correlation of security groups with instances) -> `report.py` (JSON, HTML, CSV). Weights live in `config.yaml`.

## What I'd do as a cloud analyst

Fail the CI pipeline on CRITICAL, fix secrets first (rotate them, since they are already in git history), then open ports, then encryption. The sample values are lab examples, not real.

## Limitations

- Regex based HCL reader: no modules, `for_each`, `count` or variable evaluation.
- AWS only. Policies inside heredocs are matched with simple patterns.

## Next steps

Add Azure and GCP rules, read `terraform show -json` plans, SARIF output for GitHub code scanning.

## Tests

`python -m pytest -q` runs 11 tests: parser, nested blocks, each rule on the sample, clean resources stay clean, exposure bonus, secret not echoed, CLI exit code and report files.

Satish R - https://www.linkedin.com/in/cybersatish
