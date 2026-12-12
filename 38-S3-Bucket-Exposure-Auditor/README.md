# 38 - S3 Bucket Exposure Auditor

## What it does

Reads saved S3 bucket configuration (one JSON per bucket: ACL grants, bucket policy, Block Public Access settings, default encryption, versioning, logging, data classification) and works out which buckets are **really** exposed, not just which settings look odd. For example a public ACL only counts when `IgnorePublicAcls` is off, and a `Principal: *` policy is fine when it has an `aws:PrincipalOrgID` condition or `RestrictPublicBuckets` is on. Scores are multiplied by data classification (a restricted HR bucket is worse than a public website bucket), then every bucket gets a grade A-F. Maps to CIS AWS Foundations and MITRE T1530 (data from cloud storage).

## Checks

| Rule | Finding | Reference |
|---|---|---|
| S3001 | Public ACL grant | CIS AWS 2.1.5, MITRE T1530 |
| S3002 | Bucket policy allows everyone | CIS AWS 2.1.5, MITRE T1530 |
| S3003 | Block Public Access not fully enabled | CIS AWS 2.1.5 |
| S3004 | No default encryption | CIS AWS 2.1.1 |
| S3005 | Versioning off | CIS AWS 2.1.3 (ransomware / delete risk, T1485) |
| S3006 | Access logging off | CIS AWS 3.6 (detection gap) |
| S3007 | No TLS-only deny in policy | CIS AWS 2.1.2 |
| S3008 | Access for an untrusted AWS account | MITRE T1530, T1078.004 |
| S3009 | Wildcard s3:* action granted | Least privilege, CIS AWS 1.16 |

## How to run

```bash
pip install -r requirements.txt
python -m s3audit samples/buckets
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
buckets=6 findings=15
  lab-hr-records-backup      grade=F score=100
  lab-finance-reports        grade=D score=69
  lab-company-web-assets     grade=C score=38
  lab-app-logs               grade=B score=28
  lab-partner-share          grade=A score=0
  lab-secure-vault           grade=A score=0
    S3002 lab-hr-records-backup      [restricted] Allow s3:GetObject, s3:ListBucket for everyone with no condition
    S3001 lab-hr-records-backup      [restricted] AuthenticatedUsers has READ and IgnorePublicAcls is off
    S3008 lab-finance-reports        [confidential] account 999988887777 can s3:*
    S3009 lab-finance-reports        [confidential] s3:* granted to arn:aws:iam::999988887777:root
    S3002 lab-company-web-assets     [public] Allow s3:GetObject for everyone with no condition
    S3004 lab-hr-records-backup      [restricted] no default encryption configured
    S3007 lab-hr-records-backup      [restricted] no Deny on aws:SecureTransport=false
    S3001 lab-company-web-assets     [public] AllUsers has READ and IgnorePublicAcls is off
```

## Architecture

```
samples/buckets/*.json -> checks.audit_bucket (S3001-S3009, effective exposure logic)
                       -> classification multiplier -> per bucket grade
                       -> report.json / report.html / findings.csv
```

## What I'd do as L1 / cloud analyst

1. lab-hr-records-backup (F): block public access first, then check CloudTrail data events for GetObject from unknown IPs.
2. lab-finance-reports: ask the owner who account 999988887777 is. If nobody knows, remove it.
3. lab-company-web-assets: intended public, but move it behind CloudFront and enable Block Public Access.

## Limitations

- Works on exported JSON, it does not call AWS. All names, account IDs (AWS example account 111122223333) and org IDs are fake lab values.
- Condition handling is simple: any Condition on a public statement counts as restricting it.
- No object-level ACLs, access points or S3 Object Lambda.

## Next steps

Add `aws s3api` export script for your own account, Access Analyzer style findings and a trend between two exports.

## Tests

`python -m pytest -q` runs 9 tests: clean bucket, public ACL vs IgnorePublicAcls, public policy with and without condition, untrusted account and wildcard action, trusted account, hygiene rules, classification multiplier, broken JSON file, sample grades and CLI exit code.

Satish R - https://www.linkedin.com/in/cybersatish
