# 34 - IAM Policy Risk Auditor

Cloud breaches often start with one over-powerful identity. This tool reads saved AWS-style IAM identities and policy JSON, works out what each identity can really do, finds privilege escalation paths, missing MFA and risky role trust, and ranks identities by risk.

It reads files only. No cloud account is contacted. Samples use the AWS documentation account ID 111122223333 and invented names. Lab use only (permission ke bina use mat karo).

## What it finds

- Admin wildcard (`Action *` on `Resource *`): critical, high if an MFA condition exists (T1078.004).
- Service wildcards like `ec2:*` on every resource.
- Privilege escalation paths: CreatePolicyVersion, AttachUserPolicy, PassRole + RunInstances, PassRole + Lambda, UpdateAssumeRolePolicy, CreateAccessKey. Wildcards are expanded, so `ec2:*` counts as `ec2:RunInstances` (T1098, T1578, T1648).
- Console users without MFA, scored by how powerful they are.
- Role trust: any AWS principal (`*`) and external accounts without an ExternalId (T1199).
- Deny statements are ignored for allow-paths; rank score 0-100 per identity. Exit code 1 for high or critical.

## Architecture

`iamaudit/loader.py` (JSON + statement flattening), `checks.py`, `scoring.py`, `report.py`, `cli.py`, `config.yaml` (escalation recipes, own account, points).

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/34-IAM-Policy-Risk-Auditor
pip install -r requirements.txt
python -m iamaudit samples/identities.json samples/policies.json -o output
```

## Output on the sample data

```
7 identities, 8 policies, 12 findings
dev-ravi           score=100 critical priv-esc:PassRole + RunInstances, priv-esc:PassRole + Lambda, no-mfa, service-wildcard, service-wildcard, service-wildcard
intern-sam         score= 65 high     priv-esc:CreatePolicyVersion, no-mfa
ci-deployer        score= 40 high     priv-esc:PassRole + Lambda
public-role        score= 40 high     trust-anyone
admin-break-glass  score= 25 medium   admin-wildcard
vendor-access      score= 25 medium   trust-external-no-externalid
reports-reader     score=  0 clean    -
```

## What I'd do after this report

1. dev-ravi and intern-sam: remove `iam:PassRole` on `*` and `iam:CreatePolicyVersion`, enforce MFA.
2. public-role: fix the trust policy now, nobody should assume it anonymously.
3. vendor-access: add an ExternalId condition. ci-deployer: limit PassRole to the one role it needs.

## Limitations

Ignores resource-level scoping detail, permission boundaries, SCPs and NotAction. Escalation recipes are a short list in the config.

## Tests

11 tests: wildcard admin, MFA condition, deny, wildcard expansion, clean policy, MFA severity, trust, ExternalId, ranking, score cap, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
