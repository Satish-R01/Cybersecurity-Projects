# 36 - Git Secrets History Scanner

Leaked secrets in Git are one of the most common real breaches, and deleting the line in a later commit does not fix it because the secret stays in history. This tool reads a saved `git log -p` file, finds secrets (AWS key IDs, GitHub and Slack tokens, private keys, JWTs, database URLs with passwords, high-entropy `secret = "..."` values), follows each one across commits and tells you whether it is still in HEAD or only in history. Each secret gets a score, a P1-P4 priority, who added it first and what to do.

It reads files only. Nothing is cloned, contacted or validated online. All secrets in the samples are invented and do not work, and the report always **redacts** the value (first 4 characters only). Lab use only (permission ke bina use mat karo) - scan only repos you own or may test.

## What it does

- Pattern detectors (7 types) with CWE mapping (CWE-798 hardcoded credentials, CWE-321 hardcoded key) and MITRE ATT&CK T1552.001 (Credentials in Files).
- False-positive control: placeholders (`changeme`, `your_api_key_here`, `${VAR}`), low-entropy values (Shannon entropy), lock files, and JWTs that do not decode.
- Lifecycle: the same secret in many commits/files is one item (matched by hash, never stored in clear). Status is `still in HEAD` or `removed but still in git history`.
- Scoring: severity points + exposure bonus (HEAD, history only, public repo flag), halved for test/fixture paths. Output: terminal, JSON, CSV, HTML. Exit code 1 for P1/P2.

## Architecture

`leakscan/parser.py` (git log -p reader, keeps lines that start with dashes, like a PEM header) -> `detectors.py` (patterns, entropy, placeholders, JWT decode, redaction) -> `lifecycle.py` (join across commits, score, priority) -> `report.py`, `cli.py`, `config.yaml`.

## How to run

```bash
git clone https://github.com/Satish-R01/Cybersecurity-Projects.git
cd Cybersecurity-Projects/36-Git-Secrets-History-Scanner
pip install -r requirements.txt
python make_samples.py                         # optional, rebuilds the fake history
python -m leakscan samples/history.diff -o output
# on your own repo: git log -p > history.diff && python -m leakscan history.diff --public
python -m pytest -q
```

## Output on the sample

The fake repo has 4 commits: deploy scripts with an AWS key ID and PEM key that were later removed, settings with a database URL, JWT and GitHub token, a Slack token in a CI script, placeholders in a README (must be ignored) and a test fixture token (lower score).

```
4 commits, 9 secrets
P2  60 github_token     still in HEAD                      ghp_************************************  first: a3f9c0d5e8 (Asha)
P2  50 aws_access_key_id removed but still in git history   AKIA****************  first: 0d1e2f3a4b (Meera)
P2  50 private_key      removed but still in git history   [private key block]  first: 0d1e2f3a4b (Meera)
P2  45 db_url_password  still in HEAD                      Tr0u************  first: a3f9c0d5e8 (Asha)
P2  45 jwt              still in HEAD                      eyJh******************************************************************************  first: a3f9c0d5e8 (Asha)
P2  45 slack_token      still in HEAD                      xoxb**************************************  first: b7d4e2a190 (Ravi)
P3  30 generic_secret   still in HEAD                      djan**************************  first: a3f9c0d5e8 (Asha)
P3  30 github_token     still in HEAD                      ghp_************************************  first: b7d4e2a190 (Ravi)
P4  15 generic_secret   still in HEAD                      test*************  first: b7d4e2a190 (Ravi)
```

## What I'd do as L1

1. P1/P2 still in HEAD: rotate the secret first, then remove it from the code and history (`git filter-repo`).
2. Removed but in history: still treat as leaked, anyone who cloned has it. Rotate.
3. Test paths: confirm it is a fake before closing.

## Limitations

Does not check whether a secret is still valid (would need online calls). Regex and entropy rules miss unusual formats and encoded secrets. Only added/removed lines are seen, not binary files. Branch and rename tracking is not handled.

## Tests

15 tests: each detector with positive and negative cases, placeholders, entropy, JWT validity, redaction, dash-prefixed lines in diffs, lifecycle (removed, head, test path, public bonus, duplicates), sample end to end with no clear-text secret in reports, bad input.

---
Satish R - https://www.linkedin.com/in/cybersatish
