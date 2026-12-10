"""Builds samples/history.diff: a fake `git log -p` of a lab repo with fake leaked secrets (all invented, none work)."""
import os

AWS = "AKIA" + "LABFAKE012345678"           # 20 chars, invented
GH = "ghp_" + "LabFakeTokenNotReal0123456789abcdefgh"[:36]
SLACK = "xo" + "xb-LabFakeSlackTokenNotReal-AbCdEfGhIjKl"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWItdXNlciIsInJvbGUiOiJhZG1pbiJ9.LabFakeSignature"
DBPW = "postgres://app:Tr0ub4dor-lab-77@db.lab.example:5432/shop"
PK = "-----BEGIN RSA PRIVATE KEY-----"

commits = [
    ("c9e1a7f3b2", "Priya <priya@lab.example>", "Mon Dec 7 11:20:00 2026 +0530", "Remove old deploy key and AWS keys", [
        ("deploy/config.py", ["-AWS_KEY = '%s'" % AWS, "+AWS_KEY = os.environ['AWS_KEY']"]),
        ("keys/deploy.pem", ["-" + PK, "-LAB-FAKE-NOT-A-REAL-KEY"]),
    ]),
    ("b7d4e2a190", "Ravi <ravi@lab.example>", "Fri Dec 4 18:05:00 2026 +0530", "Add CI helper and README", [
        ("ci/notify.sh", ["+SLACK_TOKEN=\"%s\"" % SLACK]),
        ("README.md", ["+Set DB_PASSWORD='changeme-please' before running", "+api_key = 'your_api_key_here'"]),
        ("tests/fixtures/sample_env.py", ["+password = 'testpass-Zx81qLm9'", "+API_TOKEN = 'ghp_" + "TestFixtureTokenNotReal012345678abcd'"[:37]]),
    ]),
    ("a3f9c0d5e8", "Asha <asha@lab.example>", "Wed Dec 2 10:40:00 2026 +0530", "Add app settings and API client", [
        ("app/settings.py", ["+DATABASE_URL = '%s'" % DBPW, "+SECRET_KEY = 'django-insecure-q9X3vL0mZp72Tg'", "+DEBUG = True"]),
        ("app/client.py", ["+TOKEN = '%s'" % GH, "+JWT_TEST = '%s'" % JWT, "+retries = 3", "+name = 'abcdefghijkl'"]),
    ]),
    ("0d1e2f3a4b", "Meera <meera@lab.example>", "Mon Nov 30 09:00:00 2026 +0530", "Initial deploy scripts", [
        ("deploy/config.py", ["+AWS_KEY = '%s'" % AWS, "+REGION = 'ap-south-1'"]),
        ("keys/deploy.pem", ["+" + PK, "+LAB-FAKE-NOT-A-REAL-KEY"]),
        ("package-lock.json", ['+"integrity": "sha512-abcdefghijklmnop"']),
    ]),
]
out = []
for sha, author, date, msg, files in commits:
    out += ["commit " + sha + "0000000000000000000000000000", "Author: " + author, "Date:   " + date, "", "    " + msg, ""]
    for path, lines in files:
        out += ["diff --git a/%s b/%s" % (path, path), "index 111..222 100644", "--- a/" + path, "+++ b/" + path, "@@ -0,0 +1,%d @@" % len(lines)] + lines
out.append("")
os.makedirs("samples", exist_ok=True)
open("samples/history.diff", "w").write("\n".join(out))
print("samples/history.diff written")
