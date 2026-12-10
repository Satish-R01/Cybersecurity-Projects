import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from leakscan import cli, config, detectors, lifecycle, parser  # noqa: E402

CFG = config.load()
SAMPLE = os.path.join(ROOT, "samples", "history.diff")
AWS = "AKIA" + "LABFAKE012345678"


def kinds(line, path="app.py"):
    return [k[0] for k in detectors.scan_line(line, path, CFG)]


def test_aws_key_found_and_placeholder_ignored():
    assert kinds("KEY = '%s'" % AWS) == ["aws_access_key_id"]
    assert kinds("KEY = 'AKIAEXAMPLEEXAMPLE12'") == []


def test_generic_secret_needs_entropy_and_no_placeholder():
    assert kinds("SECRET_KEY = 'q9X3vL0mZp72TgWb'") == ["generic_secret"]
    assert kinds("password = 'aaaaaaaaaaaa'") == []
    assert kinds("password = 'changeme-please-now'") == []
    assert kinds("password = '${DB_PASSWORD}'") == []


def test_db_url_password_and_placeholder():
    assert kinds("u = 'postgres://app:Tr0ub4dor-lab-77@db.lab.example/x'") == ["db_url_password"]
    assert kinds("u = 'postgres://app:changeme@db/x'") == []


def test_jwt_needs_valid_payload():
    good = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWItdXNlciJ9.LabFakeSignature"
    assert kinds("t = '%s'" % good) == ["jwt"]
    assert kinds("t = 'eyJaaaaaaaaaa.eyJ!!!!!!!!!!.abcdef'") == []


def test_entropy_values():
    assert detectors.entropy("aaaa") == 0
    assert detectors.entropy("abcd") == 2.0


def test_redaction_never_shows_full_value():
    r = detectors.redact(AWS)
    assert r.startswith("AKIA") and AWS not in r and "*" in r


def test_lockfile_ignored():
    assert detectors.scan_line("password = 'q9X3vL0mZp72TgWb'", "package-lock.json", CFG) == []


def test_parser_keeps_lines_starting_with_dashes():
    text = "commit abc1234567\nAuthor: a <a@x>\nDate: d\n\n    msg\n\ndiff --git a/k b/k\n--- a/k\n+++ b/k\n@@ -1 +1 @@\n------BEGIN RSA PRIVATE KEY-----\n"
    c = parser.parse_history(text)
    assert c[0]["changes"] == [{"path": "k", "op": "del", "line": "-----BEGIN RSA PRIVATE KEY-----"}]


def commit(sha, op, line, path="app.py"):
    return {"sha": sha, "author": "a", "date": "d", "message": "m", "changes": [{"path": path, "op": op, "line": line}]}


def test_removed_secret_still_leaked():
    s = lifecycle.build([commit("2", "del", "K='%s'" % AWS), commit("1", "add", "K='%s'" % AWS)], CFG)
    assert s[0]["status"].startswith("removed") and s[0]["first_commit"]["sha"] == "1"


def test_head_secret_scores_higher_than_removed():
    head = lifecycle.build([commit("1", "add", "K='%s'" % AWS)], CFG)[0]
    gone = lifecycle.build([commit("2", "del", "K='%s'" % AWS), commit("1", "add", "K='%s'" % AWS)], CFG)[0]
    assert head["score"] > gone["score"]


def test_test_path_halves_score_and_public_adds():
    a = lifecycle.build([commit("1", "add", "K='%s'" % AWS, "tests/fixtures/a.py")], CFG)[0]
    b = lifecycle.build([commit("1", "add", "K='%s'" % AWS, "src/a.py")], CFG)[0]
    p = lifecycle.build([commit("1", "add", "K='%s'" % AWS, "src/a.py")], CFG, public_repo=True)[0]
    assert a["score"] < b["score"] < p["score"] and a["in_test_path"]


def test_only_removed_line_without_add_is_skipped():
    assert lifecycle.build([commit("2", "del", "K='%s'" % AWS)], CFG) == []


def test_same_secret_in_two_files_is_one_item():
    cs = [commit("1", "add", "K='%s'" % AWS, "a.py"), commit("2", "add", "K='%s'" % AWS, "b.py")]
    s = lifecycle.build(cs, CFG)
    assert len(s) == 1 and s[0]["paths"] == ["a.py", "b.py"]


def test_sample_end_to_end(tmp_path):
    res = cli.analyze(SAMPLE, CFG)
    by = {s["kind"] + ":" + s["status"][:7]: s for s in res["secrets"]}
    assert "aws_access_key_id:removed" in by and "private_key:removed" in by
    assert "slack_token:still i" in by
    assert not any("changeme" in s["preview"] or "your_api" in s["preview"] for s in res["secrets"])
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert "Tr0ub4dor-lab-77" not in json.dumps(data)
    assert (tmp_path / "report.html").exists() and (tmp_path / "report.csv").exists()


def test_cli_bad_input(tmp_path):
    p = tmp_path / "x.diff"
    p.write_text("not a git log")
    assert cli.main([str(p), "-o", str(tmp_path)]) == 2
    assert cli.main([str(tmp_path / "nope"), "-o", str(tmp_path)]) == 2
