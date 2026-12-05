import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from timeline import build, cli, config, parsers, report, stages  # noqa: E402

S = os.path.join(ROOT, "samples")
CFG = config.load()


def web(ip, t, url="/", status=200, size=500, ua="Mozilla"):
    return {"t": t, "ts": "2026-01-01T00:00:%02dZ" % (t % 60), "ip": ip, "source": "web", "url": url, "status": status, "bytes": size, "ua": ua}


def ssh(ip, t, ok, user="root"):
    return {"t": t, "ts": "2026-01-01T00:00:%02dZ" % (t % 60), "ip": ip, "source": "ssh", "ok": ok, "user": user}


def test_parsers_read_samples():
    w, b1 = parsers.parse_access(os.path.join(S, "access.log"))
    a, b2 = parsers.parse_auth(os.path.join(S, "auth.log"))
    f, b3 = parsers.parse_firewall(os.path.join(S, "firewall.csv"))
    assert (b1, b2, b3) == (0, 0, 0) and w and a and f


def test_bad_line_counted(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("garbage line\n")
    assert parsers.parse_access(str(p))[1] == 1


def test_scanner_agent_is_recon():
    h = stages.stage_hits([web("1.2.3.4", 1, "/x", 404, 100, "sqlmap/1.7")], CFG)
    assert h[0]["stage"] == "recon"


def test_few_404s_not_recon():
    assert not stages.stage_hits([web("1.2.3.4", i, "/x", 404) for i in range(3)], CFG)


def test_url_encoded_sqli_found():
    h = stages.stage_hits([web("1.2.3.4", 1, "/s?q=1+UNION+SELECT+a,b")], CFG)
    assert h[0]["stage"] == "exploit"


def test_typo_then_success_is_not_attack():
    ev = [ssh("5.5.5.5", 1, False, "alice"), ssh("5.5.5.5", 2, False, "alice"), ssh("5.5.5.5", 3, True, "alice")]
    assert not stages.stage_hits(ev, CFG)


def test_brute_force_then_success():
    ev = [ssh("5.5.5.5", i, False) for i in range(10)] + [ssh("5.5.5.5", 20, True, "deploy")]
    st = [h["stage"] for h in stages.stage_hits(ev, CFG)]
    assert st == ["credential_access", "initial_access"]


def test_internal_ips_skipped():
    ev = [web("10.0.0.5", i, "/x", 404, 100, "nikto") for i in range(30)]
    assert build.build(ev, CFG) == []


def test_end_to_end_sample():
    summary, att = cli.analyze(CFG, os.path.join(S, "access.log"), os.path.join(S, "auth.log"), os.path.join(S, "firewall.csv"))
    top = att[0]
    assert top["ip"] == "203.0.113.50" and top["chain"] and top["level"] == "Critical"
    assert [s["stage"] for s in top["stages"]] == CFG["stage_order"]
    assert {a["ip"] for a in att} == {"203.0.113.50", "203.0.113.99", "192.0.2.77"}
    assert all(a["level"] == "Low" for a in att[1:])


def test_reports_and_exit(tmp_path):
    args = ["--web", os.path.join(S, "access.log"), "--auth", os.path.join(S, "auth.log"), "--fw", os.path.join(S, "firewall.csv"), "-o", str(tmp_path)]
    assert cli.main(args) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert d["attackers"][0]["stages"][0]["mitre"] == "T1595"
    assert "203.0.113.50" in open(tmp_path / "report.html").read()
