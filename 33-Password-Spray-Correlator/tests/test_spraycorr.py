import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from spraycorr import cli, config, correlate, detectors, parser

HERE = os.path.dirname(__file__)
AUTH = os.path.join(HERE, "..", "samples", "auth.jsonl")
GEO = os.path.join(HERE, "..", "samples", "geo.csv")
T0 = datetime(2026, 12, 6, 9, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))


@pytest.fixture
def cfg():
    return config.load()


@pytest.fixture
def geo():
    return parser.load_geo(GEO)


def ev(m, user="u1", ip="203.0.113.5", result="fail", ua="x", proto="web", source="m365"):
    return {"_t": T0 + timedelta(minutes=m), "time": "", "user": user, "ip": ip, "result": result, "user_agent": ua,
            "protocol": proto, "source": source}


def test_spray_many_users_few_tries(cfg):
    es = [ev(i, user="u%d" % i) for i in range(10)]
    f = list(detectors.spray(es, cfg))
    assert len(f) == 1 and len(f[0]["users"]) == 10


def test_brute_force_on_one_user_is_not_spray(cfg):
    es = [ev(i) for i in range(30)]
    assert not list(detectors.spray(es, cfg))
    assert len(list(detectors.brute(es, cfg))) == 1


def test_spray_outside_window_not_flagged(cfg):
    es = [ev(i * 20, user="u%d" % i) for i in range(10)]
    assert not list(detectors.spray(es, cfg))


def test_distributed_needs_many_ips(cfg):
    es = [ev(i, user="u%d" % (i % 9), ip="198.51.100.%d" % (10 + i % 5), ua="bot") for i in range(15)]
    assert len(list(detectors.distributed(es, cfg))) == 1
    few = [ev(i, user="u%d" % i, ip="198.51.100.10", ua="bot") for i in range(12)]
    assert not list(detectors.distributed(few, cfg))


def test_mfa_fatigue_needs_approve_after_denies(cfg):
    es = [ev(i, result="mfa_denied") for i in range(5)]
    assert not list(detectors.fatigue(es, cfg))
    es.append(ev(6, result="mfa_approved"))
    assert len(list(detectors.fatigue(es, cfg))) == 1


def test_impossible_travel_and_same_country(cfg, geo):
    es = [ev(0, result="success", ip="192.0.2.5"), ev(30, result="success", ip="198.51.100.200")]
    assert len(list(detectors.travel(es, cfg, geo))) == 1
    ok = [ev(0, result="success", ip="192.0.2.5"), ev(30, result="success", ip="192.0.2.6")]
    assert not list(detectors.travel(ok, cfg, geo))
    slow = [ev(0, result="success", ip="192.0.2.5"), ev(60 * 20, result="success", ip="198.51.100.200")]
    assert not list(detectors.travel(slow, cfg, geo))


def test_success_from_attacker_ip_and_legacy(cfg):
    es = [ev(1, user="v", result="success", proto="imap")]
    kinds = [x["type"] for x in detectors.follow_ups(es, {"203.0.113.5"}, cfg)]
    assert kinds == ["compromise", "legacy"]
    assert not list(detectors.follow_ups(es, {"192.0.2.9"}, cfg))


def test_incident_without_success_is_not_critical(cfg, geo):
    es = [ev(i, user="u%d" % i) for i in range(10)]
    incs = correlate.build(detectors.run_all(es, cfg, geo), cfg, geo)
    assert incs[0]["severity"] == "high" and incs[0]["accounts_to_reset"] == []


def test_success_makes_incident_critical(cfg, geo):
    es = [ev(i, user="u%d" % i) for i in range(10)] + [ev(20, user="u3", result="success")]
    inc = correlate.build(detectors.run_all(es, cfg, geo), cfg, geo)[0]
    assert inc["severity"] == "critical" and inc["accounts_to_reset"] == ["u3"]


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"x":1}\nnot json\n{"time":"2026-12-06T09:00:00+05:30","source":"vpn","user":"a","ip":"999.1.1.1","result":"fail"}\n')
    assert parser.load_auth(str(p)) == ([], 3)


def test_sample_end_to_end(cfg, tmp_path):
    summary, incs = cli.analyze(AUTH, GEO, cfg)
    assert summary["bad_lines"] == 0
    by = {i["actor"]: i for i in incs}
    big = by["203.0.113.0/24"]
    assert {"spray", "fatigue", "compromise", "legacy"} <= set(big["stages"])
    assert big["accounts_to_reset"] == ["a.shah@example.test", "m.rao@example.test"]
    assert by["198.51.100.0/24"]["stages"][0] == "distributed"
    assert by["192.0.2.0/24"]["severity"] == "medium"
    assert by["user:k.iyer@example.test"]["stages"] == ["travel"]
    assert cli.main([AUTH, GEO, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert len(data["incidents"]) == len(incs)
    assert "m.rao@example.test" in (tmp_path / "accounts_to_reset.csv").read_text()
    assert (tmp_path / "report.html").exists()


def test_cli_missing_file(tmp_path):
    assert cli.main([str(tmp_path / "nope.jsonl"), GEO, "-o", str(tmp_path)]) == 2
