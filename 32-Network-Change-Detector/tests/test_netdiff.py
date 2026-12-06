import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from netdiff import cli, config, diff, model, score

S = os.path.join(os.path.dirname(__file__), "..", "samples")
OLD, NEW = os.path.join(S, "scan-baseline.json"), os.path.join(S, "scan-current.json")


@pytest.fixture(scope="module")
def cfg():
    return config.load()


def host(ip, mac="00:1a:2b:00:00:01", ports=(), name="h"):
    return {"ip": ip, "mac": mac, "hostname": name, "ports": {(p[0], "tcp"): {"port": p[0], "service": "x", "product": p[1], "version": p[2]} for p in ports}}


def rules(old, new, cfg):
    return sorted(f["rule"] for f in diff.compare(old, new, cfg))


def test_identical_scans_have_no_changes(cfg):
    o, _, _ = model.load_scan(OLD)
    assert diff.compare(o, o, cfg) == []


def test_new_risky_port_on_existing_host(cfg):
    o = {"10.0.0.5": host("10.0.0.5")}
    n = {"10.0.0.5": host("10.0.0.5", ports=[(3389, "RDP", "")])}
    f = diff.compare(o, n, cfg)
    assert f[0]["rule"] == "risky_port_opened" and f[0]["severity"] == "high"


def test_approved_change_ticket_is_low(cfg):
    o = {"10.20.0.30": host("10.20.0.30")}
    n = {"10.20.0.30": host("10.20.0.30", ports=[(8443, "nginx", "1")])}
    f = diff.compare(o, n, cfg)[0]
    assert f["rule"] == "port_opened_approved" and f["ticket"] == "CHG-1042"


def test_version_downgrade_vs_upgrade(cfg):
    o = {"a": host("a", ports=[(22, "SSH", "9.2")])}
    assert rules(o, {"a": host("a", ports=[(22, "SSH", "9.6")])}, cfg) == ["version_upgrade"]
    assert rules(o, {"a": host("a", ports=[(22, "SSH", "8.9")])}, cfg) == ["version_downgrade"]
    assert rules(o, {"a": host("a", ports=[(22, "Dropbear", "9.2")])}, cfg) == ["product_changed"]


def test_rogue_vs_unlisted_fleet_mac(cfg):
    n = {"x": host("x", mac="b8:27:eb:00:00:01")}
    assert rules({}, n, cfg) == ["rogue_host"]
    n2 = {"x": host("x", mac="00:1a:2b:ff:ff:ff")}
    assert rules({}, n2, cfg) == ["new_host"]


def test_moved_device_is_one_finding_not_two(cfg):
    o = {"10.0.0.1": host("10.0.0.1", mac="00:1a:2b:00:00:09")}
    n = {"10.0.0.2": host("10.0.0.2", mac="00:1a:2b:00:00:09")}
    assert rules(o, n, cfg) == ["ip_changed"]


def test_duplicate_mac_and_mac_change(cfg):
    n = {"a": host("a", mac="00:1a:2b:00:00:02"), "b": host("b", mac="00:1a:2b:00:00:02")}
    assert "duplicate_mac" in rules({"a": host("a", mac="00:1a:2b:00:00:02"), "b": host("b", mac="00:1a:2b:00:00:03")}, n, cfg)
    assert "mac_changed" in rules({"a": host("a", mac="00:1a:2b:00:00:02")}, {"a": host("a", mac="de:ad:be:ef:00:01")}, cfg)


def test_missing_critical_host_is_high(cfg):
    f = diff.compare({"10.20.0.10": host("10.20.0.10")}, {}, cfg)[0]
    assert f["rule"] == "host_missing" and f["severity"] == "high"


def test_critical_asset_multiplier(cfg):
    fs = [{"rule": "r", "severity": "high", "host": "10.20.0.10", "message": "", "mitre": ""},
          {"rule": "r", "severity": "high", "host": "10.9.9.9", "message": "", "mitre": ""}]
    h = {x["host"]: x for x in score.score_hosts(fs, cfg)}
    assert h["10.20.0.10"]["score"] > h["10.9.9.9"]["score"]


def test_sample_end_to_end(cfg):
    r = cli.analyze(OLD, NEW, cfg)
    top = r["hosts"][0]
    assert top["host"] == "10.20.0.11" and top["level"] == "critical"
    assert r["summary"]["drift_level"] in ("high", "critical")
    all_rules = {f["rule"] for h in r["hosts"] for f in h["findings"]}
    assert {"rogue_host", "mac_changed", "version_downgrade", "port_opened_approved", "ip_changed", "host_missing"} <= all_rules
    assert not any(f["rule"] == "host_missing" and f["host"] == "10.20.0.51" for h in r["hosts"] for f in h["findings"])


def test_bad_input_warnings(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"hosts": [{"mac": "x"}, {"ip": "1.1.1.1", "ports": [{"port": 80, "state": "closed"}]}]}))
    hosts, _, warn = model.load_scan(str(p))
    assert warn and hosts["1.1.1.1"]["ports"] == {}


def test_cli_reports(tmp_path):
    assert cli.main([OLD, NEW, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["summary"]["changes"] >= 10
    rows = list(csv.reader(open(tmp_path / "changes.csv")))
    assert rows[0][0] == "host" and len(rows) > 10
    assert (tmp_path / "report.html").exists()
