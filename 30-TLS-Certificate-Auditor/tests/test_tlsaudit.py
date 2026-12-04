import json
import os
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tlsaudit import checks, cli, config, scoring  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "tls_inventory.json")
CFG = config.load()
TODAY = date(2026, 12, 4)


def ep(**k):
    d = {"host": "a.lab.example", "port": 443, "protocols": ["TLSv1.2", "TLSv1.3"], "ciphers": ["ECDHE-RSA-AES128-GCM-SHA256"],
         "chain_complete": True, "hsts": True,
         "cert": {"cn": "a.lab.example", "sans": ["a.lab.example"], "issuer": "CA", "subject": "CN=a", "not_before": "2026-06-01",
                  "not_after": "2027-06-01", "key_type": "RSA", "key_bits": 2048, "sig_alg": "sha256WithRSAEncryption", "fingerprint": "x"}}
    cert = k.pop("cert", {})
    d.update(k)
    d["cert"].update(cert)
    return d


def rules(e):
    return {f["rule"] for f in checks.audit_endpoint(e, CFG, TODAY)}


def test_clean_endpoint():
    assert rules(ep()) == set()


def test_expired_and_expiring():
    assert "expired" in rules(ep(cert={"not_after": "2026-11-30", "not_before": "2025-12-01"}))
    assert "expiring" in rules(ep(cert={"not_after": "2026-12-20", "not_before": "2026-03-22"}))


def test_wildcard_matches_one_label_only():
    assert checks.host_matches("a.lab.example", ["*.lab.example"])
    assert not checks.host_matches("deep.a.lab.example", ["*.lab.example"])
    assert not checks.host_matches("lab.example", ["*.lab.example"])


def test_hostname_and_self_signed():
    r = rules(ep(cert={"sans": ["other.example"], "issuer": "CN=a", "subject": "CN=a"}))
    assert {"hostname", "self_signed"} <= r


def test_weak_crypto():
    r = rules(ep(cert={"key_bits": 1024, "sig_alg": "sha1WithRSAEncryption"}, protocols=["TLSv1.0"], ciphers=["RC4-SHA"]))
    assert {"weak_key", "weak_sig", "legacy_proto", "no_modern", "weak_cipher"} <= r


def test_ecdsa_small_key_not_flagged_as_rsa():
    assert "weak_key" not in rules(ep(cert={"key_type": "EC", "key_bits": 256}))


def test_long_validity_and_hsts():
    assert {"long_validity", "no_hsts"} <= rules(ep(hsts=False, cert={"not_before": "2025-01-01", "not_after": "2026-12-31"}))


def test_shared_certificate_counts():
    eps = [ep(cert={"fingerprint": "w"}) for _ in range(4)] + [ep()]
    assert checks.shared_certs(eps, CFG) == {"w": 4}


def test_priority_bumps_on_critical():
    fs = [{"severity": "critical"}]
    assert scoring.priority(30, fs) == "P2" and scoring.priority(30, []) == "P3"
    assert scoring.grade(0) == "A" and scoring.grade(100) == "F"


def test_sample_audit():
    res = cli.audit(SAMPLE, CFG)
    top = res["endpoints"][0]
    assert top["host"] == "old-intranet.lab.example" and top["priority"] == "P1" and top["fix_by"] == "2026-12-06"
    by = {e["host"]: e for e in res["endpoints"]}
    assert by["shop.lab.example"]["priority"] == "P2"
    assert any(f["rule"] == "hostname" for f in by["deep.a1.lab.example"]["findings"])
    assert by["www.lab.example"]["grade"] == "A"


def test_cli_exit_and_files(tmp_path):
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["with_findings"] == 13
    assert "TLS Certificate Audit" in open(tmp_path / "report.html").read()
    assert cli.main([SAMPLE, "--as-of", "2026-12-04", "-o", str(tmp_path)]) == 1
