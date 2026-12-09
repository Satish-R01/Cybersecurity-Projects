import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from webaudit import cli, config, parser, rules, scoring  # noqa: E402

CFG = config.load()
S = os.path.join(ROOT, "samples")


def ids(kind, text):
    ds = parser.parse_nginx(text) if kind == "nginx" else parser.parse_apache(text)
    return [f["id"] for f in rules.run(kind, ds, CFG)], ds


def test_nginx_parser_context_and_lines():
    ds = parser.parse_nginx("server {\n location /x {\n  alias /a/;\n }\n}\n")
    assert ds[0]["ctx"] == [("server", ""), ("location", "/x")] and ds[0]["line"] == 3


def test_detect_kind():
    assert parser.detect("server {\n}", "a.conf") == "nginx"
    assert parser.detect("ServerTokens Prod", "httpd.conf") == "apache"


def test_off_by_slash_alias():
    r, _ = ids("nginx", "server {\n server_tokens off;\n location /static {\n  alias /var/www/static/;\n }\n}\n")
    assert "WS-006" in r
    r, _ = ids("nginx", "server {\n server_tokens off;\n location /static/ {\n  alias /var/www/static/;\n }\n}\n")
    assert "WS-006" not in r


def test_tls_protocols_nginx_and_apache_minus_syntax():
    assert "WS-002" in ids("nginx", "ssl_protocols TLSv1 TLSv1.2;")[0]
    assert "WS-002" not in ids("nginx", "ssl_protocols TLSv1.2 TLSv1.3;")[0]
    assert "WS-002" in ids("apache", "SSLProtocol all")[0]
    assert "WS-002" not in ids("apache", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1")[0]


def test_negated_cipher_not_flagged():
    assert "WS-003" not in ids("nginx", "ssl_ciphers ECDHE+AESGCM:!RC4:!MD5;")[0]
    assert "WS-003" in ids("nginx", "ssl_ciphers HIGH:RC4;")[0]


def test_status_page_guarded_or_not():
    bad = "server {\n location /nginx_status {\n  stub_status;\n }\n}"
    good = "server {\n location /nginx_status {\n  stub_status;\n  allow 127.0.0.1;\n  deny all;\n }\n}"
    assert "WS-009" in ids("nginx", bad)[0] and "WS-009" not in ids("nginx", good)[0]


def test_hsts_only_required_with_tls():
    ds = parser.parse_nginx("server {\n listen 80;\n}")
    titles = [f["title"] for f in rules.headers("nginx", ds, CFG)]
    assert not any("Strict-Transport" in t for t in titles)


def test_listing_trace_override():
    r, _ = ids("apache", "TraceEnable On\n<Directory /x>\nOptions Indexes\nAllowOverride All\n</Directory>")
    assert {"WS-008", "WS-005", "WS-010"} <= set(r)
    assert "WS-005" not in ids("apache", "<Directory /x>\nOptions -Indexes\n</Directory>")[0]


def test_scoring_grades():
    assert scoring.score([], CFG) == (0, "A")
    assert scoring.score([{"severity": "critical"}] * 3, CFG)[1] == "F"


def test_samples_end_to_end(tmp_path):
    res = {r["file"]: r for r in (cli.audit_file(os.path.join(S, n), CFG) for n in os.listdir(S))}
    assert res["nginx_good.conf"]["findings"] == [] and res["apache_good.conf"]["findings"] == []
    assert res["nginx_bad.conf"]["grade"] == "F" and res["apache_bad.conf"]["grade"] == "F"
    assert cli.main([S, "-o", str(tmp_path)]) == 1
    assert len(json.load(open(tmp_path / "report.json"))["files"]) == 4 and (tmp_path / "report.html").exists()


def test_no_files_exit_2(tmp_path):
    assert cli.main([str(tmp_path), "-o", str(tmp_path / "o")]) == 2
