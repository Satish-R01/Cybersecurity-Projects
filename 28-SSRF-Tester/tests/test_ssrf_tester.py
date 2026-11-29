import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import lab_app
import ssrf_tester as st

HERE = os.path.dirname(os.path.abspath(__file__))
PAYLOADS = os.path.join(HERE, "..", "samples", "payloads.txt")


@pytest.fixture()
def base():
    srv = lab_app.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def labels(rep):
    return {f["label"]: f for f in rep["findings"]}


def test_load_payloads_skips_comments():
    items = st.load_payloads(PAYLOADS)
    assert any(i["label"] == "aws metadata" for i in items)
    assert not any(i["category"].startswith("#") for i in items)


def test_load_payloads_ignores_bad_lines(tmp_path):
    p = tmp_path / "p.txt"
    p.write_text("# c\n\nmetadata|aws|http://169.254.169.254/\nbroken line\n")
    items = st.load_payloads(str(p))
    assert len(items) == 1 and items[0]["payload"] == "http://169.254.169.254/"


def test_build_url_encodes_payload():
    url = st.build_url("http://x/fetch", "url", "http://a/b?c=d")
    assert url == "http://x/fetch?url=http%3A%2F%2Fa%2Fb%3Fc%3Dd"
    assert st.build_url("http://x/fetch?a=1", "url", "z").startswith("http://x/fetch?a=1&url=")


def test_judge_needs_signature_not_in_baseline():
    item = {"category": "metadata", "label": "x", "payload": "p"}
    assert st.judge(item, 200, "ami-id\nhostname", "nothing")[0] == "high"
    assert st.judge(item, 200, "ami-id", "ami-id is in the baseline") is None


def test_judge_error_leak_is_info():
    item = {"category": "private", "label": "x", "payload": "p"}
    risk, ev = st.judge(item, 502, "Error: connection timed out", "ok")
    assert risk == "info" and "timed out" in ev


def test_unprotected_endpoint_leaks_everything(base):
    rep = st.run(base + "/fetch", "url", st.load_payloads(PAYLOADS))
    f = labels(rep)
    assert f["localhost"]["risk"] == "high"
    assert f["aws metadata"]["risk"] == "high"
    assert "AccessKeyId" in f["aws role credentials"]["evidence"]
    assert f["file passwd"]["risk"] == "high"
    assert f["ssh on localhost"]["risk"] == "medium"
    assert rep["blocked"] == 0


def test_weak_blocklist_is_bypassed(base):
    rep = st.run(base + "/fetch2", "url", st.load_payloads(PAYLOADS))
    f = labels(rep)
    # the words are blocked ...
    assert "127.0.0.1" not in f and "aws metadata" not in f
    # ... but other ways to write the same address are not
    for name in ("short ip 127.1", "decimal ip", "hex ip", "octal ip", "ipv6 loopback"):
        assert f[name]["risk"] == "high"
    assert f["aws metadata decimal"]["risk"] == "high"
    assert f["file passwd upper case"]["risk"] == "high"
    assert rep["blocked"] > 0


def test_fixed_endpoint_has_no_findings(base):
    rep = st.run(base + "/fetch3", "url", st.load_payloads(PAYLOADS))
    assert rep["findings"] == []
    assert rep["blocked"] == rep["tried"]


def test_high_findings_sorted_first(base):
    rep = st.run(base + "/fetch", "url", st.load_payloads(PAYLOADS))
    assert rep["findings"][0]["risk"] == "high"
    assert rep["findings"][-1]["risk"] == "info"


def test_gcp_metadata_needs_header_so_it_is_not_reported(base):
    rep = st.run(base + "/fetch", "url", st.load_payloads(PAYLOADS))
    assert "gcp metadata" not in labels(rep)


def test_unreachable_target_raises():
    with pytest.raises(RuntimeError):
        st.run("http://127.0.0.1:1/fetch", "url", [])


def test_refuses_remote_host():
    with pytest.raises(SystemExit):
        st.check_target("http://example.com/fetch", False)
    st.check_target("http://example.com/fetch", True)


def test_lab_resolver_understands_ip_tricks():
    for h in ("127.1", "2130706433", "0x7f000001", "0177.0.0.1", "localtest.me", "[::1]"):
        assert lab_app.resolve(h) == "127.0.0.1"
    assert lab_app.is_private("http://2852039166/")
    assert not lab_app.is_private("http://93.184.216.34/")


def test_main_exit_code_and_json(base, capsys):
    code = st.main([base + "/fetch", "--payloads", PAYLOADS, "--json"])
    assert code == 1
    assert '"findings"' in capsys.readouterr().out
    assert st.main([base + "/fetch3", "--payloads", PAYLOADS]) == 0
