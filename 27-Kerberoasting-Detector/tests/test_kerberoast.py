import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import kerberoast

ROOT = os.path.join(os.path.dirname(__file__), "..")
SAMPLE = os.path.join(ROOT, "samples", "events_4769.jsonl")


def ev(sec, svc, enc="0x17", user="mallory", ip="10.0.0.9", status="0x0"):
    return {"TimeCreated": f"2026-11-27T10:00:{sec:02d}", "EventID": 4769,
            "TargetUserName": user, "ServiceName": svc, "TicketEncryptionType": enc,
            "IpAddress": ip, "Status": status}


def test_aes_is_not_candidate():
    assert not kerberoast.is_candidate(ev(1, "HTTP/a", enc="0x12"))


def test_krbtgt_and_computer_ignored():
    assert not kerberoast.is_candidate(ev(1, "krbtgt"))
    assert not kerberoast.is_candidate(ev(1, "WS01$"))


def test_failed_request_ignored():
    assert not kerberoast.is_candidate(ev(1, "HTTP/a", status="0x1b"))


def test_high_when_many_spns():
    events = [ev(i, f"svc{i}/host") for i in range(6)]
    alerts = kerberoast.find_kerberoasting(events)
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["spn_count"] == 6


def test_single_rc4_not_alert():
    assert kerberoast.find_kerberoasting([ev(1, "HTTP/a")]) == []


def test_window_respected():
    events = [ev(0, "a/h"), ev(1, "b/h")]
    events[1]["TimeCreated"] = "2026-11-27T11:30:00"
    assert kerberoast.find_kerberoasting(events) == []


def test_sample_finds_dave_and_carol():
    alerts = kerberoast.find_kerberoasting(kerberoast.load_events(SAMPLE))
    got = {a["user"]: a["severity"] for a in alerts}
    assert got == {"dave": "HIGH", "carol": "MEDIUM"}


def test_cli_json_exit_code():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "kerberoast.py"), SAMPLE, "--json"],
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert '"dave"' in r.stdout
