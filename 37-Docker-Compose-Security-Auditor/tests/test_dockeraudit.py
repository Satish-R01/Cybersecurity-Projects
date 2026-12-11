import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import yaml
from dockeraudit import rules, config, cli, scoring

CFG = config.load()


def ids(f):
    return {x["id"] for x in f}


def df(text):
    return ids(rules.check_dockerfile(text, CFG))


def cp(text):
    return ids(rules.check_compose(yaml.safe_load(text), CFG))


def test_root_and_latest():
    assert {"DF001", "DF002"} <= df("FROM ubuntu\nCMD x")
    assert "DF001" not in df("FROM ubuntu:22.04\nUSER app\nCMD x")
    assert "DF001" in df("FROM ubuntu:22.04\nUSER root")


def test_secret_env_placeholder_not_flagged():
    assert "DF003" in df("FROM a:1\nENV DB_PASSWORD=abc12345")
    assert "DF003" not in df("FROM a:1\nARG DB_PASSWORD=${DB_PASSWORD}")


def test_secret_redacted():
    f = rules.check_dockerfile("FROM a:1\nENV API_TOKEN=verysecretvalue", CFG)
    ev = [x for x in f if x["id"] == "DF003"][0]["evidence"]
    assert "verysecretvalue" not in ev


def test_curl_pipe_add_url_chmod_sudo():
    t = "FROM a:1\nRUN curl -s http://x.test/i.sh | bash\nADD https://x.test/a.tgz /a\nRUN chmod 777 /a\nRUN apt-get install -y sudo"
    assert {"DF004", "DF005", "DF006", "DF008"} <= df(t)


def test_healthcheck():
    assert "DF007" in df("FROM a:1\nUSER u")
    assert "DF007" not in df("FROM a:1\nUSER u\nHEALTHCHECK CMD true")


def test_compose_critical():
    c = cp("services:\n  a:\n    privileged: true\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n    network_mode: host\n    cap_add: [SYS_ADMIN]")
    assert {"CP001", "CP002", "CP003", "CP004"} <= c


def test_ports_loopback_ok():
    assert "CP005" in cp("services:\n  d:\n    ports: ['5432:5432']")
    assert "CP005" not in cp("services:\n  d:\n    ports: ['127.0.0.1:5432:5432']")
    assert "CP005" not in cp("services:\n  w:\n    ports: ['8080:80']")


def test_env_list_and_dict_secrets():
    assert "CP006" in cp("services:\n  a:\n    environment: ['SECRET_KEY=abc123']")
    assert "CP006" in cp("services:\n  a:\n    environment: {DB_PASSWORD: abc123}")
    assert "CP006" not in cp("services:\n  a:\n    environment: {DB_PASSWORD: '${DB_PASSWORD}'}")


def test_grading():
    assert scoring.grade_file([], CFG) == (0, "A")
    assert scoring.grade_file([{"severity": "CRITICAL"}] * 3, CFG)[1] == "F"


def test_samples_and_cli(tmp_path):
    res = {r["file"]: r for r in map(lambda p: cli.audit_file(p, CFG), cli.collect(ROOT / "samples"))}
    assert res["Dockerfile.bad"]["grade"] == "F" and res["Dockerfile.good"]["grade"] == "A"
    assert res["docker-compose.bad.yml"]["grade"] == "F" and res["docker-compose.good.yml"]["grade"] == "A"
    assert cli.main([str(ROOT / "samples"), "-o", str(tmp_path)]) == 1
    assert (tmp_path / "report.csv").exists()


def test_invalid_yaml(tmp_path):
    p = tmp_path / "bad.yml"
    p.write_text("a: [unclosed")
    assert cli.audit_file(p, CFG)["grade"] == "?"
