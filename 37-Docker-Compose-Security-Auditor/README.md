# 37 - Docker Compose Security Auditor

Container misconfigurations (root user, privileged mode, the Docker socket mounted into a container, database ports open to the world, passwords in `ENV`) are some of the most common cloud findings. This tool reads saved `Dockerfile` and `docker-compose.yml` files and checks them against 16 rules mapped to the CIS Docker Benchmark and MITRE ATT&CK. Each file gets points and a grade A-F with a fix for every finding.

It only reads files. It never talks to Docker or any host. Secret values are always **redacted** in reports. All sample secrets are made up. Lab use only (permission ke bina use mat karo) - audit only files you own or may test.

## What it checks

- Dockerfile (DF001-DF008): root user, `latest` or unpinned image, secrets in ENV/ARG, `curl | bash`, `ADD` from URL, `chmod 777`, missing HEALTHCHECK, sudo in the image.
- Compose (CP001-CP008): privileged, docker.sock or host path mounts, host network/PID/IPC, dangerous capabilities (SYS_ADMIN...), sensitive ports (DB, Redis, Docker API) on all interfaces, secrets in environment, no resource limits, no read-only root / no-new-privileges.
- Placeholders such as `${DB_PASSWORD}` are not flagged. Ports bound to 127.0.0.1 are fine.
- Scoring: CRITICAL 40, HIGH 25, MEDIUM 10, LOW 4 points (capped at 100), grade bands in `config.yaml`. Output: terminal, JSON, CSV, HTML. Exit code 1 for grade D or F.

## Architecture

`dockeraudit/rules.py` (Dockerfile and compose rule engine) -> `scoring.py` -> `report.py` + `cli.py`, thresholds in `config.yaml`.

## How to run

```bash
pip install -r requirements.txt
python -m dockeraudit samples -o output
python -m pytest -q
```

## Output on the samples

```
Dockerfile.bad               grade=F points=100 findings= 9 critical=0
docker-compose.bad.yml       grade=F points=100 findings=14 critical=2
Dockerfile.good              grade=A points=  0 findings= 0 critical=0
docker-compose.good.yml      grade=A points=  0 findings= 0 critical=0
```

## What I would do as a tester

Fix CRITICAL first (privileged, docker.sock: a container with the socket is root on the host), then exposed database ports, then secrets (and rotate them, because ENV values stay in image layers), then hygiene.

## Limitations

Static text rules only: no image scanning, no multi-stage tracking, no compose `extends` or variable resolution. Rules are a subset of CIS.

## Tests

11 tests: each Dockerfile and compose rule (positive and negative), placeholders, redaction, loopback ports, list and dict environments, grading, sample files end to end, CLI exit code and invalid YAML.

---
Satish R - https://www.linkedin.com/in/cybersatish
