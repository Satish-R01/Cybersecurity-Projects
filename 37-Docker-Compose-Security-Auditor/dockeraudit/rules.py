"""Rules for Dockerfiles and docker-compose files. id -> (title, severity, CIS Docker Benchmark, MITRE, fix)"""
import re

RULES = {
    "DF001": ("Container runs as root (no USER)", "HIGH", "CIS 4.1", "T1611", "Add a non-root USER before CMD"),
    "DF002": ("Unpinned or latest base image", "MEDIUM", "CIS 4.2", "T1195.002", "Pin a version tag or digest"),
    "DF003": ("Secret stored in ENV / ARG", "HIGH", "CIS 4.10", "T1552.001", "Use build secrets or a secrets manager"),
    "DF004": ("Remote script piped to a shell", "HIGH", "CIS 4.9", "T1195.002", "Download, verify checksum, then run"),
    "DF005": ("ADD from a remote URL", "MEDIUM", "CIS 4.9", "T1105", "Use COPY or curl with a checksum"),
    "DF006": ("World writable permissions (chmod 777)", "MEDIUM", "CIS 4.1", "T1222.002", "Use the least permissions needed"),
    "DF007": ("No HEALTHCHECK", "LOW", "CIS 4.6", "-", "Add a HEALTHCHECK"),
    "DF008": ("sudo installed in image", "LOW", "CIS 4.1", "T1548.003", "Remove sudo, run as the right user"),
    "CP001": ("Privileged container", "CRITICAL", "CIS 5.4", "T1611", "Remove privileged: true"),
    "CP002": ("Docker socket or sensitive host path mounted", "CRITICAL", "CIS 5.31", "T1611", "Do not mount the socket or host system paths"),
    "CP003": ("Host network / PID / IPC namespace", "HIGH", "CIS 5.9", "T1610", "Use bridge networks"),
    "CP004": ("Dangerous Linux capability added", "HIGH", "CIS 5.3", "T1611", "Drop all caps, add only what is needed"),
    "CP005": ("Sensitive port published on all interfaces", "HIGH", "CIS 5.13", "T1190", "Bind to 127.0.0.1 or use an internal network"),
    "CP006": ("Secret in environment values", "HIGH", "CIS 4.10", "T1552.001", "Use docker secrets / env_file outside git"),
    "CP007": ("No resource limits", "LOW", "CIS 5.10", "T1496", "Set mem_limit / cpus"),
    "CP008": ("Root filesystem not read-only / no no-new-privileges", "LOW", "CIS 5.12", "T1611", "read_only: true, security_opt no-new-privileges"),
}

PLACEHOLDER = re.compile(r"^\s*(\$\{.*\}|changeme|<.*>|\$[A-Z_]+|)\s*$", re.I)


def finding(rid, where, evidence):
    t, sev, cis, mitre, fix = RULES[rid]
    return {"id": rid, "title": t, "severity": sev, "cis": cis, "mitre": mitre, "fix": fix, "where": where, "evidence": evidence}


def redact(v):
    v = str(v)
    return v[:2] + "***" if len(v) > 2 else "***"


def check_dockerfile(text, cfg):
    out = []
    lines = [(i + 1, l.strip()) for i, l in enumerate(text.splitlines()) if l.strip() and not l.strip().startswith("#")]
    from_lines = [(n, l) for n, l in lines if l.upper().startswith("FROM ")]
    for n, l in from_lines:
        img = l.split()[1]
        if img.lower() != "scratch" and ("@sha256:" not in img) and (":" not in img or img.endswith(":latest")):
            out.append(finding("DF002", f"line {n}", l))
    users = [(n, l.split(None, 1)[1].strip()) for n, l in lines if l.upper().startswith("USER ")]
    if not users or users[-1][1].split(":")[0] in ("root", "0"):
        out.append(finding("DF001", "Dockerfile", "last USER is root" if users else "no USER instruction"))
    for n, l in lines:
        u = l.upper()
        if u.startswith(("ENV ", "ARG ")):
            body = l.split(None, 1)[1]
            k, _, v = body.replace("=", " ", 1).partition(" ")
            if any(w in k.lower() for w in cfg["secret_words"]) and not PLACEHOLDER.match(v.strip().strip('"')):
                out.append(finding("DF003", f"line {n}", f"{k}={redact(v.strip().strip(chr(34)))}"))
        if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(sh|bash)", l):
            out.append(finding("DF004", f"line {n}", l[:80]))
        if u.startswith("ADD ") and re.search(r"https?://", l):
            out.append(finding("DF005", f"line {n}", l[:80]))
        if re.search(r"chmod\s+(-R\s+)?0?777", l):
            out.append(finding("DF006", f"line {n}", l[:80]))
        if re.search(r"(apt-get|apk|yum)\s+(-y\s+)?(install|add)[^&]*\bsudo\b", l):
            out.append(finding("DF008", f"line {n}", l[:80]))
    if not any(l.upper().startswith("HEALTHCHECK") for _, l in lines):
        out.append(finding("DF007", "Dockerfile", "no HEALTHCHECK"))
    return out


def _env_items(env):
    if isinstance(env, dict):
        return [(str(k), "" if v is None else str(v)) for k, v in env.items()]
    return [tuple((e.split("=", 1) + [""])[:2]) for e in env or []]


def check_compose(doc, cfg):
    out = []
    for name, s in (doc.get("services") or {}).items():
        w = f"service {name}"
        if s.get("privileged"):
            out.append(finding("CP001", w, "privileged: true"))
        for v in s.get("volumes") or []:
            src = (v if isinstance(v, str) else v.get("source", "")).split(":")[0]
            if src in cfg["sensitive_mounts"]:
                out.append(finding("CP002", w, f"mounts {src}"))
        for key in ("network_mode", "pid", "ipc"):
            if s.get(key) == "host":
                out.append(finding("CP003", w, f"{key}: host"))
        for c in s.get("cap_add") or []:
            if c in cfg["dangerous_caps"]:
                out.append(finding("CP004", w, f"cap_add {c}"))
        for p in s.get("ports") or []:
            ps = str(p).split(":")
            host_ip = ps[0] if len(ps) == 3 else None
            cport = ps[-1].split("/")[0]
            if cport.isdigit() and int(cport) in cfg["sensitive_ports"] and host_ip not in ("127.0.0.1", "localhost"):
                out.append(finding("CP005", w, f"port {p} open on all interfaces"))
        for k, v in _env_items(s.get("environment")):
            if any(x in k.lower() for x in cfg["secret_words"]) and not PLACEHOLDER.match(v):
                out.append(finding("CP006", w, f"{k}={redact(v)}"))
        if not (s.get("mem_limit") or s.get("cpus") or (s.get("deploy") or {}).get("resources")):
            out.append(finding("CP007", w, "no mem_limit / cpus"))
        if not s.get("read_only") or "no-new-privileges:true" not in (s.get("security_opt") or []):
            out.append(finding("CP008", w, "read_only or no-new-privileges missing"))
    return out
