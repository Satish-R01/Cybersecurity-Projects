"""Rules. Each takes (kind, directives, cfg) and returns findings."""
import re

OWASP = "A05:2021 Security Misconfiguration"


def F(rid, sev, title, cwe, fix, d=None, line=0, detail=""):
    return {"id": rid, "severity": sev, "title": title, "cwe": cwe, "owasp": OWASP, "fix": fix,
            "line": d["line"] if d else line, "detail": detail or (("%s %s" % (d["name"], d["args"])) if d else "")}


def _get(ds, name):
    return [d for d in ds if d["name"].lower() == name.lower()]


def version_leak(kind, ds, cfg):
    if kind == "nginx":
        v = _get(ds, "server_tokens")
        if not v or v[-1]["args"] == "on":
            return [F("WS-001", "low", "Server version is shown", "CWE-200", "server_tokens off;", v[-1] if v else None, 0, "server_tokens not set (default on)")]
    else:
        out = []
        t = _get(ds, "ServerTokens")
        if not t or t[-1]["args"].lower() in ("full", "os", "minor", "minimal"):
            out.append(F("WS-001", "low", "Server version is shown", "CWE-200", "ServerTokens Prod", t[-1] if t else None, 0, "ServerTokens not Prod"))
        s = _get(ds, "ServerSignature")
        if s and s[-1]["args"].lower() == "on":
            out.append(F("WS-001", "low", "Server signature on error pages", "CWE-200", "ServerSignature Off", s[-1]))
        return out
    return []


def tls(kind, ds, cfg):
    out = []
    key = "ssl_protocols" if kind == "nginx" else "SSLProtocol"
    for d in _get(ds, key):
        toks = d["args"].split()
        on = [t.lstrip("+") for t in toks if not t.startswith("-")]
        off = [t[1:] for t in toks if t.startswith("-")]
        bad = [p for p in cfg["weak_protocols"] if p in on]
        if kind == "apache" and any(t.lower() == "all" for t in on):
            bad += [p for p in cfg["weak_protocols"] if p != "SSLv2" and p not in off and p not in bad]  # modern Apache has no SSLv2
        if bad:
            out.append(F("WS-002", "high", "Weak TLS protocols enabled: " + ", ".join(bad), "CWE-327", "Allow only TLSv1.2 and TLSv1.3", d))
    ckey = "ssl_ciphers" if kind == "nginx" else "SSLCipherSuite"
    for d in _get(ds, ckey):
        bad = [w for w in cfg["weak_cipher_words"] if re.search(r"(?<![!\-])\b%s\b" % w, d["args"])]
        if bad:
            out.append(F("WS-003", "high", "Weak ciphers allowed: " + ", ".join(bad), "CWE-326", "Use an AEAD list such as ECDHE+AESGCM:ECDHE+CHACHA20", d))
    return out


def headers(kind, ds, cfg):
    names = set()
    for d in _get(ds, "add_header" if kind == "nginx" else "Header"):
        parts = d["args"].split()
        for p in parts:
            names.add(p.strip("\"'").rstrip(":").lower())
    missing = [h for h in cfg["required_headers"] if h.lower() not in names]
    sev = {"Strict-Transport-Security": "medium", "Content-Security-Policy": "low"}
    out = []
    has_ssl = any(d["name"].lower() in ("ssl_certificate", "sslcertificatefile") for d in ds)
    for h in missing:
        if h == "Strict-Transport-Security" and not has_ssl:
            continue
        out.append(F("WS-004", sev.get(h, "medium"), "Missing security header " + h, "CWE-693", "add header %s" % h, line=0, detail="not set anywhere in the file"))
    return out


def listing(kind, ds, cfg):
    out = []
    if kind == "nginx":
        for d in _get(ds, "autoindex"):
            if d["args"] == "on":
                out.append(F("WS-005", "medium", "Directory listing on", "CWE-548", "autoindex off;", d))
    else:
        for d in _get(ds, "Options"):
            if re.search(r"(?<![-\w])\+?Indexes", d["args"]):
                out.append(F("WS-005", "medium", "Directory listing on", "CWE-548", "Options -Indexes", d))
    return out


def alias_traversal(kind, ds, cfg):
    out = []
    if kind != "nginx":
        return out
    for d in _get(ds, "alias"):
        loc = [a for n, a in d["ctx"] if n == "location"]
        if loc and not loc[-1].startswith(("~", "=")) and not loc[-1].endswith("/") and d["args"].endswith("/"):
            out.append(F("WS-006", "high", "location '%s' without trailing slash + alias (off-by-slash path traversal)" % loc[-1], "CWE-22",
                         "Use matching trailing slashes: location %s/ { alias %s; }" % (loc[-1], d["args"].rstrip(";")), d))
    return out


def proxy_host(kind, ds, cfg):
    out = []
    for d in _get(ds, "proxy_set_header"):
        if d["args"].lower().startswith("host") and "$http_host" in d["args"]:
            out.append(F("WS-007", "medium", "Backend gets the client-controlled Host header", "CWE-644", "proxy_set_header Host $host; with a server_name allowlist", d))
    return out


def trace(kind, ds, cfg):
    return [F("WS-008", "medium", "HTTP TRACE enabled", "CWE-16", "TraceEnable Off", d) for d in _get(ds, "TraceEnable") if d["args"].lower() == "on"] if kind == "apache" else []


def status_pages(kind, ds, cfg):
    out = []
    seen = set()
    for d in ds:
        for i, (n, a) in enumerate(d["ctx"]):
            if n.lower() in ("location", "locationmatch") and any(s in a for s in cfg["sensitive_locations"]):
                key = (repr(d["ctx"][:i + 1]), a)
                if key in seen:
                    continue
                seen.add(key)
                inside = [x for x in ds if x["ctx"][:i + 1] == d["ctx"][:i + 1]]
                guarded = any(x["name"].lower() in ("allow", "deny", "auth_basic", "require", "satisfy") and
                              (x["args"].lower() not in ("all granted",)) for x in inside)
                if not guarded:
                    out.append(F("WS-009", "high", "Sensitive path %s has no access control" % a, "CWE-306", "Restrict with allow/deny, Require ip or auth", line=inside[0]["line"] if inside else 0, detail=a))
    return out


def limits(kind, ds, cfg):
    out = []
    if kind == "nginx":
        for d in _get(ds, "client_max_body_size"):
            if d["args"] in ("0", "0m"):
                out.append(F("WS-010", "medium", "No upload size limit", "CWE-770", "client_max_body_size 10m;", d))
    else:
        for d in _get(ds, "AllowOverride"):
            if d["args"].lower() == "all":
                out.append(F("WS-010", "low", "AllowOverride All lets .htaccess change security settings", "CWE-732", "AllowOverride None", d))
    return out


def http_no_redirect(kind, ds, cfg):
    if kind != "nginx":
        return []
    has_ssl = any("ssl" in d["args"] for d in _get(ds, "listen"))
    out = []
    for d in _get(ds, "listen"):
        if re.match(r"^(\d+\.\d+\.\d+\.\d+:)?80(\s|$)", d["args"]) and has_ssl:
            srv = d["ctx"]
            redirect = [x for x in ds if x["ctx"][:len(srv)] == srv and (x["name"] == "return" and x["args"].startswith("301"))]
            if not redirect:
                out.append(F("WS-011", "medium", "Port 80 serves content instead of redirecting to HTTPS", "CWE-319", "return 301 https://$host$request_uri;", d))
    return out


ALL = [version_leak, tls, headers, listing, alias_traversal, proxy_host, trace, status_pages, limits, http_no_redirect]


def run(kind, ds, cfg):
    f = []
    for r in ALL:
        f.extend(r(kind, ds, cfg))
    return f
