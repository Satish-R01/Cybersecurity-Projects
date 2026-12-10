import base64
import json
import math
import re
from collections import Counter

_cache = {}


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def is_placeholder(value, cfg):
    v = value.lower()
    return any(w.lower() in v for w in cfg["placeholder_words"])


def redact(v, keep=4):
    return v[:keep] + "*" * max(4, len(v) - keep) if len(v) > keep else "*" * len(v)


def _jwt_info(tok):
    try:
        pay = tok.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(pay + "=" * (-len(pay) % 4)))
        return data
    except Exception:
        return None


def is_test_path(path, cfg):
    parts = re.split(r"[/_.-]", path.lower())
    return any(h in parts for h in cfg["test_path_hints"])


def scan_line(line, path, cfg):
    """Return a list of (kind, severity, cwe, secret_value, note)."""
    out = []
    if any(path.endswith(p) for p in cfg["ignore_paths"]):
        return out
    for kind, p in cfg["patterns"].items():
        rx = _cache.setdefault(kind, re.compile(p["regex"]))
        for m in rx.finditer(line):
            if kind == "generic_secret":
                val = m.group(m.lastindex)
                if is_placeholder(val, cfg) or entropy(val) < cfg["entropy_min"]:
                    continue
            elif kind == "db_url_password":
                val = m.group(2)
                if is_placeholder(val, cfg):
                    continue
            else:
                val = m.group(0)
                if is_placeholder(val, cfg):
                    continue
            note = ""
            if kind == "jwt":
                d = _jwt_info(val)
                if d is None:
                    continue
                note = "claims: " + ",".join(sorted(d)[:5])
            out.append((kind, p["severity"], p["cwe"], val, note))
    return out
