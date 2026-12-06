import json


def load_scan(path):
    """Read a scan snapshot: {"scan_time": ..., "hosts": [{ip, mac, hostname, ports: [...]}]}.
    Returns (hosts by ip, warnings)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    hosts, warn = {}, []
    for h in data.get("hosts", []):
        if not h.get("ip"):
            warn.append("host without ip skipped")
            continue
        h["mac"] = (h.get("mac") or "").lower()
        h["ports"] = {(p["port"], p.get("proto", "tcp")): p for p in h.get("ports", []) if p.get("state", "open") == "open"}
        if h["ip"] in hosts:
            warn.append("duplicate ip %s, last one wins" % h["ip"])
        hosts[h["ip"]] = h
    return hosts, data.get("scan_time", "?"), warn


def version_tuple(v):
    out = []
    for part in str(v or "").replace("-", ".").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)
