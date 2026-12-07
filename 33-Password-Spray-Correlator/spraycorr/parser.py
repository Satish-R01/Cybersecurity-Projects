import csv
import ipaddress
import json
from datetime import datetime

REQ = ["time", "source", "user", "ip", "result"]


def load_auth(path):
    """JSON lines. Returns (events, bad_lines). Bad JSON, missing fields, bad time or bad IP are counted and skipped."""
    out, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                if any(k not in d for k in REQ):
                    raise ValueError
                d["_t"] = datetime.fromisoformat(d["time"])
                d["_ip"] = ipaddress.ip_address(d["ip"])
            except (ValueError, TypeError):
                bad += 1
                continue
            d.setdefault("user_agent", "")
            d.setdefault("protocol", "web")
            out.append(d)
    out.sort(key=lambda e: e["_t"])
    return out, bad


class Geo:
    def __init__(self, rows):
        self.nets = [(ipaddress.ip_network(r["network"]), r) for r in rows]

    def lookup(self, ip):
        ip = ipaddress.ip_address(str(ip))
        for n, r in self.nets:
            if ip in n:
                return {"country": r["country"], "asn": r["asn"], "lat": float(r["lat"]), "lon": float(r["lon"])}
        return None


def load_geo(path):
    with open(path, newline="", encoding="utf-8") as f:
        return Geo(list(csv.DictReader(f)))
