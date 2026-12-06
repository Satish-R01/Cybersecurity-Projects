"""Builds the two fake scan snapshots (invented lab network 10.20.0.0/24). Run: python make_samples.py"""
import copy
import json
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")


def p(port, service, product="", version=""):
    return {"port": port, "proto": "tcp", "state": "open", "service": service, "product": product, "version": version}


def base():
    hosts = []
    web = [p(22, "ssh", "OpenSSH", "9.2"), p(443, "https", "nginx", "1.24.0")]
    spec = [("10.20.0.1", "gw", 1, [p(22, "ssh", "OpenSSH", "8.9")]),
            ("10.20.0.10", "dc01", 2, [p(53, "domain", "Simple DNS"), p(88, "kerberos"), p(389, "ldap"), p(445, "smb", "Samba", "4.18.1")]),
            ("10.20.0.11", "db01", 3, [p(22, "ssh", "OpenSSH", "9.2"), p(5432, "postgresql", "PostgreSQL", "15.4")]),
            ("10.20.0.20", "web01", 4, web), ("10.20.0.21", "web02", 5, web),
            ("10.20.0.30", "proxy01", 6, [p(443, "https", "nginx", "1.24.0")]),
            ("10.20.0.40", "file01", 7, [p(445, "smb", "Samba", "4.18.1"), p(22, "ssh", "OpenSSH", "9.2")]),
            ("10.20.0.50", "ws-hr-01", 8, []), ("10.20.0.51", "ws-fin-01", 9, []), ("10.20.0.60", "printer01", 10, [p(9100, "jetdirect")])]
    for ip, name, n, ports in spec:
        hosts.append({"ip": ip, "mac": "00:1a:2b:00:00:%02x" % n, "hostname": name, "ports": ports})
    return {"scan_time": "2026-11-01T02:00:00Z", "hosts": hosts}


def main():
    os.makedirs(OUT, exist_ok=True)
    old = base()
    new = copy.deepcopy(old)
    new["scan_time"] = "2026-11-08T02:00:00Z"
    h = {x["ip"]: x for x in new["hosts"]}
    h["10.20.0.1"]["ports"][0]["version"] = "9.6"                      # upgrade (fine)
    h["10.20.0.11"]["ports"].append(p(6379, "redis", "Redis", "7.0.5"))   # critical host opens Redis
    h["10.20.0.11"]["ports"][1]["version"] = "14.2"                    # PostgreSQL downgrade
    h["10.20.0.20"]["ports"].append(p(8080, "http-proxy", "Jetty", "9.4"))  # unapproved admin port
    h["10.20.0.30"]["ports"].append(p(8443, "https-alt", "nginx", "1.24.0"))  # approved by ticket CHG-1042
    h["10.20.0.40"]["mac"] = "de:ad:be:ef:00:40"                       # MAC changed
    h["10.20.0.50"]["ports"].append(p(3389, "ms-wbt-server", "RDP"))    # RDP opened on a workstation
    h["10.20.0.60"]["hostname"] = "printer-01"                         # harmless rename
    new["hosts"] = [x for x in new["hosts"] if x["ip"] != "10.20.0.21"]  # web02 gone
    new["hosts"].append({"ip": "10.20.0.77", "mac": "b8:27:eb:12:34:56", "hostname": "raspberrypi", "ports": [p(22, "ssh", "OpenSSH", "9.2"), p(23, "telnet")]})
    new["hosts"].append({"ip": "10.20.0.78", "mac": "00:1a:2b:00:00:99", "hostname": "ws-new-02", "ports": []})
    new["hosts"].append({"ip": "10.20.0.52", "mac": "00:1a:2b:00:00:09", "hostname": "ws-fin-01", "ports": []})  # ws-fin-01 moved IP
    new["hosts"] = [x for x in new["hosts"] if not (x["ip"] == "10.20.0.51")]
    json.dump(old, open(os.path.join(OUT, "scan-baseline.json"), "w"), indent=1)
    json.dump(new, open(os.path.join(OUT, "scan-current.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
