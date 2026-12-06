"""Compare two scan snapshots and produce change findings (each with MITRE / CWE style mapping)."""
from .model import version_tuple


def _f(rule, sev, host, msg, mitre, extra=None):
    d = {"rule": rule, "severity": sev, "host": host, "message": msg, "mitre": mitre}
    d.update(extra or {})
    return d


def compare(old, new, cfg):
    out = []
    approved = {c["host"] + ":" + str(c["port"]): c for c in cfg.get("approved_changes", [])}
    approved_macs = set(m.lower() for m in cfg["approved_macs"])
    prefixes = tuple(p.lower() for p in cfg.get("approved_mac_prefixes", []))
    old_by_mac = {h["mac"]: ip for ip, h in old.items() if h["mac"]}
    new_by_mac = {}
    for ip, h in new.items():
        new_by_mac.setdefault(h["mac"], []).append(ip)

    for ip, h in new.items():
        if ip not in old:
            mac = h["mac"]
            moved = old_by_mac.get(mac)
            if moved and moved != ip:
                out.append(_f("ip_changed", "medium", ip, "Device %s moved from %s to %s (DHCP change or spoofing, check ARP table)" % (mac, moved, ip), "T1557.002"))
            elif mac in approved_macs:
                out.append(_f("new_host_approved", "low", ip, "New host with approved MAC %s (%s)" % (mac, h.get("hostname", "?")), "T1200"))
            elif mac.startswith(prefixes) and prefixes:
                out.append(_f("new_host", "medium", ip, "New host %s, MAC %s has the fleet prefix but is not in the approved list" % (h.get("hostname", "?"), mac), "T1200"))
            else:
                out.append(_f("rogue_host", "high", ip, "Unknown device %s (%s) appeared, MAC vendor not in fleet" % (mac, h.get("hostname", "?")), "T1200"))
            for (port, proto), p in h["ports"].items():
                _port_opened(out, ip, port, proto, p, approved, cfg, new_host=True)
            continue
        o = old[ip]
        if o["mac"] and h["mac"] and o["mac"] != h["mac"]:
            out.append(_f("mac_changed", "high", ip, "MAC for %s changed %s -> %s (replaced device or ARP spoofing)" % (ip, o["mac"], h["mac"]), "T1557.002"))
        if o.get("hostname") and h.get("hostname") and o["hostname"] != h["hostname"]:
            out.append(_f("hostname_changed", "low", ip, "Hostname %s -> %s" % (o["hostname"], h["hostname"]), "T1036.005"))
        for key, p in h["ports"].items():
            if key not in o["ports"]:
                _port_opened(out, ip, key[0], key[1], p, approved, cfg)
            else:
                _service_change(out, ip, key, o["ports"][key], p)
        for key in o["ports"]:
            if key not in h["ports"]:
                out.append(_f("port_closed", "low", ip, "%d/%s closed (%s)" % (key[0], key[1], o["ports"][key].get("service", "?")), "-"))

    for ip, o in old.items():
        if ip not in new:
            if o["mac"] and o["mac"] in new_by_mac:  # same device now has another IP, reported as ip_changed
                continue
            sev = "high" if ip in cfg["critical_hosts"] else "low"
            out.append(_f("host_missing", sev, ip, "%s (%s) did not answer in the new scan%s" % (
                ip, o.get("hostname", "?"), ", critical host down" if sev == "high" else ""), "T1499"))

    for mac, ips in new_by_mac.items():
        if mac and len(ips) > 1:
            out.append(_f("duplicate_mac", "high", ips[0], "One MAC %s answers for %d IPs (%s): ARP spoofing or proxy ARP" % (mac, len(ips), ", ".join(sorted(ips))), "T1557.002"))
    return out


def _port_opened(out, ip, port, proto, p, approved, cfg, new_host=False):
    label = "%d/%s %s %s" % (port, proto, p.get("service", "?"), (p.get("product", "") + " " + str(p.get("version", ""))).strip())
    tick = approved.get("%s:%d" % (ip, port))
    if tick:
        out.append(_f("port_opened_approved", "low", ip, "%s opened, approved by %s (%s)" % (label, tick["ticket"], tick["note"]), "-", {"ticket": tick["ticket"]}))
        return
    risky = cfg["risky_ports"].get(port)
    if risky:
        out.append(_f("risky_port_opened", risky[1], ip, "%s newly open: %s" % (label, risky[0]), "T1021" if port in (3389, 5900, 445) else "T1133"))
    elif not new_host:
        out.append(_f("port_opened", "medium", ip, "%s newly open, no change ticket" % label, "T1133"))


def _service_change(out, ip, key, o, n):
    if o.get("product") != n.get("product") and o.get("product") and n.get("product"):
        out.append(_f("product_changed", "medium", ip, "%d/%s product %s -> %s (different software on the port)" % (key[0], key[1], o["product"], n["product"]), "T1036"))
    elif o.get("version") != n.get("version"):
        a, b = version_tuple(o.get("version")), version_tuple(n.get("version"))
        if b < a:
            out.append(_f("version_downgrade", "high", ip, "%d/%s %s %s -> %s (DOWNGRADE, rollback or tampering)" % (key[0], key[1], n.get("product", "?"), o.get("version"), n.get("version")), "T1562"))
        else:
            out.append(_f("version_upgrade", "low", ip, "%d/%s %s %s -> %s (patched or upgraded)" % (key[0], key[1], n.get("product", "?"), o.get("version"), n.get("version")), "-"))
