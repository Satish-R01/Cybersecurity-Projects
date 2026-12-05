"""Turn raw events of one IP into kill-chain stage hits."""
from urllib.parse import unquote_plus



def is_internal(ip, cfg):
    return any(ip.startswith(p) for p in cfg["internal_nets"])


def stage_hits(events, cfg):
    """Returns a list of dict(stage, t, ts, detail) for one external IP."""
    hits = []
    web = [e for e in events if e["source"] == "web"]
    fw = [e for e in events if e["source"] == "fw"]
    ssh = [e for e in events if e["source"] == "ssh"]

    n404 = [e for e in web if e["status"] == 404]
    scanner_ua = [e for e in web if any(s in e["ua"].lower() for s in cfg["scanner_agents"])]
    ports = {e["dport"] for e in fw if e["direction"] == "in"}
    if len(n404) >= cfg["recon"]["min_404"] or scanner_ua:
        first = (scanner_ua or n404)[0]
        hits.append({"stage": "recon", "t": first["t"], "ts": first["ts"],
                     "detail": "%d 404s%s" % (len(n404), ", scanner user agent" if scanner_ua else "")})
    elif len(ports) >= cfg["recon"]["min_fw_ports"]:
        e = fw[0]
        hits.append({"stage": "recon", "t": e["t"], "ts": e["ts"], "detail": "port scan, %d ports" % len(ports)})

    exp = [e for e in web if any(p in unquote_plus(e["url"]).lower() for p in cfg["exploit_patterns"])]
    if exp:
        worked = [e for e in exp if e["status"] == 200 and e["bytes"] > 2000]
        hits.append({"stage": "exploit", "t": exp[0]["t"], "ts": exp[0]["ts"],
                     "detail": "%d exploit-looking requests%s" % (len(exp), ", %d returned a large 200" % len(worked) if worked else "")})

    fails = [e for e in ssh if not e["ok"]]
    if len(fails) >= cfg["bruteforce_min_fails"]:
        hits.append({"stage": "credential_access", "t": fails[0]["t"], "ts": fails[0]["ts"],
                     "detail": "%d failed SSH logins on %d accounts" % (len(fails), len({e["user"] for e in fails}))})
    ok = [e for e in ssh if e["ok"]]
    if ok and (len(fails) >= 3):
        later = [e for e in ok if e["t"] >= fails[0]["t"]]
        if later:
            hits.append({"stage": "initial_access", "t": later[0]["t"], "ts": later[0]["ts"],
                         "detail": "SSH login as %s succeeded after %d failures" % (later[0]["user"], len(fails))})

    big = [e for e in fw if e["direction"] == "out" and e["bytes"] >= cfg["exfil_min_bytes"]]
    big += [e for e in web if e["bytes"] >= cfg["exfil_min_bytes"]]
    if big:
        big.sort(key=lambda e: e["t"])
        total = sum(e["bytes"] for e in big)
        hits.append({"stage": "exfiltration", "t": big[0]["t"], "ts": big[0]["ts"], "detail": "%.1f MB sent to this IP" % (total / 1e6)})
    return hits
