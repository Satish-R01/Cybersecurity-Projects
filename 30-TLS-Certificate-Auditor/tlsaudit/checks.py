from collections import Counter
from datetime import date


def host_matches(host, names):
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True      # wildcard covers exactly one label
    return False


def _f(cfg, rule, evidence):
    r = cfg["rules"][rule]
    return {"rule": rule, "title": r["title"], "severity": r["sev"], "cwe": r["cwe"], "ref": r["ref"], "evidence": evidence}


def audit_endpoint(ep, cfg, today):
    c = ep["cert"]
    out = []
    nb, na = date.fromisoformat(c["not_before"]), date.fromisoformat(c["not_after"])
    left = (na - today).days
    if left < 0:
        out.append(_f(cfg, "expired", "expired %d days ago (%s)" % (-left, c["not_after"])))
    elif left <= cfg["expiry_warn_days"]:
        out.append(_f(cfg, "expiring", "%d days left (%s)" % (left, c["not_after"])))
    if (na - nb).days > cfg["max_validity_days"]:
        out.append(_f(cfg, "long_validity", "%d days" % (na - nb).days))
    names = c.get("sans") or [c.get("cn", "")]
    if not host_matches(ep["host"], names):
        out.append(_f(cfg, "hostname", "%s not in %s" % (ep["host"], ", ".join(names))))
    if c.get("issuer") == c.get("subject"):
        out.append(_f(cfg, "self_signed", "issuer equals subject: %s" % c.get("issuer")))
    if c.get("key_type") == "RSA" and c.get("key_bits", 0) < cfg["min_rsa_bits"]:
        out.append(_f(cfg, "weak_key", "RSA %d bits" % c["key_bits"]))
    if any(w in c.get("sig_alg", "").lower() for w in cfg["weak_sig"]):
        out.append(_f(cfg, "weak_sig", c["sig_alg"]))
    protos = ep.get("protocols", [])
    legacy = [p for p in protos if p in cfg["legacy_protocols"]]
    if legacy:
        out.append(_f(cfg, "legacy_proto", ", ".join(legacy)))
    if protos and not any(p in ("TLSv1.2", "TLSv1.3") for p in protos):
        out.append(_f(cfg, "no_modern", "offers only " + ", ".join(protos)))
    bad = [x for x in ep.get("ciphers", []) if any(w.lower() in x.lower() for w in cfg["weak_cipher_words"])]
    if bad:
        out.append(_f(cfg, "weak_cipher", ", ".join(bad[:3])))
    if not ep.get("chain_complete", True):
        out.append(_f(cfg, "chain", "server does not send the intermediate certificate"))
    if ep.get("port") in (443, 8443) and not ep.get("hsts", False):
        out.append(_f(cfg, "no_hsts", "no Strict-Transport-Security header"))
    return out


def shared_certs(endpoints, cfg):
    cnt = Counter(e["cert"]["fingerprint"] for e in endpoints)
    out = {}
    for fp, n in cnt.items():
        if n >= cfg["shared_cert_hosts"]:
            out[fp] = n
    return out
