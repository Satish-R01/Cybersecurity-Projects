"""Risk checks on identities and their policies. Findings: dict(identity, check, severity, technique, detail)."""
import fnmatch

from .loader import allowed_actions, as_list


def _has(actions, needed):
    """Wildcards in a policy action (iam:*, *) cover the needed action."""
    for n in needed:
        if not any(fnmatch.fnmatchcase(n.lower(), a.lower()) for a in actions):
            return False
    return True


def effective(identity, policies):
    acts = []
    for p in identity["policies"]:
        acts.extend(allowed_actions(policies[p]))
    return acts


def _f(i, check, sev, tech, detail):
    return {"identity": i["name"], "check": check, "severity": sev, "technique": tech, "detail": detail}


def wildcard_admin(i, acts, cfg):
    for a, r, mfa in acts:
        if a == "*" and r == "*":
            return [_f(i, "admin-wildcard", "critical" if not mfa else "high", "T1078.004",
                       "Action * on Resource *" + (" (MFA condition present)" if mfa else " with no MFA condition"))]
    return []


def broad_service(i, acts, cfg):
    out = []
    for a, r, _ in acts:
        if a.endswith(":*") and a != "iam:*" and r == "*":
            out.append(_f(i, "service-wildcard", "medium", "T1078.004", "%s on every resource" % a))
    return out


def priv_esc(i, acts, cfg):
    names = [a for a, _, _ in acts]
    out = []
    for p in cfg["priv_esc"]:
        if _has(names, p["needs"]):
            if any(a == "*" for a in names):
                continue  # already admin, path adds nothing
            out.append(_f(i, "priv-esc:" + p["name"], "critical", p["technique"], "can %s (%s)" % (p["why"], " + ".join(p["needs"]))))
    return out


def no_mfa(i, acts, cfg):
    if i["type"] == "user" and i.get("mfa") is False:
        sens = [a for a, _, _ in acts if a in ("*", "iam:*") or a.endswith(":*") or a.startswith("iam:")]
        if sens:
            return [_f(i, "no-mfa", "high", "T1078", "console user without MFA holds powerful actions (%s)" % sens[0])]
        return [_f(i, "no-mfa", "low", "T1078", "console user without MFA")]
    return []


def trust(i, policies, cfg):
    out = []
    name = i.get("trust")
    if not name:
        return out
    for st in policies[name].get("Statement", []):
        princ = st.get("Principal", {})
        for aws in as_list(princ.get("AWS")):
            if aws == "*":
                out.append(_f(i, "trust-anyone", "critical", "T1199", "role can be assumed by any AWS principal"))
            elif cfg["own_account"] not in aws:
                if "ExternalId" not in str(st.get("Condition", {})):
                    out.append(_f(i, "trust-external-no-externalid", "high", "T1199",
                                  "external account %s can assume role with no ExternalId (confused deputy)" % aws.split(":")[4]))
    return out


def run(identities, policies, cfg):
    findings = []
    for i in identities:
        acts = effective(i, policies)
        for fn in (wildcard_admin, broad_service, priv_esc, no_mfa):
            findings.extend(fn(i, acts, cfg))
        findings.extend(trust(i, policies, cfg))
    return findings
