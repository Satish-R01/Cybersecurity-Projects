import json


def load(identities_path, policies_path):
    with open(identities_path, encoding="utf-8") as f:
        ids = json.load(f)
    with open(policies_path, encoding="utf-8") as f:
        pols = json.load(f)
    return ids, pols


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def allowed_actions(policy):
    """Returns list of (action, resource, has_mfa_condition) for every Allow statement."""
    out = []
    for st in policy.get("Statement", []):
        if st.get("Effect") != "Allow":
            continue
        cond = "aws:multifactorauthpresent" in str(st.get("Condition", {})).lower()
        for a in as_list(st.get("Action")):
            for r in as_list(st.get("Resource")) or ["*"]:
                out.append((a, r, cond))
    return out
