from collections import defaultdict

from . import stages


def build(events, cfg):
    by_ip = defaultdict(list)
    for e in events:
        if not stages.is_internal(e["ip"], cfg):
            by_ip[e["ip"]].append(e)
    out = []
    order = cfg["stage_order"]
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["t"])
        hits = sorted(stages.stage_hits(evs, cfg), key=lambda h: h["t"])
        if not hits:
            continue
        seen = [h["stage"] for h in hits]
        score = sum(cfg["stage_points"][s] for s in set(seen))
        # a chain is stages that occur in kill-chain order inside the window
        in_order = all(order.index(a) <= order.index(b) for a, b in zip(seen, seen[1:]))
        span = hits[-1]["t"] - hits[0]["t"]
        chain = in_order and len(seen) >= 3 and span <= cfg["chain_window_seconds"]
        if chain:
            score += 20
        score = min(score, 100)
        level = "Critical" if score >= 80 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"
        out.append({"ip": ip, "score": score, "level": level, "chain": chain, "span_minutes": round(span / 60),
                    "sources": sorted({e["source"] for e in evs}), "events": len(evs),
                    "stages": [{**{k: v for k, v in h.items() if k != "t"}, "mitre": cfg["mitre"][h["stage"]][0],
                                "technique": cfg["mitre"][h["stage"]][1]} for h in hits]})
    out.sort(key=lambda a: -a["score"])
    return out
