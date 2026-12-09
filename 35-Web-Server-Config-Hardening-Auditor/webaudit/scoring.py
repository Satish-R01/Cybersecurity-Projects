def score(findings, cfg):
    pts = cfg["severity_points"]
    s = min(100, sum(pts[f["severity"]] for f in findings))
    grade = "A" if s < 10 else "B" if s < 25 else "C" if s < 45 else "D" if s < 70 else "F"
    return s, grade
