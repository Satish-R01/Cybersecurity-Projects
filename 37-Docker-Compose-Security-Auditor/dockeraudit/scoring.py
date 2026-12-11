def grade_file(findings, cfg):
    pts = sum(cfg["severity_points"][f["severity"]] for f in findings)
    pts = min(pts, 100)
    g = "F"
    for letter, limit in sorted(cfg["grade_bands"].items(), key=lambda x: x[1]):
        if pts <= limit:
            g = letter
            break
    return pts, g
