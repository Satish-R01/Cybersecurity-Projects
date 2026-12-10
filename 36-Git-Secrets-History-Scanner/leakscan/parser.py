"""Parse `git log -p` style text into commits with added/removed lines per file."""
import re


def parse_history(text):
    commits, cur, path = [], None, None
    for raw in text.splitlines():
        if raw.startswith("commit "):
            cur = {"sha": raw.split()[1][:10], "author": "", "date": "", "message": "", "changes": []}
            commits.append(cur)
            path = None
        elif cur is None:
            continue
        elif raw.startswith("Author:"):
            cur["author"] = raw[7:].strip()
        elif raw.startswith("Date:"):
            cur["date"] = raw[5:].strip()
        elif raw.startswith("    ") and not cur["changes"]:
            cur["message"] = (cur["message"] + " " + raw.strip()).strip()
        elif raw.startswith("diff --git"):
            m = re.match(r"diff --git a/(.+) b/(.+)", raw)
            path = m.group(2) if m else None
        elif raw.startswith(("+++ ", "--- a/", "--- /dev/null", "index ", "@@", "new file", "deleted file")):
            continue
        elif path and raw[:1] in "+-":
            cur["changes"].append({"path": path, "op": "add" if raw[0] == "+" else "del", "line": raw[1:]})
    return commits
