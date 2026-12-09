"""Small config parsers. Return directives: dict(name, args, line, ctx) where ctx is the list of enclosing blocks."""
import re


def detect(text, name=""):
    if "nginx" in name.lower() or re.search(r"^\s*server\s*{", text, re.M) or "proxy_pass" in text:
        return "nginx"
    return "apache"


def _clean(line):
    line = line.split("#", 1)[0].strip()
    return line


def parse_nginx(text):
    out, ctx = [], []
    for no, raw in enumerate(text.splitlines(), 1):
        line = _clean(raw)
        if not line:
            continue
        # a line may hold "location /x {" or "}" or "directive args;"
        m = re.match(r"^([\w$]+)\s*(.*?)\s*{\s*$", line)
        if m:
            ctx.append((m.group(1), m.group(2)))
            continue
        if line == "}":
            if ctx:
                ctx.pop()
            continue
        for stmt in [s for s in line.split(";") if s.strip()]:
            parts = stmt.strip().split(None, 1)
            args = parts[1].strip() if len(parts) > 1 else ""
            out.append({"name": parts[0], "args": args, "line": no, "ctx": list(ctx)})
    return out


def parse_apache(text):
    out, ctx = [], []
    for no, raw in enumerate(text.splitlines(), 1):
        line = _clean(raw)
        if not line:
            continue
        m = re.match(r"^<(\w+)\s*(.*?)>$", line)
        if m:
            ctx.append((m.group(1), m.group(2)))
            continue
        if line.startswith("</"):
            if ctx:
                ctx.pop()
            continue
        parts = line.split(None, 1)
        out.append({"name": parts[0], "args": parts[1].strip() if len(parts) > 1 else "", "line": no, "ctx": list(ctx)})
    return out


def load(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    kind = detect(text, path)
    return kind, (parse_nginx(text) if kind == "nginx" else parse_apache(text))
