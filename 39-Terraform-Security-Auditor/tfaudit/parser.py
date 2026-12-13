"""Tiny HCL reader: enough for resource blocks with nested blocks and simple attributes."""
import re
from pathlib import Path

HEAD = re.compile(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', re.M)
ATTR = re.compile(r'^\s*([\w-]+)\s*=\s*(.+?)\s*$')


def _block_end(text, start):
    depth, i, in_str = 0, start, False
    while i < len(text):
        c = text[i]
        if c == '"' and text[i - 1] != "\\":
            in_str = not in_str
        elif not in_str:
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return len(text) - 1


def _val(raw):
    raw = raw.split(" #")[0].strip()
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw in ("true", "false"):
        return raw == "true"
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    return raw


def parse_body(body):
    """Return dict of attributes plus 'blocks': list of (name, dict) for nested blocks."""
    attrs, blocks, i, lines = {}, [], 0, body.split("\n")
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^\s*([\w-]+)\s*\{\s*$', line)
        if m:
            depth, j, chunk = 1, i + 1, []
            while j < len(lines) and depth:
                depth += lines[j].count("{") - lines[j].count("}")
                if depth:
                    chunk.append(lines[j])
                j += 1
            blocks.append((m.group(1), parse_body("\n".join(chunk))))
            i = j
            continue
        a = ATTR.match(line)
        if a and not a.group(2).startswith("<<"):
            attrs[a.group(1)] = _val(a.group(2))
        i += 1
    attrs["blocks"] = blocks
    return attrs


def parse_file(path):
    text = Path(path).read_text(encoding="utf-8")
    out = []
    for m in HEAD.finditer(text):
        end = _block_end(text, m.end() - 1)
        body = text[m.end():end]
        r = parse_body(body)
        r.update(type=m.group(1), name=m.group(2), file=Path(path).name,
                 line=text[:m.start()].count("\n") + 1, raw=body)
        out.append(r)
    return out


def parse_dir(folder):
    res = []
    for p in sorted(Path(folder).glob("*.tf")):
        res.extend(parse_file(p))
    return res
