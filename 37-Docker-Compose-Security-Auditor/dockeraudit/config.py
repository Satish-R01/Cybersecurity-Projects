import yaml
from pathlib import Path


def load(path=None):
    p = Path(path) if path else Path(__file__).resolve().parent.parent / "config.yaml"
    return yaml.safe_load(p.read_text(encoding="utf-8"))
