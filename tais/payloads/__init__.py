from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional

import yaml

from tais.core.models import Payload


def load_payloads(directory, categories: Optional[Iterable[str]] = None) -> List[Payload]:
    cats = set(categories) if categories is not None else None
    out: List[Payload] = []
    seen = set()
    for f in sorted(Path(directory).glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for item in data.get("payloads", []):
            p = Payload(**({"added": data["added"]} if data.get("added") and "added" not in item else {}), **item)
            if p.id in seen:
                raise ValueError(f"duplicate payload id {p.id} in {f.name}")
            seen.add(p.id)
            if cats is None or p.category in cats:
                out.append(p)
    return out
