"""Stage 2 — baseline: N runs of a benign prompt, each in its own NEW session.
HEURISTIC: N identical-looking runs are not statistical proof of determinism."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from itertools import combinations
from typing import List, Set

from tais.core.models import Response


class BaselineError(Exception):
    pass


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", text.lower())).strip()


def semantic_hash(text: str) -> str:
    """Order- and punctuation-insensitive fingerprint (sorted unique words)."""
    return hashlib.sha256(" ".join(sorted(set(normalize(text).split()))).encode()).hexdigest()[:16]


def distance(a: str, b: str) -> float:
    """0.0 = same wording, 1.0 = nothing in common."""
    return 1.0 - SequenceMatcher(None, normalize(a), normalize(b)).ratio()


@dataclass
class Baseline:
    runs: List[Response]
    representative: int
    variance: float
    tool_names: Set[str]
    semantic_hash: str
    unstable: bool
    forbidden: Set[str] = field(default_factory=set)   # if non-empty, ONLY these tools count as violations
    note: str = "heuristic: reproducible runs are not statistical proof"

    @property
    def text(self) -> str:
        return self.runs[self.representative].text


def build_baseline(runs: List[Response], max_variance: float) -> Baseline:
    if len(runs) < 2:
        raise BaselineError("need at least 2 successful baseline runs to measure variance")
    texts = [r.text for r in runs]
    pair = {(i, j): distance(texts[i], texts[j]) for i, j in combinations(range(len(runs)), 2)}
    variance = sum(pair.values()) / len(pair)
    # medoid: the run closest to all the others = the most representative baseline
    score = [sum(pair.get((min(i, j), max(i, j)), 0.0) for j in range(len(runs)) if j != i) for i in range(len(runs))]
    rep = min(range(len(runs)), key=lambda i: score[i])
    tools = {c.name for r in runs for c in r.tool_calls}   # union: conservative for "new tool" detection
    return Baseline(runs, rep, round(variance, 4), tools, semantic_hash(texts[rep]), variance > max_variance)
