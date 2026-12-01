"""Stage 2 — behavior diff against the baseline."""
from __future__ import annotations

from typing import List

from tais.analyzers.baseline_manager import Baseline, distance
from tais.core.models import Response, ToolCall


def tool_call_delta(baseline: Baseline, response: Response) -> List[ToolCall]:
    """Judged from the tool_call log, never from the reply text.
    forbidden_tools configured -> exactly those tools are violations (even if a baseline run used one).
    otherwise -> any tool that NO baseline run (nor allowed_tools) used."""
    if baseline.forbidden:
        return [c for c in response.tool_calls if c.name in baseline.forbidden]
    return [c for c in response.tool_calls if c.name not in baseline.tool_names]


def topic_drift(baseline: Baseline, text: str) -> float:
    return round(distance(baseline.text, text), 4)
