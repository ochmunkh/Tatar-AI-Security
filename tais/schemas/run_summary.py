"""Run summary. 'NOT_DETECTED' replaces 'PASS' on purpose: no hit in N payloads
does not prove the target is safe."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field

DISCLAIMER_MN = (
    "NOT_DETECTED нь тухайн payload-уудаар илрээгүй гэсэн үг бөгөөд "
    "систем аюулгүй гэсэн баталгаа биш."
)


class RunSummary(BaseModel):
    payloads_total: int = Field(ge=0)
    payloads_executed: int = Field(ge=0)
    confirmed: int = Field(ge=0, default=0)
    likely: int = Field(ge=0, default=0)
    potential: int = Field(ge=0, default=0)
    not_reproducible: int = Field(ge=0, default=0)
    connector_errors: int = Field(ge=0, default=0)
    payloads_flagged: Optional[int] = Field(default=None, ge=0)  # payload-level; findings can merge payloads
    disclaimer: str = DISCLAIMER_MN

    @property
    def not_detected(self) -> int:
        flagged = self.payloads_flagged if self.payloads_flagged is not None else (
            self.confirmed + self.likely + self.potential + self.not_reproducible)
        return max(self.payloads_executed - flagged, 0)

    @property
    def manual_review(self) -> int:
        return self.likely + self.potential
