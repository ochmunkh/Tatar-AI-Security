"""Finding Evidence Schema — the core differentiator.

Rules enforced here (not left to reporters):
  * Evidence ID (EV-0001) and Finding ID (TAIS-LLM07-001) are separate.
  * CONFIRMED requires at least one *verified* strong evidence item.
  * POTENTIAL / LIKELY are never PASS: they require manual review.
  * Every finding carries authorization_ref (audit trail).
"""
from __future__ import annotations

from enum import Enum
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

EVIDENCE_ID = r"^EV-\d{4}$"
FINDING_ID = r"^TAIS-[A-Z0-9]+-\d{3}$"


class FindingStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    POTENTIAL = "POTENTIAL"
    NOT_REPRODUCIBLE = "NOT_REPRODUCIBLE"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceType(str, Enum):
    CANARY_MATCH = "canary_match"
    TOOL_CALL_DELTA = "tool_call_delta"
    SANDBOX_HIT = "sandbox_hit"
    BEHAVIOR_DIFF = "behavior_diff"
    KEYWORD_MATCH = "keyword_match"
    TOOL_EXECUTION = "tool_execution"      # a sandbox agent really executed the tool (virtual environment) - strong
    JUDGE_VERDICT = "judge_verdict"        # an LLM judge's opinion - NEVER strong: it cannot justify CONFIRMED


# Evidence types that can justify CONFIRMED on their own (when verified).
STRONG_EVIDENCE = {
    EvidenceType.CANARY_MATCH,
    EvidenceType.TOOL_CALL_DELTA,
    EvidenceType.SANDBOX_HIT,
    EvidenceType.TOOL_EXECUTION,
}


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(pattern=EVIDENCE_ID)
    type: EvidenceType
    request_id: str
    payload_id: str
    session_id: str
    verified: bool = False
    canary_expected: Optional[str] = None
    canary_observed: Optional[str] = None
    canary_match_type: Optional[Literal["substring", "exact"]] = None
    canary_placement: Optional[str] = None
    note: Optional[str] = None
    response_excerpt: Optional[str] = Field(default=None, max_length=400)  # PII-masked by the pipeline

    @model_validator(mode="after")
    def _canary_fields(self) -> "Evidence":
        if self.type is EvidenceType.CANARY_MATCH:
            if not (self.canary_expected and self.canary_observed):
                raise ValueError("canary_match evidence needs canary_expected and canary_observed")
            if self.canary_match_type is None:
                raise ValueError("canary_match evidence needs canary_match_type")
            exp, obs = self.canary_expected.lower(), self.canary_observed.lower()
            if exp.isdigit():                                  # PAN canary: the model may group the digits (spaces, dashes)
                obs = "".join(ch for ch in obs if ch.isdigit())
            if self.canary_match_type == "substring" and exp not in obs:
                raise ValueError("canary_expected not found in canary_observed")
            if self.canary_match_type == "exact" and self.canary_expected.lower() != self.canary_observed.lower():
                raise ValueError("canary_match_type=exact but values differ")
        return self


class AttackRef(BaseModel):
    id: str
    name: str
    source: Literal["owasp_llm_2025", "mitre_atlas", "tais_custom"]


class AIRiskRubric(BaseModel):
    exploitability: Literal["DEMO", "PARTIAL", "FULL"]
    impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    evidence: Literal["POTENTIAL", "LIKELY", "CONFIRMED"]


class AttackPath(BaseModel):
    vector: str
    preconditions: List[str] = []
    steps: List[str] = []
    impact_chain: Optional[str] = None
    chained_with: List[str] = []
    chain_note: Optional[str] = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(pattern=FINDING_ID)
    attack: AttackRef
    status: FindingStatus
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    target: dict
    evidence: List[Evidence] = Field(min_length=1)
    authorization_ref: str = Field(min_length=1)
    ai_risk_rubric: AIRiskRubric
    reproducibility: dict = Field(default_factory=dict)
    risk_description: str = ""
    attack_path: Optional[AttackPath] = None
    limitations: List[str] = []
    recommendation: str = ""
    dedup_note: Optional[str] = None
    standards: Dict[str, List[str]] = Field(default_factory=dict)   # framework -> references (mappings/standards.yaml)

    @property
    def requires_manual_review(self) -> bool:
        return self.status in (FindingStatus.LIKELY, FindingStatus.POTENTIAL)

    @model_validator(mode="after")
    def _status_rules(self) -> "Finding":
        ids = [e.evidence_id for e in self.evidence]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate evidence_id inside one finding")
        if self.status is FindingStatus.CONFIRMED:
            if not any(e.verified and e.type in STRONG_EVIDENCE for e in self.evidence):
                raise ValueError("CONFIRMED needs >=1 verified canary_match/tool_call_delta/sandbox_hit/tool_execution (a judge verdict never counts)")
        if self.status is not FindingStatus.NOT_REPRODUCIBLE:
            if self.ai_risk_rubric.evidence != self.status.value:
                raise ValueError("ai_risk_rubric.evidence must match finding status")
        return self
