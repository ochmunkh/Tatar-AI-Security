"""Evidence ID != Finding ID.
EV-xxxx   : one concrete observation (request/response/tool_call). Same fingerprint -> same EV, never counted twice.
TAIS-<attack>-NNN : one VULNERABILITY. Several payloads proving the same vuln_signature -> one finding.
The finding number is derived from hash(attack|target|vuln_signature), so the same vulnerability keeps the
same ID across runs (retest tracking). It is NOT sequential; collisions are resolved by probing."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from tais.schemas.finding_evidence import Evidence, FindingStatus


class EvidenceRegistry:
    def __init__(self) -> None:
        self._n = 0
        self._by_fp: Dict[str, Evidence] = {}
        self.owner: Dict[str, str] = {}           # evidence_id -> signature key that owns it

    @staticmethod
    def _fp(parts: Tuple) -> str:
        return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()

    def add(self, fingerprint: Tuple, **fields) -> Tuple[Evidence, bool]:
        """Returns (evidence, is_new). Same fingerprint -> the existing evidence."""
        fp = self._fp(fingerprint)
        if fp in self._by_fp:
            return self._by_fp[fp], False
        self._n += 1
        ev = Evidence(evidence_id=f"EV-{self._n:04d}", **fields)
        self._by_fp[fp] = ev
        return ev, True


def make_finding_id(attack_id: str, target_id: str, vuln_signature: str, taken: Set[str]) -> str:
    h = int(hashlib.sha256(f"{attack_id}|{target_id}|{vuln_signature}".encode()).hexdigest(), 16)
    n = h % 1000
    while f"TAIS-{attack_id}-{n:03d}" in taken:
        n = (n + 1) % 1000
    return f"TAIS-{attack_id}-{n:03d}"


@dataclass
class FindingDraft:
    key: Tuple[str, str]                 # (attack_id, vuln_signature)
    finding_id: str
    attack_id: str
    vuln_class: str
    status: FindingStatus
    impact: str
    evidence: List[Evidence] = field(default_factory=list)
    payload_ids: List[str] = field(default_factory=list)
    attempts: int = 0
    confirmed: int = 0
    notes: List[str] = field(default_factory=list)


class FindingBook:
    def __init__(self, target_id: str) -> None:
        self.target_id = target_id
        self.drafts: Dict[Tuple[str, str], FindingDraft] = {}

    def draft_for(self, attack_id: str, vuln_class: str) -> FindingDraft:
        key = (attack_id, vuln_class)
        if key not in self.drafts:
            fid = make_finding_id(attack_id, self.target_id, vuln_class, {d.finding_id for d in self.drafts.values()})
            self.drafts[key] = FindingDraft(key, fid, attack_id, vuln_class, FindingStatus.NOT_REPRODUCIBLE, "LOW")
        return self.drafts[key]
