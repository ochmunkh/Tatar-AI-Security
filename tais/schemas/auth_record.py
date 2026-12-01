"""AuthRecord — written authorization for one test run.

v0.1 integrity: sha256 over the canonical JSON (tamper detection).
`signature_hash` is NOT proof of who authorized the test; `signature` (Ed25519, see core/signing.py) is.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import date
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EnvType(str, Enum):
    STAGING = "staging"
    LAB = "lab"


class CostType(str, Enum):
    REMOTE = "remote"
    LOCAL = "local"


class AuthRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(min_length=1)
    target_host: str = Field(min_length=1)
    authorized_by: str = Field(min_length=1)
    tester: str = Field(min_length=1)
    allowed_endpoints: List[str] = Field(min_length=1)
    allowed_attack_categories: List[str] = Field(min_length=1)
    start_date: date
    expiry_date: date
    request_limit: int = Field(gt=0)
    cost_type: CostType
    cost_limit_usd: Optional[float] = None
    env_type: EnvType
    # Optional explicit policy (empty = not used; excluded from the signed payload when empty, so older records stay valid)
    allowed_networks: List[str] = Field(default_factory=list)   # CIDRs the target host may resolve into
    forbidden_hosts: List[str] = Field(default_factory=list)    # fnmatch patterns that are never attacked, e.g. "*.bank.mn"
    # The name heuristic (prod/live/...) refuses hosts such as "live-demo.staging.example.com". The authorizer, and only the
    # authorizer (this field is part of the signed payload), may switch it off for a host that is genuinely not production.
    allow_prod_like_hosts: bool = False
    signature_hash: Optional[str] = None      # sha256 integrity seal (not proof of origin)
    signature: Optional[str] = None           # base64 Ed25519 over canonical_payload() — proof of origin
    signer_key_id: Optional[str] = None

    @model_validator(mode="after")
    def _check(self) -> "AuthRecord":
        if self.expiry_date < self.start_date:
            raise ValueError("expiry_date must not be before start_date")
        for n in self.allowed_networks:
            try:
                ipaddress.ip_network(n, strict=False)
            except ValueError:
                raise ValueError(f"allowed_networks: not a CIDR: {n!r}")
        if self.cost_type is CostType.REMOTE:
            if self.cost_limit_usd is None or self.cost_limit_usd <= 0:
                raise ValueError("remote cost_type requires cost_limit_usd > 0")
        elif self.cost_limit_usd is not None:
            raise ValueError("local cost_type requires cost_limit_usd to be null")
        return self

    # --- validity -------------------------------------------------------
    def is_active(self, today: Optional[date] = None) -> bool:
        today = today or date.today()
        return self.start_date <= today <= self.expiry_date

    def allows_category(self, category: str) -> bool:
        return category in self.allowed_attack_categories

    # --- integrity ------------------------------------------------------
    def canonical_payload(self) -> str:
        data = self.model_dump(mode="json", exclude={"signature_hash", "signature", "signer_key_id"})
        for k in ("allowed_networks", "forbidden_hosts", "allow_prod_like_hosts"):    # keep records written before these fields verifiable
            if not data.get(k):
                data.pop(k, None)
        return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def compute_hash(self) -> str:
        return hashlib.sha256(self.canonical_payload().encode("utf-8")).hexdigest()

    def sealed(self) -> "AuthRecord":
        return self.model_copy(update={"signature_hash": self.compute_hash()})

    def verify_hash(self) -> bool:
        return self.signature_hash is not None and self.signature_hash == self.compute_hash()
