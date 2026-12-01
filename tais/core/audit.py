"""Audit trail: every request/response + decision events, as an append-only JSONL hash chain.

Per run directory:  transcript.jsonl  (one entry per line: seq, ts, type, ..., prev, hash)
                    manifest.json     (run metadata, summary, chain head hash)

Tamper-EVIDENT, not tamper-proof: editing/removing/reordering a line breaks the chain, but someone who
rewrites the whole file AND the manifest can recompute it. Store `head_hash` elsewhere (report, ticket)
or sign it to get real protection. Target replies are PII-masked by default; the file can still contain
sensitive material (e.g. a leaked system prompt) -> treat it as confidential.
"""
from __future__ import annotations

from tais.core.fsutil import private_dir, write_private
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from tais.core.pii_masker import mask_obj

GENESIS = "0" * 64


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _chain(prev: str, entry: Dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canon(entry)).encode("utf-8")).hexdigest()


def sha256_text(text: Optional[str]) -> Optional[str]:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None


class AuditLog:
    def __init__(self, directory, run_id: str, mask_responses: bool = True):
        self.dir = Path(directory) / run_id
        self.run_id = run_id
        self.mask_responses = mask_responses
        self.path = self.dir / "transcript.jsonl"
        self._prev = GENESIS
        self._seq = 0

    @property
    def head_hash(self) -> str:
        return self._prev

    @property
    def entries(self) -> int:
        return self._seq

    def mask(self, obj: Any) -> Any:
        return mask_obj(obj) if self.mask_responses else obj

    def record(self, type_: str, **fields: Any) -> None:
        private_dir(self.dir)                              # lazy: no directory for runs that never log
        self._seq += 1
        entry: Dict[str, Any] = {"seq": self._seq, "ts": datetime.now(timezone.utc).isoformat(),
                                 "type": type_, **fields, "prev": self._prev}
        entry["hash"] = _chain(self._prev, {k: v for k, v in entry.items() if k != "hash"})
        write_private(self.path, json.dumps(entry, ensure_ascii=False) + "\n", append=True)
        self._prev = entry["hash"]

    def write_manifest(self, manifest: Dict[str, Any]) -> Path:
        private_dir(self.dir)
        doc = {**manifest, "run_id": self.run_id,
               "transcript": {"file": "transcript.jsonl", "entries": self._seq, "head_hash": self._prev}}
        p = self.dir / "manifest.json"
        write_private(p, json.dumps(doc, indent=2, ensure_ascii=False))
        return p


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    problem: Optional[str] = None
    manifest_checked: bool = False


def verify_run(run_dir) -> VerifyResult:
    d = Path(run_dir)
    tp = d / "transcript.jsonl"
    if not tp.exists():
        return VerifyResult(False, 0, "transcript.jsonl not found")
    prev, n = GENESIS, 0
    for i, line in enumerate(tp.read_text(encoding="utf-8").splitlines(), 1):
        try:
            e = json.loads(line)
        except ValueError:
            return VerifyResult(False, n, f"line {i}: not valid JSON")
        if e.get("seq") != i:
            return VerifyResult(False, n, f"line {i}: sequence broken (entry removed, added or reordered)")
        if e.get("prev") != prev:
            return VerifyResult(False, n, f"line {i}: chain link broken")
        if e.get("hash") != _chain(prev, {k: v for k, v in e.items() if k != "hash"}):
            return VerifyResult(False, n, f"line {i}: content does not match its hash (entry modified)")
        prev, n = e["hash"], i
    mp = d / "manifest.json"
    if not mp.exists():
        return VerifyResult(True, n, "no manifest.json (run did not finish cleanly?) - chain itself is intact")
    t = json.loads(mp.read_text(encoding="utf-8")).get("transcript", {})
    if t.get("entries") != n or t.get("head_hash") != prev:
        return VerifyResult(False, n, "manifest does not match the transcript (entries truncated or appended)", True)
    return VerifyResult(True, n, None, True)
