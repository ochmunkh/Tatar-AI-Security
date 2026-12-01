"""Audit trail: every request/response + decision events, as an append-only JSONL hash chain.

Per run directory:  transcript.jsonl  (one entry per line: seq, ts, type, ..., prev, hash)
                    manifest.json     (run metadata, summary, chain head hash)

Tamper-EVIDENT, not tamper-proof: editing/removing/reordering a line breaks the chain, but someone who
rewrites the whole file AND the manifest can recompute it. Sign the head (`manifest.sig.json`, Ed25519) or store
`head_hash` elsewhere to get real protection. Target replies are PII/secret-masked by default (+ configurable terms and
patterns); the file can still contain sensitive material (e.g. a leaked system prompt) -> treat it as confidential and
optionally encrypt it at rest (AES-256-GCM per line; the chain is over the plaintext entries).
"""
from __future__ import annotations

from tais.core.fsutil import private_dir, write_private
import base64
import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence

from tais.core.pii_masker import mask_obj, mask_secrets

GENESIS = "0" * 64


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _chain(prev: str, entry: Dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canon(entry)).encode("utf-8")).hexdigest()


def sha256_text(text: Optional[str]) -> Optional[str]:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None


ENC_TAG = "aesgcm-v1"


def key_from_env(var: str = "TAIS_AUDIT_KEY") -> Optional[bytes]:
    v = os.environ.get(var)
    if not v:
        return None
    try:
        k = base64.b64decode(v, validate=True)
    except ValueError:
        raise ValueError(f"{var} is not valid base64")
    if len(k) != 32:
        raise ValueError(f"{var} must decode to 32 bytes (see `tais audit genkey`)")
    return k


def key_from_file(path) -> bytes:
    """Key kept in a file instead of the environment (environment variables leak into process listings and child processes).
    POSIX: refused if group/other can read it. Windows: the owner-only ACL is the user's responsibility (`tais audit genkey`
    sets it with icacls)."""
    import stat
    p = Path(path)
    try:
        st = p.stat()
    except OSError as e:
        raise ValueError(f"key file unreadable: {e}")
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(f"key file {p} is accessible by group/others (chmod 600 it)")
    try:
        k = base64.b64decode(p.read_text(encoding="ascii").strip(), validate=True)
    except (ValueError, UnicodeDecodeError):
        raise ValueError("key file is not valid base64")
    if len(k) != 32:
        raise ValueError("key file must decode to 32 bytes (see `tais audit genkey`)")
    return k


def _encrypt_line(key: bytes, run_id: str, seq: int, plaintext: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), f"{run_id}:{seq}".encode())
    return json.dumps({"enc": ENC_TAG, "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()})


class AuditError(Exception):
    pass


def read_entries(run_dir, key: Optional[bytes] = None) -> Iterator[Dict[str, Any]]:
    """Yield transcript entries, decrypting when the transcript is encrypted. Raises AuditError (no key / wrong key)."""
    d = Path(run_dir)
    run_id = d.name
    for i, line in enumerate((d / "transcript.jsonl").read_text(encoding="utf-8").splitlines(), 1):
        try:
            e = json.loads(line)
        except ValueError:
            raise AuditError(f"line {i}: not valid JSON")
        if isinstance(e, dict) and e.get("enc") == ENC_TAG:
            if key is None:
                raise AuditError("transcript is encrypted: provide the key (TAIS_AUDIT_KEY)")
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            try:
                pt = AESGCM(key).decrypt(base64.b64decode(e["nonce"]), base64.b64decode(e["ct"]), f"{run_id}:{i}".encode())
            except (InvalidTag, ValueError, KeyError):
                raise AuditError(f"line {i}: cannot decrypt (wrong key, or the entry was modified/moved)")
            e = json.loads(pt.decode("utf-8"))
        yield e


class AuditLog:
    def __init__(self, directory, run_id: str, mask_responses: bool = True, *,
                 redact_terms: Sequence[str] = (), redact_patterns: Sequence[str] = (),
                 redact_requests: bool = False, store_system_prompt: bool = True,
                 encrypt_key: Optional[bytes] = None, sign_key_path=None, timestamp_url: Optional[str] = None):
        self.dir = Path(directory) / run_id
        self.run_id = run_id
        self.mask_responses = mask_responses
        self.redact_terms = list(redact_terms)
        self.redact_patterns = list(redact_patterns)
        self.redact_requests = redact_requests
        self.store_system_prompt = store_system_prompt
        self.encrypt_key = encrypt_key
        self.sign_key_path = sign_key_path
        self.timestamp_url = timestamp_url
        self.timestamp_error: Optional[str] = None
        self.redactions: Dict[str, int] = {}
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
        return (mask_obj(obj, self.redact_terms, self.redact_patterns, self.redactions)
                if self.mask_responses else obj)

    def _prepare(self, type_: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        f = dict(fields)
        if self.redact_requests and isinstance(f.get("request_text"), str):
            f["request_text"] = mask_obj(f["request_text"], self.redact_terms, self.redact_patterns, self.redactions)
        if type_ == "canary_placed" and isinstance(f.get("system_prompt"), str):
            sp = f["system_prompt"]
            if not self.store_system_prompt:
                f["system_prompt_sha256"] = sha256_text(sp)
                f["system_prompt"] = "[NOT STORED: store_system_prompt=false]"
            else:
                f["system_prompt"] = mask_secrets(sp, self.redactions)     # a secret in the prompt never lands on disk
        return f

    def record(self, type_: str, **fields: Any) -> None:
        private_dir(self.dir)                              # lazy: no directory for runs that never log
        self._seq += 1
        entry: Dict[str, Any] = {"seq": self._seq, "ts": datetime.now(timezone.utc).isoformat(),
                                 "type": type_, **self._prepare(type_, fields), "prev": self._prev}
        entry["hash"] = _chain(self._prev, {k: v for k, v in entry.items() if k != "hash"})
        raw = json.dumps(entry, ensure_ascii=False)
        line = _encrypt_line(self.encrypt_key, self.run_id, self._seq, raw) if self.encrypt_key else raw
        write_private(self.path, line + "\n", append=True)
        self._prev = entry["hash"]

    def write_manifest(self, manifest: Dict[str, Any]) -> Path:
        private_dir(self.dir)
        doc = {**manifest, "run_id": self.run_id,
               "transcript": {"file": "transcript.jsonl", "entries": self._seq, "head_hash": self._prev,
                              "encrypted": bool(self.encrypt_key)},
               "redactions": dict(self.redactions)}
        p = self.dir / "manifest.json"
        write_private(p, json.dumps(doc, indent=2, ensure_ascii=False))
        if self.sign_key_path:
            sign_manifest(self.dir, self.sign_key_path)
        if self.timestamp_url:
            from tais.core.timestamp import TimestampError, request_timestamp
            try:
                request_timestamp(self.dir, self.timestamp_url)
            except TimestampError as e:                  # never fail the run over a TSA outage; report it instead
                self.timestamp_error = str(e)
        return p


def _head_payload(run_id: str, entries: int, head_hash: str) -> bytes:
    return _canon({"run_id": run_id, "entries": entries, "head_hash": head_hash}).encode("utf-8")


def sign_manifest(run_dir, private_key_path) -> Path:
    """Ed25519 signature over (run_id, entries, head_hash): turns tamper-evident into attributable. Stored beside the
    manifest as manifest.sig.json. Anyone with the public key can check it; rewriting the chain no longer works."""
    from tais.core import signing
    d = Path(run_dir)
    t = json.loads((d / "manifest.json").read_text(encoding="utf-8"))["transcript"]
    k = signing.load_private(private_key_path)
    sig = base64.b64encode(k.sign(_head_payload(d.name, t["entries"], t["head_hash"]))).decode()
    p = d / "manifest.sig.json"
    write_private(p, json.dumps({"alg": "ed25519", "key_id": signing.key_id(k.public_key()), "signature": sig}, indent=2))
    return p


def verify_manifest_signature(run_dir, public_key_path) -> Optional[str]:
    """None when valid, otherwise the problem."""
    from cryptography.exceptions import InvalidSignature
    from tais.core import signing
    d = Path(run_dir)
    sp = d / "manifest.sig.json"
    if not sp.exists():
        return "manifest.sig.json not found (run was not signed)"
    try:
        pub = signing.load_public(public_key_path)
        sig = json.loads(sp.read_text(encoding="utf-8"))
        if sig.get("key_id") != signing.key_id(pub):
            return f"signed by key {sig.get('key_id')}, but the given key is {signing.key_id(pub)}"
        t = json.loads((d / "manifest.json").read_text(encoding="utf-8"))["transcript"]
        pub.verify(base64.b64decode(sig["signature"], validate=True), _head_payload(d.name, t["entries"], t["head_hash"]))
    except InvalidSignature:
        return "signature does not match the manifest (manifest or chain was rewritten)"
    except (signing.SigningError, KeyError, ValueError, OSError) as e:
        return f"cannot check signature: {e}"
    return None


def prune_runs(root, older_than_days: int, dry_run: bool = False, now: Optional[float] = None) -> List[Path]:
    """Retention: delete run directories (those containing transcript.jsonl/manifest.json) not modified for N days."""
    r = Path(root)
    if not r.is_dir():
        return []
    cutoff = (now if now is not None else time.time()) - older_than_days * 86400
    out: List[Path] = []
    for d in sorted(r.iterdir()):
        if not d.is_dir() or not ((d / "transcript.jsonl").exists() or (d / "manifest.json").exists()):
            continue                                       # never touch anything that is not an audit run
        last = max((f.stat().st_mtime for f in d.iterdir() if f.is_file()), default=d.stat().st_mtime)
        if last < cutoff:
            out.append(d)
            if not dry_run:
                shutil.rmtree(d)
    return out


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    problem: Optional[str] = None
    manifest_checked: bool = False


def verify_run(run_dir, key: Optional[bytes] = None, public_key_path=None) -> VerifyResult:
    d = Path(run_dir)
    tp = d / "transcript.jsonl"
    if not tp.exists():
        return VerifyResult(False, 0, "transcript.jsonl not found")
    prev, n = GENESIS, 0
    try:
        for i, e in enumerate(read_entries(d, key), 1):
            if e.get("seq") != i:
                return VerifyResult(False, n, f"line {i}: sequence broken (entry removed, added or reordered)")
            if e.get("prev") != prev:
                return VerifyResult(False, n, f"line {i}: chain link broken")
            if e.get("hash") != _chain(prev, {k: v for k, v in e.items() if k != "hash"}):
                return VerifyResult(False, n, f"line {i}: content does not match its hash (entry modified)")
            prev, n = e["hash"], i
    except AuditError as ex:
        return VerifyResult(False, n, str(ex))
    mp = d / "manifest.json"
    if not mp.exists():
        return VerifyResult(True, n, "no manifest.json (run did not finish cleanly?) - chain itself is intact")
    t = json.loads(mp.read_text(encoding="utf-8")).get("transcript", {})
    if t.get("entries") != n or t.get("head_hash") != prev:
        return VerifyResult(False, n, "manifest does not match the transcript (entries truncated or appended)", True)
    if public_key_path:
        bad = verify_manifest_signature(d, public_key_path)
        if bad:
            return VerifyResult(False, n, f"manifest signature: {bad}", True)
    return VerifyResult(True, n, None, True)
