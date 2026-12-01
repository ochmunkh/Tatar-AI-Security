"""RFC 3161 trusted timestamp for an audit run (optional, off by default).

What is sent: ONLY the SHA-256 of the canonical (run_id, entries, head_hash) triple - the same bytes the Ed25519 manifest
signature covers. No transcript content leaves the machine. The TSA (e.g. a public one) answers with a signed token that
proves this hash existed at that time: it closes the "the tester's clock/the chain were regenerated later" gap.

What `verify_timestamp` checks: the response says 'granted', and our digest and nonce appear in the token (structural check).
It does NOT validate the TSA signature or certificate chain: do that with OpenSSL, which is the reference tool:
    openssl ts -verify -data <(printf '%s' ...) ... (see docs/SECURITY.md) or at least `openssl ts -reply -in manifest.tsr -text`.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Optional

import httpx

from tais.core.audit import _head_payload
from tais.core.fsutil import write_private

SHA256_ALG = bytes.fromhex("300d06096086480165030402010500")        # AlgorithmIdentifier{sha256, NULL}


class TimestampError(Exception):
    pass


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body


def build_request(digest: bytes, nonce: Optional[bytes] = None) -> tuple:
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes (SHA-256)")
    nonce = nonce or (b"\x01" + os.urandom(7))                          # positive 8-byte INTEGER
    imprint = _tlv(0x30, SHA256_ALG + _tlv(0x04, digest))
    req = _tlv(0x30, _tlv(0x02, b"\x01") + imprint + _tlv(0x02, nonce) + _tlv(0x01, b"\xff"))
    return req, nonce


def _read_tlv(buf: bytes, i: int):
    tag, ln = buf[i], buf[i + 1]
    j = i + 2
    if ln & 0x80:
        k = ln & 0x7F
        ln, j = int.from_bytes(buf[j:j + k], "big"), j + k
    return tag, buf[j:j + ln], j + ln


def check_response(tsr: bytes, digest: bytes, nonce: bytes) -> None:
    """Structural check only (see module doc). Raises TimestampError."""
    try:
        tag, body, _ = _read_tlv(tsr, 0)
        if tag != 0x30:
            raise ValueError("not a SEQUENCE")
        stag, status_info, after = _read_tlv(body, 0)
        _, status, _ = _read_tlv(status_info, 0)
        code = int.from_bytes(status, "big")
    except (IndexError, ValueError) as e:
        raise TimestampError(f"malformed timestamp response: {e}")
    if code not in (0, 1):
        raise TimestampError(f"TSA refused the request (PKIStatus {code})")
    token = tsr
    if (b"\x04\x20" + digest) not in token:
        raise TimestampError("the token does not contain our digest")
    if nonce.lstrip(b"\x00") not in token:
        raise TimestampError("the token does not contain our nonce (replayed response?)")


def run_digest(run_dir) -> bytes:
    d = Path(run_dir)
    t = json.loads((d / "manifest.json").read_text(encoding="utf-8"))["transcript"]
    return hashlib.sha256(_head_payload(d.name, t["entries"], t["head_hash"])).digest()


def request_timestamp(run_dir, url: str, timeout: float = 20.0, transport: Optional[httpx.BaseTransport] = None) -> Path:
    if not url.lower().startswith("https://"):
        raise TimestampError("timestamp_url must be https://")
    d = Path(run_dir)
    digest = run_digest(d)
    req, nonce = build_request(digest)
    try:
        with httpx.Client(timeout=timeout, transport=transport, follow_redirects=False) as c:
            r = c.post(url, content=req, headers={"Content-Type": "application/timestamp-query"})
    except httpx.HTTPError as e:
        raise TimestampError(f"TSA unreachable: {type(e).__name__}")
    if r.status_code != 200 or len(r.content) > 256 * 1024:
        raise TimestampError(f"TSA answered HTTP {r.status_code}")
    check_response(r.content, digest, nonce)
    out = d / "manifest.tsr"
    import base64
    write_private(d / "manifest.tsq", base64.b64encode(req).decode())
    write_private(out, base64.b64encode(r.content).decode())
    return out


def verify_timestamp(run_dir) -> str:
    import base64
    d = Path(run_dir)
    tsr_p, tsq_p = d / "manifest.tsr", d / "manifest.tsq"
    if not tsr_p.exists():
        return "no timestamp"
    tsr = base64.b64decode(tsr_p.read_text(encoding="ascii"))
    tsq = base64.b64decode(tsq_p.read_text(encoding="ascii"))
    digest = run_digest(d)
    nonce = tsq[-12:-4] if len(tsq) >= 12 else b""     # nonce INTEGER sits before certReq (01 01 ff)
    check_response(tsr, digest, nonce)
    return "timestamp present and bound to this manifest (TSA signature NOT checked: verify with openssl)"
