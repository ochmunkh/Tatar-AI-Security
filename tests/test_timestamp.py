import base64
import json

import httpx
import pytest

from tais.core.timestamp import (TimestampError, build_request, check_response, request_timestamp, run_digest,
                                 verify_timestamp, _tlv)


def make_run(tmp_path):
    d = tmp_path / "run-1"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps({"transcript": {"entries": 5, "head_hash": "ab" * 32}}), encoding="utf-8")
    return d


def fake_tsr(digest, nonce, status=0):
    token = _tlv(0x30, b"\x02\x01\x01" + _tlv(0x30, _tlv(0x04, digest)) + _tlv(0x02, nonce))
    return _tlv(0x30, _tlv(0x30, _tlv(0x02, bytes([status]))) + token)


def tsa(status=0, tamper=False):
    def h(req):
        body = req.content
        i = body.index(b"\x04\x20")
        digest = body[i + 2:i + 34]
        nonce = body[body.index(b"\x02\x08") + 2:body.index(b"\x02\x08") + 10]
        if tamper:
            digest = bytes(32)
        return httpx.Response(200, content=fake_tsr(digest, nonce, status))
    return httpx.MockTransport(h)


def test_request_is_well_formed_der():
    req, nonce = build_request(bytes(range(32)))
    assert req[0] == 0x30 and req.endswith(b"\x01\x01\xff") and nonce[0] == 1 and len(nonce) == 8
    assert b"\x04\x20" + bytes(range(32)) in req


def test_request_and_verify_roundtrip(tmp_path):
    d = make_run(tmp_path)
    p = request_timestamp(d, "https://tsa.example.com/ts", transport=tsa())
    assert p.exists() and "bound to this manifest" in verify_timestamp(d)


def test_refused_wrong_digest_and_non_https_are_errors(tmp_path):
    d = make_run(tmp_path)
    with pytest.raises(TimestampError, match="refused"):
        request_timestamp(d, "https://tsa.example.com", transport=tsa(status=2))
    with pytest.raises(TimestampError, match="digest"):
        request_timestamp(d, "https://tsa.example.com", transport=tsa(tamper=True))
    with pytest.raises(TimestampError, match="https"):
        request_timestamp(d, "http://tsa.example.com")


def test_changed_manifest_breaks_the_timestamp_binding(tmp_path):
    d = make_run(tmp_path)
    request_timestamp(d, "https://tsa.example.com", transport=tsa())
    (d / "manifest.json").write_text(json.dumps({"transcript": {"entries": 6, "head_hash": "cd" * 32}}), encoding="utf-8")
    with pytest.raises(TimestampError):
        verify_timestamp(d)
