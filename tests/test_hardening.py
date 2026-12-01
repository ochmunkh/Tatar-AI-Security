"""Self-protection of the tool: hostile targets, file permissions."""
import asyncio
import os
import stat
import sys

import httpx
import pytest

from tais.connectors.base import ConnectorFailure
from tais.connectors.http_util import MAX_RESPONSE_BYTES
from tais.connectors.openai_compat import OpenAICompatConnector
from tais.connectors.mcp_conn import MCPStreamableHttpAdapter
from tais.core.audit import AuditLog
from tais.core.fsutil import private_dir, write_private
from tais.core.models import Message

posix_only = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX permission bits")


def conn(handler, **kw):
    return OpenAICompatConnector("http://x/v1", "m", check_model=False, transport=httpx.MockTransport(handler), **kw)


def send(c):
    return asyncio.run(c.send([Message(role="user", content="hi")]))


def test_oversized_body_is_refused_not_buffered():
    def h(req):
        big = b'{"choices":[{"message":{"content":"' + b"A" * (MAX_RESPONSE_BYTES + 10) + b'"}}]}'
        return httpx.Response(200, content=big)          # no content-length header declared by MockTransport? either path must fail
    with pytest.raises(ConnectorFailure) as e:
        send(conn(h))
    assert "larger than" in e.value.message


def test_declared_oversize_is_refused_early():
    def h(req):
        return httpx.Response(200, headers={"content-length": str(MAX_RESPONSE_BYTES * 5)}, content=b"{}")
    with pytest.raises(ConnectorFailure) as e:
        send(conn(h))
    assert "declared" in e.value.message or "larger than" in e.value.message


def test_redirects_are_never_followed():
    hits = []

    def h(req):
        hits.append(str(req.url))
        if req.url.host == "x":
            return httpx.Response(302, headers={"location": "http://evil.example.org/steal"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "pwned"}}]})
    with pytest.raises(ConnectorFailure) as e:
        send(conn(h))
    assert e.value.kind == "http" and hits == ["http://x/v1/chat/completions"]


def test_mcp_http_is_capped_too():
    def h(req):
        return httpx.Response(200, headers={"content-length": str(MAX_RESPONSE_BYTES * 2)}, content=b"{}")
    a = MCPStreamableHttpAdapter("http://localhost:9/mcp", transport=httpx.MockTransport(h))
    with pytest.raises(ConnectorFailure):
        asyncio.run(a.list_tools())


@posix_only
def test_audit_and_report_files_are_owner_only(tmp_path, make_auth):
    from helpers import SPL, Target, go, leaky, pipe
    from tais.core.pipeline import PipelineConfig
    from tais.reporters import build_report, write_reports
    log = AuditLog(tmp_path / "runs", "r1")
    p = pipe(make_auth(), Target(leaky))
    res = go(p.run(SPL, audit=log))
    modes = {f: stat.S_IMODE(os.stat(f).st_mode) for f in log.dir.iterdir()}
    assert set(modes.values()) == {0o600} and stat.S_IMODE(os.stat(log.dir).st_mode) == 0o700
    paths = write_reports(tmp_path / "rep", build_report(res, p.cfg, SPL), "x")
    assert all(stat.S_IMODE(os.stat(f).st_mode) == 0o600 for f in paths)
    assert stat.S_IMODE(os.stat(tmp_path / "rep").st_mode) == 0o700


@posix_only
def test_write_private_tightens_a_preexisting_loose_file(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("old")
    os.chmod(f, 0o644)
    write_private(f, "new")
    assert f.read_text() == "new" and stat.S_IMODE(os.stat(f).st_mode) == 0o600


@posix_only
def test_existing_directory_permissions_are_not_changed(tmp_path):
    d = tmp_path / "mine"
    d.mkdir()
    os.chmod(d, 0o755)
    private_dir(d)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o755
