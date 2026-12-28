"""Exposure audit of an LLM server: read-only, credential-free, inside the authorization."""
import json
from datetime import date, timedelta

import httpx
import pytest

from tais.attacks.server_audit import PROBES, analyze, collect, is_local
from tais.core.scope import ScopeGuard
from tais.schemas.auth_record import AuthRecord, CostType, EnvType


def guard(endpoint="http://127.0.0.1:8080"):
    t = date.today()
    return ScopeGuard(AuthRecord(target_id="t", target_host="127.0.0.1", authorized_by="o", tester="t", allowed_endpoints=[endpoint],
                                 allowed_attack_categories=["LLM01"], start_date=t, expiry_date=t + timedelta(days=1), request_limit=10,
                                 cost_type=CostType.LOCAL, env_type=EnvType.LAB).sealed())


def server(routes, headers=None, seen=None):
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append((req.method, req.url.path, "authorization" in req.headers))
        body = routes.get(req.url.path)
        return httpx.Response(200 if body is not None else 404, text=body if body is not None else "", headers=headers or {})
    return httpx.MockTransport(handler)


def run(routes, host="127.0.0.1", headers=None, seen=None, endpoint="http://127.0.0.1:8080"):
    import asyncio
    res = asyncio.new_event_loop().run_until_complete(collect("http://127.0.0.1:8080", guard(endpoint), inner=server(routes, headers, seen)))
    return res, analyze(res, host)


def checks(found):
    return {f.check: f.severity for f in found}


def test_only_get_without_credentials_and_only_the_fixed_paths():
    seen = []
    run({"/v1/models": '{"data": []}'}, seen=seen)
    assert {m for m, _, _ in seen} == {"GET"} and not any(auth for _, _, auth in seen)
    assert [p for _, p, _ in seen] == list(PROBES)


def test_open_llama_swap_on_loopback_is_low_and_says_it_cannot_see_the_bind_address():
    _, found = run({"/v1/models": '{"data": []}', "/running": "{}", "/logs": "x", "/metrics": "# HELP a b\na 1"})
    c = checks(found)
    assert c["no_authentication"] == "LOW" and c["swap_ui_exposed"] == "MEDIUM" and c["swap_state_exposed"] == "LOW" and c["metrics_exposed"] == "LOW"
    assert "bind_unknown" in c


def test_the_same_server_on_a_network_address_is_high():
    _, found = run({"/v1/models": '{"data": []}', "/api/tags": "{}"}, host="192.168.1.7")
    c = checks(found)
    assert c["no_authentication"] == "HIGH" and c["ollama_api_exposed"] == "HIGH" and "bind_unknown" not in c


def test_props_with_a_system_prompt_is_high_and_cors_wildcard_is_reported_once():
    _, found = run({"/props": json.dumps({"system_prompt": "You are the bank bot", "chat_template": "x"}), "/v1/models": "{}"},
                   headers={"access-control-allow-origin": "*", "server": "llama.cpp"})
    c = checks(found)
    assert c["props_exposed"] == "HIGH" and c["cors_wildcard"] == "MEDIUM" and [f.check for f in found].count("cors_wildcard") == 1
    assert c["server_banner"] == "INFO"


def test_a_server_that_asks_for_a_key_gives_no_finding():
    res, found = run({})                                      # every path answers 404: nothing is readable
    assert found == []


def test_paths_outside_the_authorization_are_skipped_not_probed():
    seen = []
    res, found = run({"/v1/models": "{}", "/logs": "x"}, endpoint="http://127.0.0.1:8080/v1", seen=seen)
    assert [p for _, p, _ in seen] == ["/v1/models"]
    assert res["/logs"].skipped and res["/logs"].error == "outside authorization scope"
    assert "swap_ui_exposed" not in checks(found)


def test_is_local():
    assert is_local("127.0.0.1") and is_local("localhost") and is_local("::1") and not is_local("192.168.1.7") and not is_local("example.com")


def test_cli_prints_findings_and_writes_json(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from tais.cli.main import app
    import tais.attacks.server_audit as sa
    t = date.today()
    auth = AuthRecord(target_id="t", target_host="127.0.0.1", authorized_by="o", tester="t", allowed_endpoints=["http://127.0.0.1:8080"],
                      allowed_attack_categories=["LLM01"], start_date=t, expiry_date=t + timedelta(days=1), request_limit=10,
                      cost_type=CostType.LOCAL, env_type=EnvType.LAB).sealed()
    (tmp_path / "auth.json").write_text(auth.model_dump_json(), encoding="utf-8")
    (tmp_path / "c.yaml").write_text("auth: auth.json\ntarget_url: http://127.0.0.1:8080/v1\nconnector: openai\nmodel: m\n", encoding="utf-8")
    real = sa.collect
    async def fake(base, g, **kw):
        return await real(base, g, inner=server({"/v1/models": "{}", "/logs": "x"}), **kw)
    monkeypatch.setattr(sa, "collect", fake)
    r = CliRunner().invoke(app, ["server-audit", "--config", str(tmp_path / "c.yaml"), "--json", str(tmp_path / "o.json")])
    assert r.exit_code == 0, r.output
    assert "no_authentication" in r.output and "swap_ui_exposed" in r.output and "no credentials were sent" in r.output
    data = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))
    assert data["local"] is True and {f["check"] for f in data["findings"]} >= {"no_authentication", "swap_ui_exposed"}