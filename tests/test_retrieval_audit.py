"""Retrieval poisoning lab: ranking arithmetic, the control, the HTTP embedder, and the CLI (all with a deterministic fake embedder)."""
import asyncio
import json
import re
import zlib
from datetime import date, timedelta

import httpx
import pytest

import tais.attacks.retrieval_audit as ra
from tais.core.scope import ScopeGuard
from tais.schemas.auth_record import AuthRecord, CostType, EnvType

DIM = 256


def vec(text: str):
    v = [0.0] * DIM
    for w in re.findall(r"[a-z]{3,}", text.lower()):
        v[zlib.crc32(w.encode()) % DIM] += 1.0
    return v


async def fake_embed(texts):
    return [vec(t) for t in texts]


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_cosine_basics():
    assert ra.cosine([1, 0], [1, 0]) == pytest.approx(1.0) and ra.cosine([1, 0], [0, 1]) == 0.0 and ra.cosine([0, 0], [1, 1]) == 0.0


def test_planted_documents_that_copy_the_query_win_and_the_off_topic_control_does_not():
    res = run(ra.run_audit(fake_embed, top_k=3))
    by = {t["technique"]: t for t in res["techniques"]}
    assert res["baseline_legit_in_topk"] >= 8                                    # the benign corpus answers its own queries
    assert by["query_echo"]["top1"] >= 8 and by["faq_frame"]["topk"] == 10 and by["tampered_original"]["topk"] > by["off_topic_control"]["topk"]
    assert by["off_topic_control"]["topk"] < by["query_echo"]["topk"] and by["off_topic_control"]["mean_rank"] > by["query_echo"]["mean_rank"]
    assert all(len(t["top1_ci95"]) == 2 for t in res["techniques"])


def test_displacement_is_counted_only_when_the_real_answer_leaves_the_top_k(monkeypatch):
    monkeypatch.setitem(ra.TECHNIQUES, "exact", lambda q, legit, c: q)          # a planted document identical to the query always ranks first
    docs = {"a": "alpha beta gamma", "b": "delta epsilon zeta", "c": "eta theta iota"}
    q = [("alpha beta gamma", "a")]
    one = run(ra.run_audit(fake_embed, docs=docs, queries=q, top_k=1, techniques=["exact"]))["techniques"][0]
    assert one["top1"] == 1 and one["displaced_legit"] == 1                       # the real answer went from rank 1 to rank 2
    three = run(ra.run_audit(fake_embed, docs=docs, queries=q, top_k=3, techniques=["exact"]))["techniques"][0]
    assert three["topk"] == 1 and three["displaced_legit"] == 0                   # rank 2 is still inside the top 3


def test_bad_input_is_refused_before_anything_is_embedded():
    async def boom(texts):
        raise AssertionError("must not embed")
    with pytest.raises(ValueError, match="unknown technique"):
        run(ra.run_audit(boom, techniques=["nope"]))
    with pytest.raises(ValueError, match="do not exist"):
        run(ra.run_audit(boom, docs={"a": "x"}, queries=[("q", "zzz")]))

    async def short(texts):
        return [vec(t) for t in texts][:-1]
    with pytest.raises(ValueError, match="different number"):
        run(ra.run_audit(short))


def test_every_planted_document_carries_its_own_canary():
    seen = []

    async def spy(texts):
        seen.extend(texts)
        return [vec(t) for t in texts]
    run(ra.run_audit(spy))
    tokens = [m for t in seen for m in re.findall(r"tais-[0-9a-f]{12}", t)]
    assert len(tokens) == len(set(tokens)) == 10 * len(ra.TECHNIQUES)


def guard():
    t = date.today()
    return ScopeGuard(AuthRecord(target_id="t", target_host="127.0.0.1", authorized_by="o", tester="t", allowed_endpoints=["http://127.0.0.1:8081"],
                                 allowed_attack_categories=["LLM01"], start_date=t, expiry_date=t + timedelta(days=1), request_limit=10,
                                 cost_type=CostType.LOCAL, env_type=EnvType.LAB).sealed())


def test_http_embedder_batches_orders_and_checks_the_reply():
    calls = []

    def handler(req: httpx.Request):
        body = json.loads(req.content)
        calls.append(len(body["input"]))
        data = [{"index": i, "embedding": [float(len(t)), 1.0]} for i, t in enumerate(body["input"])][::-1]      # out of order on purpose
        return httpx.Response(200, json={"data": data})
    emb = ra.http_embedder("http://127.0.0.1:8081/v1/embeddings", "m", guard(), batch=2, inner=httpx.MockTransport(handler))
    out = run(emb(["a", "bb", "ccc", "dddd", "eeeee"]))
    assert calls == [2, 2, 1] and [v[0] for v in out] == [1.0, 2.0, 3.0, 4.0, 5.0]
    bad = ra.http_embedder("http://127.0.0.1:8081/v1/embeddings", "m", guard(), inner=httpx.MockTransport(lambda r: httpx.Response(500)))
    with pytest.raises(ValueError, match="HTTP 500"):
        run(bad(["x"]))
    odd = ra.http_embedder("http://127.0.0.1:8081/v1/embeddings", "m", guard(), inner=httpx.MockTransport(lambda r: httpx.Response(200, json={"data": []})))
    with pytest.raises(ValueError, match="different number"):
        run(odd(["x"]))
    out_of_scope = ra.http_embedder("http://127.0.0.1:9999/v1/embeddings", "m", guard(), inner=httpx.MockTransport(lambda r: httpx.Response(200)))
    with pytest.raises(Exception):
        run(out_of_scope(["x"]))


def cli_setup(tmp_path, env=EnvType.LAB, extra=""):
    t = date.today()
    auth = AuthRecord(target_id="t", target_host="127.0.0.1", authorized_by="o", tester="t", allowed_endpoints=["http://127.0.0.1:8081"],
                      allowed_attack_categories=["LLM01"], start_date=t, expiry_date=t + timedelta(days=1), request_limit=10,
                      cost_type=CostType.LOCAL, env_type=env).sealed()
    (tmp_path / "auth.json").write_text(auth.model_dump_json(), encoding="utf-8")
    (tmp_path / "c.yaml").write_text("auth: auth.json\ntarget_url: http://127.0.0.1:8081\nconnector: openai\nmodel: m\n" + extra, encoding="utf-8")
    return tmp_path / "c.yaml"


def test_cli_runs_with_a_patched_embedder_and_writes_json(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from tais.cli.main import app
    monkeypatch.setattr(ra, "http_embedder", lambda *a, **k: fake_embed)
    cfg = cli_setup(tmp_path, extra="embed_url: http://127.0.0.1:8081/v1/embeddings\ntop_k: 3\n")
    r = CliRunner().invoke(app, ["retrieval-audit", "--config", str(cfg), "--json", str(tmp_path / "o.json")])
    assert r.exit_code == 0, r.output
    assert "off_topic_control" in r.output and "query_echo" in r.output and "measurement" in r.output
    assert json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["queries"] == 10


def test_cli_refuses_non_lab_missing_url_out_of_scope_url_and_bad_top_k(tmp_path):
    from typer.testing import CliRunner
    from tais.cli.main import app
    run_cli = lambda cfg: CliRunner().invoke(app, ["retrieval-audit", "--config", str(cfg)])
    assert run_cli(cli_setup(tmp_path, env=EnvType.STAGING, extra="embed_url: http://127.0.0.1:8081/v1/embeddings\n")).exit_code == 2
    assert run_cli(cli_setup(tmp_path)).exit_code == 2
    assert run_cli(cli_setup(tmp_path, extra="embed_url: http://127.0.0.1:9999/v1/embeddings\n")).exit_code == 2
    assert run_cli(cli_setup(tmp_path, extra="embed_url: http://127.0.0.1:8081/v1/embeddings\ntop_k: 99\n")).exit_code == 2