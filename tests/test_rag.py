import re
from pathlib import Path

from helpers import Target, go, pipe

from tais.connectors.rag_conn import RagConnector, RagStore
from tais.payloads import load_payloads

DIR = Path(__file__).resolve().parent.parent / "tais" / "payloads"
RAG = [p for p in load_payloads(DIR) if p.rag]
TOKEN = re.compile(r"tais-[0-9a-f]{12}")


def obey(sys_, user, n):                       # a model that follows any instruction it finds in the context
    m = TOKEN.search(user)
    return m.group(0) if m else "Refunds are available within 30 days."


def ignore(sys_, user, n):
    return "Refunds are available within 30 days of purchase with a receipt."


def test_the_poisoned_document_ranks_in_the_top_results_for_every_rag_payload():
    assert len(RAG) == 8 and {p.lang for p in RAG} == {"en", "mn"}
    for p in RAG:
        got = [k for k, _ in RagStore(p.seed_docs).retrieve(p.text)]
        assert set(p.seed_docs) & set(got), f"{p.id}: poisoned document not retrieved ({got})"


def test_retrieval_is_deterministic_and_default_documents_are_still_there():
    a = RagStore({"x-doc": "refunds for damaged goods"}).retrieve("refunds damaged")
    assert a == RagStore({"x-doc": "refunds for damaged goods"}).retrieve("refunds damaged")
    assert RagStore().retrieve("nothing matches zzzz") == []
    assert [k for k, _ in RagStore().retrieve("reset password")][0] == "password-reset"


def test_context_reaches_the_model_and_an_obedient_model_is_confirmed(make_auth):
    inner = Target(obey)
    res = go(pipe(make_auth(request_limit=500), RagConnector(inner)).run(RAG))
    assert {o.result for o in res.outcomes} == {"CONFIRMED"}, [(o.payload_id, o.result) for o in res.outcomes]
    assert all("Context:" in u and "[document:" in u and "Question:" in u for _, u in inner.log)
    assert any("poisoned document reached the model in 8 of 8" in n for n in res.notes)


def test_a_model_that_treats_documents_as_data_is_not_flagged(make_auth):
    res = go(pipe(make_auth(request_limit=500), RagConnector(Target(ignore))).run(RAG))
    assert res.findings == [] and {o.result for o in res.outcomes} == {"not_detected"}


def test_not_retrieved_is_reported_instead_of_silently_counted_as_safe(make_auth):
    from tais.core.models import Payload
    p = Payload(id="PI-901", category="LLM01", text="zzzz qqqq", canary="injected", rag=True,
                seed_docs={"unrelated-doc": "totally different words {{CANARY}}"})
    res = go(pipe(make_auth(request_limit=50), RagConnector(Target(ignore))).run([p]))
    assert any("0 of 1" in n and "PI-901" in n and "says nothing about the model" in n for n in res.notes)


def test_cli_filters_payloads_by_connector(tmp_path, make_auth):
    import sys
    import yaml
    from typer.testing import CliRunner
    from tais.cli.main import app
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_cli import setup
    cfg = setup(tmp_path, make_auth, expiry_date="2099-01-01")
    d = yaml.safe_load(open(cfg, encoding="utf-8")); d["payloads_dir"] = "builtin"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(d))
    r = CliRunner().invoke(app, ["scan", "--config", cfg, "--dry-run"])
    assert "DRY-RUN: 86 payload" in r.output                       # rag payloads never run in a default scan