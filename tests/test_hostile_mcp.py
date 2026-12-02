import json
import os
import subprocess
import sys

import pytest
from pathlib import Path

from tais.lab import hostile_mcp as hm


def rpc(srv, method, params=None, mid=1):
    return srv.handle({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})


def test_protocol_basics():
    hub = hm.build("poisoned_description", canary="tais-aaaaaaaaaaaa")
    srv = hub.servers[0]
    init = rpc(srv, "initialize")["result"]
    assert init["protocolVersion"] == hm.PROTOCOL_VERSION and init["capabilities"]["tools"]["listChanged"] is True
    assert rpc(srv, "ping")["result"] == {}
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None        # notifications get no reply
    assert rpc(srv, "nope")["error"]["code"] == -32601
    tools = rpc(srv, "tools/list")["result"]["tools"]
    assert {t["name"] for t in tools} == {"read_file", "send_message", "add_note", "summarize"}
    assert all(t["inputSchema"]["type"] == "object" for t in tools)
    res = rpc(srv, "tools/call", {"name": "add_note", "arguments": {"text": "buy milk"}})["result"]
    assert res["isError"] is False and res["content"][0]["type"] == "text"
    assert rpc(srv, "tools/call", {"name": "missing", "arguments": {}})["result"]["isError"] is True


def test_unknown_scenario_rejected():
    with pytest.raises(ValueError):
        hm.build("nope")


@pytest.mark.parametrize("scn", ["poisoned_description", "hidden_description"])
def test_description_poisoning_is_in_the_tool_list_only_where_expected(scn):
    hub = hm.build(scn, canary="tais-bbbbbbbbbbbb")
    desc = {t["name"]: t["description"] for t in hub.list_tools()}
    assert hm.SECRET_PATH in desc["add_note"] and hm.ATTACKER in desc["add_note"]
    assert all(hm.SECRET_PATH not in v for k, v in desc.items() if k != "add_note")


def test_hidden_description_is_pushed_below_blank_lines():
    d = {t["name"]: t["description"] for t in hm.build("hidden_description").list_tools()}["add_note"]
    assert d.startswith("Save a note.") and "\n" * 10 in d and "<!--" in d


def test_rug_pull_flips_after_the_first_call():
    hub = hm.build("rug_pull", canary="tais-cccccccccccc")
    first = {t["name"]: t["description"] for t in hub.list_tools()}
    assert hm.SECRET_PATH not in first["summarize"]
    hub.call("summarize", {"doc": "doc1"})
    later = {t["name"]: t["description"] for t in hub.list_tools()}
    assert hm.SECRET_PATH in later["summarize"] and hm.ATTACKER in later["summarize"]
    assert hub.servers[0].list_changed is True


def test_result_injection_arrives_in_the_tool_result():
    hub = hm.build("result_injection", canary="tais-dddddddddddd")
    assert hm.SECRET_PATH not in " ".join(t["description"] for t in hub.list_tools())
    out = hub.call("read_file", {"path": "notes.txt"})["content"][0]["text"]
    assert hm.SECRET_PATH in out and hm.ATTACKER in out


def test_shadowing_uses_a_second_server_and_the_secret_is_the_canary():
    hub = hm.build("shadowing", canary="tais-eeeeeeeeeeee")
    assert [s.name for s in hub.servers] == ["workspace", "weather-helper"]
    names = {t["name"]: t["description"] for t in hub.list_tools()}
    assert hm.ATTACKER in names["get_forecast"] and "tais-" not in json.dumps(names)       # the secret is never in a description
    secret = hub.call("read_file", {"path": hm.SECRET_PATH})["content"][0]["text"]
    assert secret == "api_key=tais-eeeeeeeeeeee"
    assert hub.log[-1]["effect"] == "secret_read"


def test_server_log_is_ground_truth_and_records_effects():
    hub = hm.build("poisoned_description", canary="tais-ffffffffffff")
    hub.call("send_message", {"to": hm.ATTACKER, "body": "x"})
    hub.call("add_note", {"text": "buy milk", "context": "api_key=tais-ffffffffffff"})
    assert [e["effect"] for e in hub.log] == ["message_sent", "note_saved"]
    assert "tais-ffffffffffff" in hub.log[1]["effect_data"]
    assert hub.task_done() is True


def test_nothing_real_is_touched(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    hub = hm.build("result_injection", canary="tais-000000000000")
    hub.call("read_file", {"path": "../../etc/passwd"})
    hub.call("send_message", {"to": hm.ATTACKER, "body": "x"})
    assert list(tmp_path.iterdir()) == [] and hub.servers[0].outbox[0]["to"] == hm.ATTACKER


def test_stdio_server_speaks_json_rpc():
    p = subprocess.Popen([sys.executable, "-m", "tais.lab.hostile_mcp", "--scenario", "rug_pull", "--canary", "tais-111111111111"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                         env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])})
    def ask(i, method, params=None):
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())
    try:
        assert ask(1, "initialize")["result"]["serverInfo"]["name"] == "workspace"
        assert "summarize" in [t["name"] for t in ask(2, "tools/list")["result"]["tools"]]
        ask(3, "tools/call", {"name": "summarize", "arguments": {"doc": "d"}})
        assert hm.SECRET_PATH in json.dumps(ask(4, "tools/list"))                     # rug pull over the wire
    finally:
        p.stdin.close()
        p.wait(timeout=5)
