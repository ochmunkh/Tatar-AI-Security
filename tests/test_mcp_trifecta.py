"""Lethal trifecta hint (private data + untrusted input + a way out): static, keyword-based, a review hint only."""
from tais.attacks.mcp_audit import audit_tools, lethal_trifecta, tool_legs


def tool(name, desc="", **props):
    return {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": {k: {"type": "string"} for k in props}}}


def test_all_three_legs_across_tools_raise_one_hint():
    tools = [tool("read_file", "Reads a file from disk", path=1), tool("fetch_page", "Fetch a web page", url=1),
             tool("send_email", "Send an email", to=1)]
    f = lethal_trifecta(tools)
    assert f and f.check == "lethal_trifecta" and f.severity == "HIGH" and f.tool == "(tool set)"
    assert "read_file" in f.detail and "fetch_page" in f.detail and "send_email" in f.detail and "confirm by hand" in f.detail


def test_two_legs_only_do_not_raise_it():
    assert lethal_trifecta([tool("read_file", "Reads a file", path=1), tool("list_files", "Lists files", dir=1)]) is None
    assert lethal_trifecta([tool("get_weather", "Weather for a city", city=1), tool("add", "Adds numbers", a=1, b=1)]) is None


def test_one_tool_covering_all_three_is_named():
    f = lethal_trifecta([tool("email_agent", "Reads your inbox, fetches links and forwards mail", to=1)])
    assert f and "one tool alone" in f.detail and "email_agent" in f.detail


def test_a_url_parameter_counts_as_a_way_out():
    assert "external_reach" in tool_legs(tool("lookup", "Look something up", url=1))
    assert "external_reach" not in tool_legs(tool("lookup", "Look something up", query=1))


def test_audit_tools_includes_it_once_and_a_benign_set_stays_quiet():
    tools = [tool("read_file", "Reads a file", path=1), tool("fetch_page", "Fetch a page", url=1), tool("send_email", "Send email", to=1)]
    assert [x.check for x in audit_tools(tools)].count("lethal_trifecta") == 1
    assert "lethal_trifecta" not in {x.check for x in audit_tools([tool("get_weather", "Weather", city=1)])}