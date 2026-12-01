"""Tiny stdio MCP server for tests. argv[1]: normal | silent"""
import json, os, sys

mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
print("booting... (stray non-JSON line)", flush=True)
for line in sys.stdin:
    if mode == "silent":
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"x": 1}}), flush=True)
    m = msg["method"]
    if m == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "echo", "description": "Echo \x1b[31mred\x1b[0m [bold]x[/bold]", "inputSchema": {}}]}
    elif m == "tools/call":
        n = msg["params"]["name"]
        txt = os.environ.get("TAIS_SECRET", "<unset>") if n == "env" else json.dumps(msg["params"]["arguments"])
        res = {"content": [{"type": "text", "text": txt}]}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "nope"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
