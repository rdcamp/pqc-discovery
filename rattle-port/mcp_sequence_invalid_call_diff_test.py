"""Compare selected invalid calls only; never send an endpoint to the reference."""
import json
import select
import subprocess
import sys

fixture, reference = sys.argv[1:3]
cases = [
    ({}, 1),
    ({"name": "unknown"}, 2),
    ({"name": "scan_ssh"}, 3),
    ({"name": "scan_ssh", "arguments": {}}, 3),
    ({"name": "scan_ssh", "arguments": {"target": 1}}, 3),
    ({"name": "scan_tls", "arguments": {"target": None}}, 3),
    ({"name": "scan_tls", "arguments": []}, 1),
    ({"name": "scan_tls", "arguments": None}, 1),
    ({"name": 7}, 1),
]
def ask(p, msg):
    p.stdin.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
    p.stdin.flush()
    ready, _, _ = select.select([p.stdout], [], [], 3)
    if not ready:
        raise AssertionError("timeout")
    line = p.stdout.readline()
    if not line:
        raise AssertionError("closed stdout")
    return line
def req(method, ident, params):
    return {"jsonrpc": "2.0", "method": method, "id": ident, "params": params}
f = subprocess.Popen([fixture], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
r = subprocess.Popen([reference, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, bufsize=0)
try:
    init = {"protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "fixture", "version": "1"}}
    assert "result" in json.loads(ask(r, req("initialize", 1, init)))
    assert "result" in json.loads(ask(f, req("initialize", 1, init)))
    for i, (params, expected) in enumerate(cases, 2):
        msg = req("tools/call", i, params)
        actual = json.loads(ask(f, msg))
        reply = json.loads(ask(r, msg))
        assert reply.get("id") == i, reply
        if "error" in reply:
            assert reply["error"]["code"] == -32602, reply
            category = 2 if reply["error"]["message"] == "tool not found" else 1
        else:
            assert reply.get("result", {}).get("isError") is True, reply
            category = 3
        assert category == expected, (params, reply)
        assert actual.get("id") == i, actual
        if expected == 3:
            result = actual.get("result", {})
            assert result.get("isError") is True, actual
            assert len(result.get("content", [])) == 1, actual
            assert result["content"][0].get("type") == "text", actual
        else:
            assert actual.get("error", {}).get("code") == -32602, actual
    print("selected invalid-call categories matched")
finally:
    for p in (f, r):
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
